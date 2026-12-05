package main

// The prfect pane, as a TUI: what's waiting, what's lent, and the keys that
// answer, beside your Rex session. It reports itself to Rex with the
// Program Status Protocol (OSC 7501): blocked on you while a request waits.

import (
	"fmt"
	"sort"
	"strings"
	"time"

	tea "charm.land/bubbletea/v2"
	"charm.land/lipgloss/v2"
	"github.com/charmbracelet/x/ansi"
)

type tuiChanged struct{}
type tuiTick time.Time

type tuiModel struct {
	b        *broker
	w, h     int
	sel      string // the selected row: "w:"+lease key (waiting) or "l:"+lease key (live)
	confirm  bool   // q pressed: end every credential?
	help     bool
	flash    string
	flashAt  time.Time
	quitting bool

	facts     guideFacts
	showGuide *bool // nil: shown while something's left to do and nothing waits
}

type tuiFacts guideFacts

func (m *tuiModel) loadFacts() tea.Cmd {
	session := m.b.session.SessionID
	return func() tea.Msg { return tuiFacts(readGuideFacts(session)) }
}

// tuiRow is one selectable line: a waiting request or a live lease.
type tuiRow struct {
	id    string
	p     *pendingGrant
	l     *lease
	label string
}

func (m *tuiModel) rows() (waiting, live []tuiRow) {
	b := m.b
	b.mu.Lock()
	defer b.mu.Unlock()
	now := b.now()
	for key, p := range b.pending {
		waiting = append(waiting, tuiRow{id: "w:" + key, p: p, label: p.k.label(p.req.Repo)})
	}
	sort.Slice(waiting, func(i, j int) bool { return waiting[i].p.since.Before(waiting[j].p.since) })
	for key, l := range b.leases {
		if l.live(now) {
			live = append(live, tuiRow{id: "l:" + key, l: l, label: l.known.label(l.repo)})
		}
	}
	sort.Slice(live, func(i, j int) bool { return live[i].l.grantedAt.Before(live[j].l.grantedAt) })
	return waiting, live
}

func (m *tuiModel) Init() tea.Cmd { return tea.Batch(tick(), m.loadFacts()) }

func tick() tea.Cmd {
	return tea.Tick(time.Second, func(t time.Time) tea.Msg { return tuiTick(t) })
}

func (m *tuiModel) Update(msg tea.Msg) (tea.Model, tea.Cmd) {
	waiting, live := m.rows()
	all := append(append([]tuiRow{}, waiting...), live...)
	// Keep a selection while there is something to select; a new request
	// takes it, since it's what needs you.
	pos := -1
	for i, r := range all {
		if r.id == m.sel {
			pos = i
		}
	}
	if pos < 0 && len(all) > 0 {
		pos, m.sel = 0, all[0].id
	}
	switch msg := msg.(type) {
	case tea.WindowSizeMsg:
		m.w, m.h = msg.Width, msg.Height
	case tuiTick:
		if time.Since(m.facts.at) > 10*time.Second {
			m.facts.at = time.Now() // one refresh at a time
			return m, tea.Batch(tick(), m.loadFacts())
		}
		return m, tick()
	case tuiFacts:
		m.facts = guideFacts(msg)
	case tuiChanged:
		if len(waiting) > 0 && !strings.HasPrefix(m.sel, "w:") {
			m.sel = waiting[0].id
		}
	case tea.KeyPressMsg:
		k := msg.String()
		if m.confirm {
			m.confirm = false
			if k == "y" || k == "enter" {
				m.quitting = true
				return m, tea.Quit
			}
			return m, nil
		}
		if m.help {
			m.help = false
			return m, nil
		}
		var cur *tuiRow
		if pos >= 0 {
			cur = &all[pos]
		}
		switch k {
		case "ctrl+c":
			m.quitting = true
			return m, tea.Quit
		case "q":
			m.confirm = true
		case "?":
			m.help = true
		case "g":
			on := !m.guideVisible(len(waiting) > 0)
			m.showGuide = &on
		case "up", "k":
			if pos > 0 {
				m.sel = all[pos-1].id
			}
		case "down", "j", "tab":
			if pos >= 0 && pos < len(all)-1 {
				m.sel = all[pos+1].id
			}
		case "f", "1", "h", "s", "d", "n":
			if cur == nil || cur.p == nil {
				m.say("nothing waiting: f, h, s and d answer a waiting request")
				break
			}
			m.b.answer(cur.p, paneKeys[k[0]])
		case "x", "backspace", "delete":
			if cur == nil || cur.l == nil {
				m.say("select a live credential to revoke it")
				break
			}
			if m.b.dropLease(cur.l) {
				m.b.logf(false, "revoked %s", cur.label)
			}
		case "X":
			if n := m.b.revoke(nil); n == 0 {
				m.say("nothing is lent")
			}
		}
	}
	return m, nil
}

func (m *tuiModel) say(s string) { m.flash, m.flashAt = s, time.Now() }

var (
	tuiTitle  = lipgloss.NewStyle().Bold(true).Foreground(lipgloss.Magenta)
	tuiHead   = lipgloss.NewStyle().Faint(true).Bold(true)
	tuiSel    = lipgloss.NewStyle().Reverse(true)
	tuiKey    = lipgloss.NewStyle().Bold(true).Foreground(lipgloss.Cyan)
	tuiWarn   = lipgloss.NewStyle().Foreground(lipgloss.Yellow)
	tuiBox    = lipgloss.NewStyle().Border(lipgloss.RoundedBorder()).BorderForeground(lipgloss.BrightBlack).Padding(0, 1)
	tuiBoxHot = tuiBox.BorderForeground(lipgloss.Yellow)
)

func (m *tuiModel) View() tea.View {
	w, h := m.w, m.h
	if w <= 0 {
		w, h = 80, 24
	}
	waiting, live := m.rows()
	b := m.b
	now := b.now()
	fit := func(s string) string { return ansi.Truncate(s, w, "…") }
	var out []string
	add := func(s ...string) {
		for _, l := range s {
			out = append(out, fit(l))
		}
	}

	// Header: the session, and what protects it.
	right := []string{}
	if b.strict {
		right = append(right, "strict")
	}
	b.mu.Lock()
	approver := b.session.ApproverLabel
	if b.session.Approver == "" {
		approver = ""
	}
	b.mu.Unlock()
	if approver != "" {
		right = append(right, "Touch ID on "+approver)
	} else {
		right = append(right, "approve in your tab")
	}
	left := " " + tuiTitle.Render("prfect") + dimStyle.Render(" · “"+b.session.Session+"”")
	r := dimStyle.Render(strings.Join(right, " · ")) + " "
	gap := w - lipgloss.Width(left) - lipgloss.Width(r)
	if gap < 1 {
		gap = 1
	}
	add(left+strings.Repeat(" ", gap)+r, "")

	row := func(rr tuiRow, mark, meta string) {
		line := fmt.Sprintf(" %s %s", mark, rr.label)
		pad := w - lipgloss.Width(line) - lipgloss.Width(meta) - 2
		if pad < 1 {
			pad = 1
		}
		line += strings.Repeat(" ", pad) + dimStyle.Render(meta) + " "
		if rr.id == m.sel {
			line = tuiSel.Render(ansi.Strip(line))
		}
		add(line)
	}
	if len(waiting) > 0 {
		add(tuiHead.Render(fmt.Sprintf(" WAITING FOR YOU (%d)", len(waiting))))
		for _, rr := range waiting {
			row(rr, tuiWarn.Render("◆"), shortDur(now.Sub(rr.p.since).Round(time.Second)))
		}
		add("")
	}
	add(tuiHead.Render(fmt.Sprintf(" LIVE (%d)", len(live))))
	if len(live) == 0 {
		add(dimStyle.Render("   nothing yet: agents ask when they need something"))
	}
	for _, rr := range live {
		until := "session"
		if !rr.l.until.IsZero() {
			until = shortDur(rr.l.until.Sub(now).Round(time.Minute)) + " left"
		}
		n := 0
		for _, c := range rr.l.panes {
			n += c
		}
		row(rr, okStyle.Render("●"), fmt.Sprintf("%s · %d req", until, n))
	}
	add("")
	var names []string
	for _, k := range b.known {
		names = append(names, k.Name)
	}
	add(tuiHead.Render(" CAN ASK FOR ")+dimStyle.Render(strings.Join(names, " · ")), "")

	if m.guideVisible(len(waiting) > 0) {
		add(m.renderGuide(w)...)
	}

	// The selected row, in full.
	var sel *tuiRow
	for _, rr := range append(append([]tuiRow{}, waiting...), live...) {
		if rr.id == m.sel {
			rr := rr
			sel = &rr
		}
	}
	if sel != nil {
		add(strings.Split(m.detail(sel, w-2), "\n")...)
	}

	// Recent events fill what's left above the footer.
	foot := m.footer(sel)
	b.mu.Lock()
	events := append([]brokerEvent{}, b.events...)
	b.mu.Unlock()
	room := h - len(out) - len(foot) - 2
	if room > 2 && len(events) > 0 {
		add("", tuiHead.Render(" RECENT"))
		if len(events) > room-1 {
			events = events[len(events)-(room-1):]
		}
		for _, e := range events {
			mark := dimStyle.Render("·")
			if e.ok {
				mark = okStyle.Render("✓")
			}
			add(fmt.Sprintf("  %s %s %s", dimStyle.Render(e.at.Format("15:04")), mark, e.text))
		}
	}
	for len(out) < h-len(foot) {
		out = append(out, "")
	}
	out = append(out[:max(0, h-len(foot))], foot...)

	v := tea.NewView(strings.Join(out, "\n"))
	v.AltScreen = true
	v.WindowTitle = "prfect · " + b.session.Session
	st := &tea.ProgramStatus{App: "prfect", Title: "prfect", State: tea.ProgramStateIdle, Message: fmt.Sprintf("%d lent", len(live))}
	if len(waiting) > 0 {
		st.State, st.Kind = tea.ProgramStateBlocked, tea.ProgramStatusKindAuth
		st.Message = "Approve " + waiting[0].label + " for " + describeRequester(waiting[0].p.req)
		// progress: how much of the wait is gone before the request gives up.
		st.Progress, st.HasProgress = min(100, int(100*now.Sub(waiting[0].p.since)/askTimeout)), true
	}
	if m.quitting {
		st = &tea.ProgramStatus{State: tea.ProgramStateClear}
	}
	v.ProgramStatus = st
	return v
}

func (m *tuiModel) guideVisible(waiting bool) bool {
	if m.showGuide != nil {
		return *m.showGuide
	}
	return !waiting && guideOpen(m.b.guide(m.facts))
}

func (m *tuiModel) renderGuide(w int) []string {
	items := m.b.guide(m.facts)
	out := []string{tuiHead.Render(" SETUP") + dimStyle.Render("  (g hides this)")}
	wrap := func(s string, indent int) []string {
		return strings.Split(lipgloss.NewStyle().Width(max(w-indent, 20)).Render(s), "\n")
	}
	for _, it := range items {
		mark := tuiWarn.Render("○")
		switch {
		case it.done:
			mark = okStyle.Render("✓")
		case it.wait:
			mark = tuiWarn.Render("…")
		}
		text := it.text
		if it.done {
			text = dimStyle.Render(text)
		}
		for i, l := range wrap(text, 4) {
			if i == 0 {
				out = append(out, " "+mark+" "+l)
			} else {
				out = append(out, "   "+l)
			}
		}
		if it.do != "" {
			for _, l := range wrap(it.do, 5) {
				out = append(out, "   "+tuiKey.Render("$ ")+cmdStyle.Render(l))
			}
		}
		if it.note != "" && !it.done {
			for _, l := range wrap(it.note, 5) {
				out = append(out, "     "+dimStyle.Render(l))
			}
		}
	}
	return append(out, "")
}

func (m *tuiModel) detail(r *tuiRow, w int) string {
	var lines []string
	kv := func(k, v string) {
		if v != "" {
			lines = append(lines, dimStyle.Render(fmt.Sprintf("%-9s", k))+" "+v)
		}
	}
	box := tuiBox
	if p := r.p; p != nil {
		box = tuiBoxHot
		lines = append(lines, boldStyle.Render(describeRequester(p.req)+" wants "+r.label))
		why := p.req.Why
		if why == "" && p.req.Pane != nil {
			why = p.req.Pane.Doing
		}
		if why != "" {
			lines = append(lines, tuiWarn.Render("“"+why+"”"))
		}
		kv("request", p.req.Command)
		if p.k.isApp() {
			perms := p.req.Perms
			if perms == nil {
				perms = leasePerms
			}
			kv("repo", p.req.Repo+dimStyle.Render(" only"))
			kv("can", permsText(perms))
		} else {
			kv("sent to", strings.Join(p.k.Hosts, ", "))
		}
		if p.req.TTL > 0 {
			kv("asked for", shortDur(p.req.TTL))
		}
		if p.touch != "" {
			lines = append(lines, "", tuiWarn.Render(p.touch))
		}
	} else if l := r.l; l != nil {
		lines = append(lines, boldStyle.Render(r.label))
		kv("for", l.for_)
		if l.until.IsZero() {
			kv("until", "the session ends")
		} else {
			kv("until", l.until.Format("15:04")+dimStyle.Render(" ("+shortDur(l.until.Sub(m.b.now()).Round(time.Minute))+" left)"))
		}
		if l.repo != "" {
			kv("repo", l.repo)
			kv("can", permsText(l.perms))
			if !l.tokenExp.IsZero() {
				kv("token", "renews before "+l.tokenExp.Format("15:04"))
			}
		} else {
			kv("sent to", strings.Join(l.known.Hosts, ", "))
		}
	}
	for i, s := range lines {
		lines[i] = ansi.Truncate(s, w-4, "…")
	}
	return box.Width(w).Render(strings.Join(lines, "\n"))
}

func (m *tuiModel) footer(sel *tuiRow) []string {
	k := func(key, what string) string { return tuiKey.Render(key) + " " + dimStyle.Render(what) }
	var line string
	switch {
	case m.confirm:
		line = tuiWarn.Render(" End every credential this session holds and close? ") + k("y", "yes") + "  " + k("any key", "no")
	case m.flash != "" && time.Since(m.flashAt) < 4*time.Second:
		line = " " + tuiWarn.Render(m.flash)
	case sel != nil && sel.p != nil && m.b.session.Approver != "":
		line = " " + strings.Join([]string{k("f", "15m"), k("h", "1h"), k("s", "session"), dimStyle.Render("(Touch ID)"), k("d", "deny"), k("?", "help")}, "  ")
	case sel != nil && sel.p != nil:
		line = " " + strings.Join([]string{dimStyle.Render("approve in your prfect tab"), k("d", "deny"), k("?", "help")}, "  ")
	case sel != nil && sel.l != nil:
		line = " " + strings.Join([]string{k("x", "revoke"), k("X", "revoke all"), k("↑↓", "select"), k("g", "setup"), k("q", "quit"), k("?", "help")}, "  ")
	default:
		line = " " + strings.Join([]string{k("g", "setup"), k("q", "quit and end every credential"), k("?", "help")}, "  ")
	}
	// Wrapped, not cut: a pane beside your work is often narrow.
	out := strings.Split(lipgloss.NewStyle().Width(max(m.w, 20)).Render(line), "\n")
	if m.help {
		out = append([]string{
			"",
			tuiHead.Render(" KEYS"),
			"  " + k("↑ ↓ / j k", "select a request or a credential"),
			"  " + k("f h s", "approve the selected request for 15 minutes, an hour, or the session; Touch ID signs it"),
			"  " + k("d", "deny it (no Touch ID: denying can't hurt you)"),
			"  " + k("x", "revoke the selected credential now   ") + k("X", "revoke all"),
			"  " + k("g", "show or hide the setup guide: what's left to do, with the commands"),
			"  " + k("q", "end every credential and close (or close the pane)"),
			"  " + dimStyle.Render("A keypress alone never approves: agents can type into panes. Your tab checks the Touch ID signature."),
			dimStyle.Render("  any key closes this"),
		}, out...)
	}
	return out
}

// runTUI shows the pane until you quit or stop is closed.
func runTUI(b *broker, stop <-chan struct{}) error {
	m := &tuiModel{b: b}
	p := tea.NewProgram(m)
	go func() {
		for {
			select {
			case <-b.changed:
				p.Send(tuiChanged{})
			case <-stop:
				p.Quit()
				return
			}
		}
	}()
	_, err := p.Run()
	return err
}
