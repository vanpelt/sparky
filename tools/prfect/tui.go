package main

// The prfect pane, as a TUI: what's waiting, what's lent, and the keys that
// answer, beside your Rex session. It reports itself to Rex with the
// Program Status Protocol (OSC 7501): blocked on you while a request waits.

import (
	"bufio"
	"cmp"
	"fmt"
	"os"
	"sort"
	"strings"
	"syscall"
	"time"

	tea "charm.land/bubbletea/v2"
	"charm.land/lipgloss/v2"
	"github.com/charmbracelet/x/ansi"
)

type tuiChanged struct{}
type tuiTick time.Time

// paneActions is what the pane's keys do: to the broker in this process,
// or to prfectd's (pane.go), where b is a mirror of the session.
type paneActions interface {
	answer(p *pendingGrant, key string, ttl time.Duration)
	revoke(l *lease, label string)
	revokeAll() int
	// keeps says whether the credentials outlive the pane (prfectd).
	keeps() bool
}

// localActions act on the broker in this process.
type localActions struct{ b *broker }

func (a localActions) answer(p *pendingGrant, _ string, ttl time.Duration) { a.b.answer(p, ttl) }
func (a localActions) revoke(l *lease, label string) {
	if a.b.dropLease(l) {
		a.b.logf(false, "revoked %s", label)
	}
}
func (a localActions) revokeAll() int { return a.b.revoke(nil) }
func (a localActions) keeps() bool    { return false }

type tuiModel struct {
	b        *broker
	act      paneActions
	w, h     int
	sel      string // the selected row: "w:"+lease key (waiting) or "l:"+lease key (live)
	confirm  bool   // q pressed: end every credential?
	help     bool
	flash    string
	flashAt  time.Time
	quitting bool

	facts     guideFacts
	scroll    int   // RECENT: lines back from the newest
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
	case tuiMirror: // prfectd's newest snapshot (pane.go)
		m.b = msg.b
		if w, _ := m.rows(); len(w) > 0 && !strings.HasPrefix(m.sel, "w:") {
			m.sel = w[0].id
		}
	case tuiSay:
		m.say(string(msg))
	case tea.MouseWheelMsg:
		switch msg.Button {
		case tea.MouseWheelUp:
			m.scroll += 3
		case tea.MouseWheelDown:
			m.scroll = max(0, m.scroll-3)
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
			m.act.answer(cur.p, strings.TrimPrefix(cur.id, "w:"), paneKeys[k[0]])
		case "x", "backspace", "delete":
			if cur == nil || cur.l == nil {
				m.say("select a live credential to revoke it")
				break
			}
			m.act.revoke(cur.l, cur.label)
		case "pgup", "ctrl+u":
			m.scroll += max(3, m.h/3)
		case "pgdown", "ctrl+d":
			m.scroll = max(0, m.scroll-max(3, m.h/3))
		case "end", "G":
			m.scroll = 0
		case "home":
			m.scroll = 1 << 20 // View clamps it to the oldest
		case "X":
			if n := m.act.revokeAll(); n == 0 {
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
	if b.daemon {
		right = append(right, "prfectd")
	}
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
	for _, k := range b.catalog() {
		names = append(names, k.Name)
	}
	add(tuiHead.Render(" CAN ASK FOR ")+dimStyle.Render(strings.Join(names, " · ")), "")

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

	// The bottom: the setup guide, then the keys. If the guide would leave
	// the log no room, it folds to one line.
	foot := m.footer(sel)
	var bottom []string
	if m.guideVisible(len(waiting) > 0) {
		bottom = m.renderGuide(w)
		if h-len(out)-len(bottom)-len(foot) < 5 {
			left := 0
			for _, it := range m.b.guide(m.facts) {
				if !it.done && !it.wait && !it.opt {
					left++
				}
			}
			bottom = []string{tuiHead.Render(" SETUP ") + dimStyle.Render(fmt.Sprintf("%d step%s left: make the pane taller, or g to hide", left, pluralS(left)))}
		}
	}

	// Recent events fill what's in between, newest at the bottom; the
	// wheel or PgUp/PgDn scrolls back.
	room := h - len(out) - len(bottom) - len(foot) - 1
	if room > 0 {
		log := m.logLines(w)
		m.scroll = min(m.scroll, max(0, len(log)-room))
		end := len(log) - m.scroll
		start := max(0, end-room)
		head := tuiHead.Render(" RECENT")
		if start > 0 {
			head += dimStyle.Render(fmt.Sprintf("  ↑ %d earlier (scroll, PgUp)", start))
		}
		if m.scroll > 0 {
			head += dimStyle.Render(fmt.Sprintf("  ↓ %d newer (End)", m.scroll))
		}
		add(head)
		add(log[start:end]...)
		for i := end - start; i < room; i++ {
			out = append(out, "")
		}
	}
	add(bottom...)
	for len(out) < h-len(foot) {
		out = append(out, "")
	}
	out = append(out[:max(0, h-len(foot))], foot...)

	v := tea.NewView(strings.Join(out, "\n"))
	v.AltScreen = true
	v.MouseMode = tea.MouseModeCellMotion // the wheel scrolls RECENT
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

// logLines is the event log, wrapped to the pane's width.
func (m *tuiModel) logLines(w int) []string {
	m.b.mu.Lock()
	events := append([]brokerEvent{}, m.b.events...)
	m.b.mu.Unlock()
	var out []string
	wrap := lipgloss.NewStyle().Width(max(w-11, 20))
	for _, e := range events {
		mark := dimStyle.Render("·")
		if e.ok {
			mark = okStyle.Render("✓")
		}
		for i, l := range strings.Split(wrap.Render(e.text), "\n") {
			l = strings.TrimRight(l, " ")
			if i == 0 {
				out = append(out, fmt.Sprintf("  %s %s %s", dimStyle.Render(e.at.Format("15:04")), mark, l))
			} else {
				out = append(out, "          "+l)
			}
		}
	}
	return out
}

func (m *tuiModel) guideVisible(waiting bool) bool {
	if m.showGuide != nil {
		return *m.showGuide
	}
	return !waiting && guideOpen(m.b.guide(m.facts))
}

func (m *tuiModel) renderGuide(w int) []string {
	items := m.b.guide(m.facts)
	out := []string{"", tuiHead.Render(" SETUP") + dimStyle.Render("  (g hides this)")}
	wrap := func(s string, indent int) []string {
		return strings.Split(lipgloss.NewStyle().Width(max(w-indent, 20)).Render(s), "\n")
	}
	// What's done fits on one line; what's left gets its command.
	var done []string
	for _, it := range items {
		if it.done {
			done = append(done, cmp.Or(it.tag, it.text))
		}
	}
	if len(done) > 0 {
		for i, l := range wrap(strings.Join(done, " · "), 4) {
			mark := okStyle.Render("✓") + " "
			if i > 0 {
				mark = "  "
			}
			out = append(out, " "+mark+dimStyle.Render(strings.TrimRight(l, " ")))
		}
	}
	for _, it := range items {
		if it.done {
			continue
		}
		mark := tuiWarn.Render("○")
		switch {
		case it.done:
			mark = okStyle.Render("✓")
		case it.wait:
			mark = tuiWarn.Render("…")
		case it.opt:
			mark = dimStyle.Render("◇")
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
	return out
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
		} else if p.k.isGitHubToken() {
			kv("repo", p.req.Repo+dimStyle.Render(" (REST and git; GraphQL isn't pinned)"))
			kv("token", "yours, so it can do what you can")
		} else {
			kv("sent to", strings.Join(p.k.Hosts, ", "))
		}
		if p.req.TTL > 0 {
			kv("asked for", shortDur(p.req.TTL))
		}
		// Why the classifiers want you asked (classify.go).
		if v := p.req.Verdict; v != nil && v.Ask {
			lines = append(lines, "", tuiWarn.Render("prfect asks because:"))
			for _, c := range v.Signals {
				if c.Level != lvInfo {
					lines = append(lines, tuiWarn.Render("  • "+c.Text))
				}
			}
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
		if l.repo != "" && l.known.isGitHubToken() {
			kv("repo", l.repo+dimStyle.Render(" (REST and git)"))
			if l.unpinned > 0 {
				kv("not pinned", fmt.Sprintf("%d request%s that named no repository (GraphQL, /user)", l.unpinned, pluralS(l.unpinned)))
			}
		} else if l.repo != "" {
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
	case m.confirm && m.act.keeps():
		line = tuiWarn.Render(" Close this pane? prfectd keeps what's lent (X revokes it all) ") + k("y", "yes") + "  " + k("any key", "no")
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
	case m.act.keeps():
		line = " " + strings.Join([]string{k("g", "setup"), k("q", "close the pane"), k("?", "help")}, "  ")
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
			"  " + k("PgUp/PgDn", "or the mouse wheel: scroll RECENT   ") + k("End", "newest"),
			"  " + k("q", "end every credential and close (or close the pane)"),
			"  " + dimStyle.Render("A keypress alone never approves: agents can type into panes. Your tab checks the Touch ID signature."),
			dimStyle.Render("  any key closes this"),
		}, out...)
	}
	return out
}

// runTUI shows the pane until you quit or stop is closed.
func runTUI(b *broker, stop <-chan struct{}) error {
	defer captureStderr(b)()
	m := &tuiModel{b: b, act: localActions{b}}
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

// captureStderr sends what the process writes to stderr (the tab pairing's
// "connected to your browser…", log lines) to RECENT while the TUI owns
// the screen, instead of over it. It returns a func that puts stderr back.
func captureStderr(b *broker) func() {
	saved, err := syscall.Dup(2)
	if err != nil {
		return func() {}
	}
	r, w, err := os.Pipe()
	if err != nil {
		syscall.Close(saved)
		return func() {}
	}
	if dupTo(int(w.Fd()), 2) != nil {
		r.Close()
		w.Close()
		syscall.Close(saved)
		return func() {}
	}
	done := make(chan struct{})
	go func() {
		defer close(done)
		sc := bufio.NewScanner(r)
		for sc.Scan() {
			if line := strings.TrimSpace(ansi.Strip(sc.Text())); line != "" {
				b.logf(false, "%s", line)
			}
		}
	}()
	return func() {
		dupTo(saved, 2)
		syscall.Close(saved)
		w.Close()
		<-done
		r.Close()
	}
}
