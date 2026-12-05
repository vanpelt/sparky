package main

import (
	"fmt"
	"os"
	"slices"
	"strings"
	"testing"
	"time"

	tea "charm.land/bubbletea/v2"
	"github.com/charmbracelet/x/ansi"
)

func tuiRig(t *testing.T, w, h int) (*brokerRig, *tuiModel, *pendingGrant) {
	r := newBrokerRig(t, githubCatalog)
	r.b.strict, r.b.session.Approver, r.b.session.ApproverLabel, r.b.session.Session = true, "x", "CW-Laptop", "sparky"
	r.get(t, r.client("rex-01a2"), "api.example.test", "/user", map[string]string{"Authorization": "token " + r.ph(7)})
	p := &pendingGrant{k: r.b.catalog()[1], done: make(chan struct{}), since: time.Now().Add(-7 * time.Second), from: map[string]bool{}, decide: make(chan paneChoice, 1),
		req: grantRequest{Command: "POST llm.example.test/v1/messages", Why: "summarize the diff", Pane: &paneInfo{Label: "shell", App: "claude-code"}}}
	r.b.mu.Lock()
	r.b.pending["9"] = p
	r.b.mu.Unlock()
	m := &tuiModel{b: r.b, act: localActions{r.b}}
	m.Update(tea.WindowSizeMsg{Width: w, Height: h})
	m.Update(tuiChanged{})
	return r, m, p
}

func key(m *tuiModel, k string) { m.Update(tea.KeyPressMsg{Code: rune(k[0]), Text: k}) }

func TestTUI(t *testing.T) {
	r, m, p := tuiRig(t, 78, 30)
	v := m.View()
	screen := ansi.Strip(v.Content)
	if os.Getenv("TUI_PREVIEW") != "" {
		fmt.Println(screen)
	}
	for _, want := range []string{"WAITING FOR YOU (1)", "LIVE (1)", "claude-code in “shell” wants Anthropic", "“summarize the diff”", "h 1h", "strict · Touch ID on CW-Laptop"} {
		if !strings.Contains(screen, want) {
			t.Fatalf("the pane doesn't show %q:\n%s", want, screen)
		}
	}
	if v.ProgramStatus == nil || v.ProgramStatus.State != tea.ProgramStateBlocked || v.ProgramStatus.Kind != tea.ProgramStatusKindAuth {
		t.Fatalf("Rex isn't told the pane waits on you: %+v", v.ProgramStatus)
	}
	if n := len(strings.Split(v.Content, "\n")); n != 30 {
		t.Fatalf("the view is %d lines for a 30-line pane", n)
	}

	// d denies the selected (waiting) request: no Touch ID.
	key(m, "d")
	select {
	case ch := <-p.decide:
		if ch.ttl != 0 {
			t.Fatalf("d sent %v", ch.ttl)
		}
	default:
		t.Fatal("d sent nothing")
	}
	// h approves for an hour, through Touch ID (relayDecisions signs it).
	key(m, "h")
	if ch := <-p.decide; ch.ttl != time.Hour || !strings.Contains(ch.what, "Anthropic for claude-code") {
		t.Fatalf("h sent %+v", ch)
	}

	// j selects the live lease; x revokes it.
	key(m, "j")
	if !strings.Contains(ansi.Strip(m.View().Content), "x revoke") {
		t.Fatal("the footer doesn't offer revoking the selected credential")
	}
	key(m, "x")
	if len(r.b.status().Leases) != 0 {
		t.Fatal("x didn't revoke the lease")
	}

	// q asks first; any other key keeps it running.
	key(m, "q")
	if !strings.Contains(ansi.Strip(m.View().Content), "End every credential") {
		t.Fatal("q didn't ask before ending")
	}
	if _, cmd := m.Update(tea.KeyPressMsg{Code: 'n', Text: "n"}); cmd != nil || m.quitting {
		t.Fatal("n ended the session")
	}
}

func TestTUINarrowPane(t *testing.T) {
	_, m, _ := tuiRig(t, 44, 20)
	for i, l := range strings.Split(m.View().Content, "\n") {
		if w := ansi.StringWidth(l); w > 44 {
			t.Fatalf("line %d is %d wide in a 44-column pane: %q", i, w, ansi.Strip(l))
		}
	}
	if os.Getenv("TUI_PREVIEW") != "" {
		fmt.Println(ansi.Strip(m.View().Content))
	}
}

func TestTUIGuide(t *testing.T) {
	r := newBrokerRig(t, githubCatalog)
	r.b.strict, r.b.session.Session, r.b.session.Host = true, "sparky", "home-lab-m6"
	fake := r.b.ask
	r.b.ask = tabAsker{srv: "http://localhost:8787"}
	if got := r.b.serverFlag(); !strings.HasSuffix(got, ":8787") || strings.Contains(got, "localhost") {
		t.Errorf("--server for another machine still says localhost: %q", got)
	}
	r.b.ask = fake
	m := &tuiModel{b: r.b, act: localActions{r.b}}
	m.Update(tea.WindowSizeMsg{Width: 72, Height: 44})
	m.Update(tuiFacts{at: time.Now(), shellName: "zsh", clients: []rexClient{{Label: "Home Lab M6", Local: true}, {Label: "CW-LD4GQL399M-L"}}})
	screen := func() string { return ansi.Strip(m.View().Content) }
	v := screen()
	for _, want := range []string{"SETUP", "prfect rex approve --host home-lab-m6", "on CW-LD4GQL399M-L", "prfect rex hook claude --install", "prfect rex hook zsh"} {
		if !strings.Contains(v, want) {
			t.Errorf("the guide doesn't say %q:\n%s", want, v)
		}
	}
	if os.Getenv("TUI_PREVIEW") != "" {
		fmt.Println(v)
	}
	// With Touch ID, the hooks and a first request done, it gets out of the
	// way; g brings it back.
	r.b.session.Approver, r.b.session.ApproverLabel = "x", "CW-LD4GQL399M-L"
	m.facts.claude, m.facts.shell, m.facts.skill = true, true, true
	r.get(t, r.client("rex-01a2"), "api.example.test", "/user", map[string]string{"Authorization": "token " + r.ph(7)})
	if strings.Contains(screen(), "SETUP") {
		t.Errorf("the guide stays up with nothing left to do:\n%s", screen())
	}
	key(m, "g")
	if s := screen(); !strings.Contains(s, "SETUP") || !strings.Contains(s, "✓ 2 shared · Touch ID on CW-LD4GQL399M-L") {
		t.Errorf("g didn't bring the guide back:\n%s", s)
	}
}

func TestTUICapturesStderr(t *testing.T) {
	r := newBrokerRig(t, githubCatalog)
	restore := captureStderr(r.b)
	notef("Answer in your prfect tab in %s: it shows a notification", "Chrome")
	fmt.Fprintln(os.Stderr, "\x1b[2mconnected to your browser\x1b[0m")
	restore()
	var got []string
	for _, e := range r.b.events {
		got = append(got, e.text)
	}
	if !slices.Contains(got, "Answer in your prfect tab in Chrome: it shows a notification") || !slices.Contains(got, "connected to your browser") {
		t.Fatalf("stderr didn't reach RECENT: %q", got)
	}
}
