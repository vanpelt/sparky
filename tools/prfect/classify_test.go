package main

import (
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"
)

func TestParseCodesign(t *testing.T) {
	anthropic := `Executable=/Users/me/.local/share/claude/versions/claude.app/Contents/MacOS/claude
Identifier=com.anthropic.claude-code
Format=app bundle with Mach-O thin (arm64)
Authority=Developer ID Application: Anthropic PBC (Q6L2SF6YDW)
Authority=Developer ID Certification Authority
Authority=Apple Root CA
TeamIdentifier=Q6L2SF6YDW`
	if s := parseCodesign(anthropic); s.Kind != "developer-id" || s.Org != "Anthropic PBC" || s.Team != "Q6L2SF6YDW" || s.ID != "com.anthropic.claude-code" || !s.trusted() {
		t.Errorf("Anthropic: %+v", s)
	}
	brew := "Identifier=a.out\nCodeDirectory v=20400 size=304862 flags=0x20002(adhoc,linker-signed)\nSignature=adhoc\nTeamIdentifier=not set"
	if s := parseCodesign(brew); s.Kind != "adhoc" || s.Team != "" || s.trusted() {
		t.Errorf("Homebrew's gh: %+v", s)
	}
	curl := "Identifier=com.apple.curl\nAuthority=Software Signing\nAuthority=Apple Code Signing Certification Authority\nAuthority=Apple Root CA"
	if s := parseCodesign(curl); s.Kind != "apple" || !s.trusted() || s.String() != "part of macOS" {
		t.Errorf("curl: %+v", s)
	}
	if s := parseCodesign("/tmp/x: code object is not signed at all"); s.Kind != "unsigned" {
		t.Errorf("unsigned: %+v", s)
	}
	if s := parseCodesign("/nope: No such file or directory"); s.Kind != "" {
		t.Errorf("unreadable: %+v", s)
	}
}

func TestAgentModes(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	repo := t.TempDir()
	claude := func(args ...string) *procInfo {
		return &procInfo{Name: "claude", Exe: "/Users/me/.local/bin/claude", Args: append([]string{"claude"}, args...), Cwd: repo,
			Signer: &codeSign{Kind: "developer-id", ID: "com.anthropic.claude-code", Org: "Anthropic PBC", Team: "Q6L2SF6YDW"}}
	}
	cases := []struct {
		p    *procInfo
		mode string
	}{
		{claude(), "asks"},
		{claude("--dangerously-skip-permissions"), "bypass"},
		{claude("--permission-mode", "bypassPermissions"), "bypass"},
		{claude("--permission-mode=acceptEdits"), "edits"},
		{&procInfo{Name: "codex", Args: []string{"codex", "--yolo"}}, "bypass"},
		{&procInfo{Name: "codex", Args: []string{"codex", "--full-auto"}}, "sandboxed"},
		{&procInfo{Name: "codex", Args: []string{"codex", "-a", "never", "-s", "danger-full-access"}}, "bypass"},
		{&procInfo{Name: "node", Args: []string{"node", "/usr/local/lib/node_modules/@anthropic-ai/claude-code/cli.js"}}, "asks"},
	}
	for _, c := range cases {
		a := agentOf(procChain{c.p})
		if a == nil || a.Mode != c.mode {
			t.Errorf("%v: got %+v, want mode %s", c.p.Args, a, c.mode)
		}
	}
	// Settings: the project's local file wins over yours.
	os.MkdirAll(filepath.Join(repo, ".claude"), 0o700)
	os.MkdirAll(filepath.Join(home, ".claude"), 0o700)
	os.WriteFile(filepath.Join(home, ".claude", "settings.json"), []byte(`{"permissions":{"defaultMode":"acceptEdits"}}`), 0o600)
	if a := agentOf(procChain{claude()}); a.Mode != "edits" {
		t.Errorf("your settings: %+v", a)
	}
	os.WriteFile(filepath.Join(repo, ".claude", "settings.local.json"), []byte(`{"permissions":{"defaultMode":"bypassPermissions"}}`), 0o600)
	if a := agentOf(procChain{claude()}); a.Mode != "bypass" || !strings.Contains(a.ModeWhy, "settings.local.json") {
		t.Errorf("the project's local settings: %+v", a)
	}
	// Codex's config.toml, top level only.
	os.MkdirAll(filepath.Join(home, ".codex"), 0o700)
	os.WriteFile(filepath.Join(home, ".codex", "config.toml"), []byte("approval_policy = \"never\" # yes\nsandbox_mode = \"danger-full-access\"\n[profiles.safe]\napproval_policy = \"on-request\"\n"), 0o600)
	if a := agentOf(procChain{{Name: "codex", Args: []string{"codex"}}}); a.Mode != "bypass" {
		t.Errorf("config.toml: %+v", a)
	}
}

// chain builds a process chain, nearest first, from (name, exe, signer).
func mkChain(ps ...*procInfo) procChain {
	for i, p := range ps {
		p.PID = 100 + i
		p.PPID = 101 + i
		p.TTY = -1
	}
	return procChain(ps)
}

var (
	ghBrew = func() *procInfo {
		return &procInfo{Name: "gh", Exe: "/opt/homebrew/Cellar/gh/2.70.0/bin/gh", Signer: &codeSign{Kind: "adhoc"}}
	}
	zshApple = func() *procInfo {
		return &procInfo{Name: "zsh", Exe: "/bin/zsh", Signer: &codeSign{Kind: "apple", Org: "Apple"}}
	}
	claudeApp = func(args ...string) *procInfo {
		return &procInfo{Name: "claude", Exe: "/Users/me/.local/share/claude/versions/2.1/claude.app/Contents/MacOS/claude", Args: append([]string{"claude"}, args...),
			Signer: &codeSign{Kind: "developer-id", ID: "com.anthropic.claude-code", Org: "Anthropic PBC", Team: "Q6L2SF6YDW"}}
	}
)

func TestClassifyRequests(t *testing.T) {
	t.Setenv("HOME", t.TempDir())
	gh := &known{catalogEntry: catalogEntry{ID: 7, Name: "GitHub", Hosts: []string{"api.github.com"}}}
	mem := loadMemory("")
	run := func(c procChain) verdict {
		return classify(&subject{Kind: "request", Cred: gh, Chain: c, mem: mem, now: time.Now()}, requestClassifiers)
	}
	// An attended agent running a packaged tool: lent, even the first time.
	v := run(mkChain(ghBrew(), zshApple(), claudeApp()))
	if v.Ask || v.Summary != "gh under Claude Code (asks before running commands)" || v.Agent == nil || !v.Agent.Signed {
		t.Fatalf("gh under Claude Code: %+v", v)
	}
	if !v.hasClue("first-use") || !v.hasClue("packaged") {
		t.Fatalf("clues: %+v", v.Signals)
	}
	// The same agent told to ask nothing: asks.
	if v := run(mkChain(ghBrew(), zshApple(), claudeApp("--dangerously-skip-permissions"))); !v.Ask || !strings.Contains(v.Why, "--dangerously-skip-permissions") {
		t.Fatalf("bypass: %+v", v)
	}
	// A binary in /tmp: asks.
	tmp := &procInfo{Name: "x", Exe: "/tmp/x", Signer: &codeSign{Kind: "adhoc"}}
	if v := run(mkChain(tmp, zshApple(), claudeApp())); !v.Ask || !v.hasClue("temp-binary") {
		t.Fatalf("/tmp/x: %+v", v)
	}
	// Unsigned, from nowhere a package manager put it, never lent before:
	// two cautions ask.
	odd := &procInfo{Name: "tool", Exe: "/Users/me/src/tool/tool", Signer: &codeSign{Kind: "adhoc"}}
	if v := run(mkChain(odd, zshApple(), claudeApp())); !v.Ask || !v.hasClue("unsigned") || !v.hasClue("first-use") {
		t.Fatalf("an unsigned tool: %+v", v)
	}
	// Once it's been lent, one caution alone doesn't.
	mem.saw(7, "/Users/me/src/tool/tool", time.Now())
	if v := run(mkChain(odd, zshApple(), claudeApp())); v.Ask || !v.hasClue("seen") {
		t.Fatalf("a tool lent before: %+v", v)
	}
	// Says it's Claude Code, signed by someone else.
	fake := claudeApp()
	fake.Signer = &codeSign{Kind: "developer-id", ID: "com.anthropic.claude-code", Org: "Mallory LLC", Team: "EVIL000000"}
	if v := run(mkChain(ghBrew(), zshApple(), fake)); !v.Ask || !v.hasClue("agent-impostor") {
		t.Fatalf("an impostor: %+v", v)
	}
	// A library loaded into it.
	inj := ghBrew()
	inj.Env = map[string]string{"DYLD_INSERT_LIBRARIES": "/tmp/hook.dylib"}
	if v := run(mkChain(inj, zshApple(), claudeApp())); !v.Ask || !v.hasClue("injected") {
		t.Fatalf("injected: %+v", v)
	}
	// A script, written a moment ago, from /tmp: two cautions.
	script := filepath.Join(t.TempDir(), "x.py")
	os.WriteFile(script, []byte("print(1)"), 0o600)
	py := &procInfo{Name: "python3.13", Exe: "/opt/homebrew/Cellar/python@3.13/3.13.1/bin/python3.13", Args: []string{"python3", script}, Signer: &codeSign{Kind: "adhoc"}}
	v = run(mkChain(py, zshApple(), claudeApp()))
	if !v.hasClue("temp-script") || v.Requester != script || !strings.HasPrefix(v.Summary, "python3.13 x.py under Claude Code") {
		t.Fatalf("a script: %+v", v)
	}
	// Nothing known: a caution, not a refusal.
	if v := classify(&subject{Kind: "request", Cred: gh, Err: errNoPeer, mem: mem}, requestClassifiers); v.Ask || !v.hasClue("unknown-process") {
		t.Fatalf("unknown: %+v", v)
	}
}

func TestClassifyPane(t *testing.T) {
	if runtime.GOOS != "darwin" && runtime.GOOS != "linux" {
		t.Skip("terminals by device number")
	}
	tty := "/dev/null" // a character device stands in for the pane's terminal
	dev := ttyDev(tty)
	if dev == -1 {
		t.Skip("no /dev/null")
	}
	c := mkChain(ghBrew(), zshApple())
	c[1].TTY = dev
	pane := &paneInfo{Block: "b1", Label: "shell", TTY: tty}
	if v := classify(&subject{Kind: "request", Chain: c, Pane: pane}, requestClassifiers); v.hasClue("other-pane") || v.hasClue("no-terminal") {
		t.Fatalf("in its pane: %+v", v)
	}
	c[1].TTY = dev + 1
	if v := classify(&subject{Kind: "request", Chain: c, Pane: pane}, requestClassifiers); !v.Ask || !v.hasClue("other-pane") {
		t.Fatalf("another terminal: %+v", v)
	}
}

func TestRepoClassifierRemembers(t *testing.T) {
	gh := &known{catalogEntry: catalogEntry{ID: 7, Name: "GitHub", Hosts: []string{"api.github.com"}}}
	if !gh.perRepo() {
		t.Fatal("a GitHub token is lent per repository")
	}
	mem := loadMemory(filepath.Join(t.TempDir(), "memory.json"))
	s := func(repo string) verdict {
		return classify(&subject{Kind: "request", Cred: gh, Repo: repo, Source: "vanpelt/sparky", mem: mem}, []classifier{repoClassifier{}})
	}
	if v := s("vanpelt/sparky"); v.Ask || !v.hasClue("repo-home") {
		t.Fatalf("its own repository: %+v", v)
	}
	if v := s("vanpelt/other"); !v.Ask || !v.hasClue("repo-new") {
		t.Fatalf("another one, the first time: %+v", v)
	}
	mem.link("vanpelt/sparky", "vanpelt/other", time.Now())
	// Saved: a new prfectd reads it.
	mem = loadMemory(mem.path)
	if v := s("vanpelt/other"); v.Ask || !v.hasClue("repo-linked") {
		t.Fatalf("after you allowed it: %+v", v)
	}
	// Only from sparky.
	v := classify(&subject{Kind: "request", Cred: gh, Repo: "vanpelt/other", Source: "vanpelt/third", mem: mem}, []classifier{repoClassifier{}})
	if !v.Ask {
		t.Fatalf("a link from sparky let another source in: %+v", v)
	}
	if !mem.unlink("vanpelt/sparky", "vanpelt/other") || !s("vanpelt/other").Ask {
		t.Fatal("unlink didn't forget it")
	}
}

func TestNeedsClassifier(t *testing.T) {
	mem := loadMemory("")
	now := time.Now()
	for i, creds := range [][]int64{{9, 7}, {9}, {9, 3}, {7}} {
		key := "session:" + string(rune('a'+i))
		mem.started(key, "vanpelt/sparky", now)
		for _, id := range creds {
			mem.used(key, id)
		}
	}
	mem.started("session:other", "vanpelt/else", now)
	mem.used("session:other", 3)
	cat := []*known{
		{catalogEntry: catalogEntry{ID: 9, Name: "Google (me)"}},
		{catalogEntry: catalogEntry{ID: 7, Name: "GitHub"}},
		{catalogEntry: catalogEntry{ID: 3, Name: "OpenAI"}},
	}
	mem.sick(credHealth{ID: 9, Name: "Google (me)", Problem: "invalid_grant", Fix: "relogin", Hint: "its gcloud login expired: sign in again"})
	v := classify(&subject{Kind: "session", Session: "session:new", Source: "vanpelt/sparky", Catalog: cat, mem: mem}, sessionClassifiers)
	if len(v.Signals) != 2 {
		t.Fatalf("want Google (3 of 4) and GitHub (2 of 4), got %+v", v.Signals)
	}
	g, h := v.Signals[0], v.Signals[1]
	if g.Cred != 9 || g.Action != "relogin" || g.ID != "likely-stale" || !strings.Contains(g.Text, "3 of the last 4") {
		t.Fatalf("Google: %+v", g)
	}
	if h.Cred != 7 || h.Action != "ready" {
		t.Fatalf("GitHub: %+v", h)
	}
	mem.well(9)
	if v := classify(&subject{Kind: "session", Session: "session:new", Source: "vanpelt/sparky", Catalog: cat, mem: mem}, sessionClassifiers); v.Signals[0].Action != "ready" {
		t.Fatalf("after signing in again: %+v", v.Signals[0])
	}
}

// The real thing: this process, as prfectd would find it.
func TestReadChainAndPeer(t *testing.T) {
	if runtime.GOOS != "darwin" && runtime.GOOS != "linux" {
		t.Skip("no process table here")
	}
	c, err := readChain(os.Getpid())
	if err != nil || len(c) < 2 {
		t.Fatalf("readChain: %v %+v", err, c)
	}
	wd, _ := os.Getwd()
	if p := c.leaf(); p.Exe == "" || p.Cwd != wd || p.PPID != os.Getppid() || len(p.Args) == 0 {
		t.Fatalf("this process: %+v (wd %s)", p, wd)
	}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	cl, err := net.Dial("tcp", ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer cl.Close()
	sv, _ := ln.Accept()
	defer sv.Close()
	pid, err := peerPIDTCP(sv.RemoteAddr().String(), sv.LocalAddr().String())
	if err != nil || pid != os.Getpid() {
		t.Fatalf("peerPIDTCP: %d, %v; want %d", pid, err, os.Getpid())
	}
}

// A request through the broker gets classified, and what you allow is
// remembered for the next session.
func TestBrokerClassifiesAndRemembers(t *testing.T) {
	if runtime.GOOS != "darwin" && runtime.GOOS != "linux" {
		t.Skip("no process table here")
	}
	r := newBrokerRig(t, func(port string) []catalogEntry {
		return []catalogEntry{{ID: 7, Name: "GitHub", Hosts: []string{"api.github.com:" + port, "github.com:" + port}, Env: "GH_TOKEN", Prefix: "gho_"}}
	})
	r.b.mem = loadMemory("")
	c := r.client("rex-01a2")
	auth := map[string]string{"Authorization": "token " + r.ph(7)}
	if code, _ := r.get(t, c, "api.github.com", "/repos/acme/app/pulls", auth); code != 200 {
		t.Fatalf("first request: %d", code)
	}
	v := r.tab.last.Verdict
	if v == nil || v.PID != os.Getpid() {
		t.Fatalf("the tab wasn't told who asked: %+v", v)
	}
	// go test's binary is built into a temporary folder: that asks.
	if !v.Ask || !v.hasClue("temp-binary") {
		t.Fatalf("the test binary should look odd: %+v", v)
	}
	r.b.mu.Lock()
	src := r.b.source
	r.b.mu.Unlock()
	if src == "" {
		t.Fatal("the session's repository wasn't worked out")
	}
	other := "acme/other"
	if src == other {
		other = "acme/third"
	}
	r.get(t, c, "api.github.com", "/repos/"+other+"/pulls", auth)
	if v := r.tab.last.Verdict; !v.hasClue("repo-new") {
		t.Fatalf("another repository: %+v", v)
	}
	if _, ok := r.b.mem.linked(src, other); !ok {
		t.Fatal("allowing it wasn't remembered")
	}
	if st := r.b.snap("test", 5); len(st.Leases) != 2 || st.Leases[0].Who == "" || st.Source != src {
		t.Fatalf("snapshot: %+v", st)
	}
}

func TestAgentReportBeatsFlags(t *testing.T) {
	t.Setenv("HOME", t.TempDir())
	p := claudeApp()
	p.PID, p.Start = 4321, time.Unix(1_700_000_000, 0)
	if a := agentOf(procChain{p}); a.Mode != "asks" {
		t.Fatalf("before a report: %+v", a)
	}
	mux := http.NewServeMux()
	agentRoute(mux)
	body := `{"pid":4321,"start":1700000000,"mode":"bypassPermissions","command":"curl -H 'Authorization: Bearer sk-ant-api03-abcdefghijklmnopqrstuvwxyz0123' https://api.example.com/v1"}`
	w := httptest.NewRecorder()
	mux.ServeHTTP(w, httptest.NewRequest("POST", "/v1/agent", strings.NewReader(body)))
	if w.Code != http.StatusNoContent {
		t.Fatalf("report: %d %s", w.Code, w.Body)
	}
	a := agentOf(procChain{p})
	if a.Mode != "bypass" || !strings.Contains(a.ModeWhy, "its hook said") {
		t.Fatalf("after a report: %+v", a)
	}
	if strings.Contains(a.Command, "abcdefghijklmnop") || !strings.Contains(a.Command, "curl -H") {
		t.Fatalf("the command wasn't redacted: %q", a.Command)
	}
	// Another process with the pid reused: not its report.
	p.Start = p.Start.Add(time.Hour)
	if a := agentOf(procChain{p}); a.Mode != "asks" {
		t.Fatalf("a reused pid took the report: %+v", a)
	}
}

func TestRedactCommand(t *testing.T) {
	for in, want := range map[string]string{
		"gh pr create --title 'Fix it'":                            "gh pr create --title 'Fix it'",
		"export GH_TOKEN=ghp_0123456789abcdefghijABCDEFGHIJ012345": "export GH_TOKEN=ghp_…",
		"cat /Users/me/Development/sparky/tools/prfect/README.md":  "cat /Users/me/Development/sparky/tools/prfect/README.md",
	} {
		if got := redactCommand(in); got != want {
			t.Errorf("%q: got %q, want %q", in, got, want)
		}
	}
}

// A session that starts in a repository hears, from its first env, what
// the last sessions from there used, and that one needs signing in again.
func TestDaemonSessionPredicts(t *testing.T) {
	r := newDaemonRig(t)
	r.d.mem = loadMemory("")
	wd, _ := os.Getwd()
	src := repoOfDir(wd)
	if src == "" {
		t.Skip("this checkout has no GitHub origin")
	}
	for _, k := range []string{"session:old1", "session:old2", "session:old3"} {
		r.d.mem.started(k, src, time.Now())
		r.d.mem.used(k, 9) // Anthropic, in githubCatalog
	}
	r.d.mem.sick(credHealth{ID: 9, Name: "Anthropic", Problem: "401", Fix: "relogin", Hint: "sign in again"})
	resp, err := r.ctl.Get("http://prfectd/v1/env?session=" + url.QueryEscape("session:a") + "&cwd=" + url.QueryEscape(wd))
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	var ss sessionSnap
	for i := 0; i < 100; i++ {
		st := r.d.snapshot("session:a", 5)
		if len(st.Sessions) == 1 && len(st.Sessions[0].Suggest) > 0 {
			ss = st.Sessions[0]
			break
		}
		time.Sleep(20 * time.Millisecond)
	}
	if ss.Source != src || len(ss.Suggest) != 1 || ss.Suggest[0].Action != "relogin" || ss.Suggest[0].Cred != 9 {
		t.Fatalf("session: source %q, suggest %+v", ss.Source, ss.Suggest)
	}
}

func TestClaudeModeNames(t *testing.T) {
	for in, want := range map[string]string{"default": "asks", "plan": "asks", "acceptEdits": "edits", "auto": "auto", "dontAsk": "allowlist", "bypassPermissions": "bypass"} {
		if got := claudeModeName(in); got != want {
			t.Errorf("%s: %s, want %s", in, got, want)
		}
	}
}
