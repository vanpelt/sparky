package main

// The classifiers: what decides whether a request for a credential asks
// you, and what a new session will likely want.
//
// A credential is lent without asking by default. Each request that needs
// a new lease is looked at first, and asks you only when something about
// it is off. One interface serves both questions prfectd has:
//
//	a request   who's asking (proc.go), from which agent, in what mode, for
//	            which repository, and whether it's been lent this before.
//	            Any "ask" clue, or two "caution" ones, and it asks you.
//	a session   where it started and what the last sessions from there
//	            used: the credentials it'll likely want, and whether one of
//	            them needs you to sign in again before it does.
//
// A credential marked "always ask" (require_approval) asks whatever the
// classifiers say, and an App's tokens and the Mac app's vault ask as
// before (Touch ID opens the vault: no classifier can).

import (
	"cmp"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"
)

// Signal levels.
const (
	lvInfo    = "info"    // worth knowing, changes nothing
	lvCaution = "caution" // two of these ask
	lvAsk     = "ask"     // asks you
)

// clue is one thing a classifier noticed.
type clue struct {
	ID    string `json:"id"`
	Level string `json:"level"`
	Text  string `json:"text"`
	// Session signals: the credential it's about, and what to do about it
	// ("relogin": sign in again; "ready": nothing to do).
	Cred   int64  `json:"cred,omitempty"`
	Action string `json:"action,omitempty"`
}

// verdict is what the classifiers make of a subject.
type verdict struct {
	Ask     bool       `json:"ask"`
	Summary string     `json:"summary,omitempty"` // who's asking, in a line
	Why     string     `json:"why,omitempty"`     // why it asks, in a line
	Signals []clue     `json:"signals"`
	Agent   *agentInfo `json:"agent,omitempty"`
	// Requester identifies the program for the memory: its signing
	// identifier, or its path (a script's, for an interpreter).
	Requester string `json:"requester,omitempty"`
	PID       int    `json:"pid,omitempty"`
}

// subject is what's classified.
type subject struct {
	Kind    string // "request" or "session"
	Session string // its key
	Cred    *known // request: the credential
	Repo    string // request: the repository, for one lent per repository
	Pane    *paneInfo
	Chain   procChain // request: the process asking and its parents
	Err     error     // why there's no Chain
	Source  string    // the repository the session started in
	Catalog []*known  // session: what it can ask for
	mem     *memory
	now     time.Time
}

// classifier looks at a subject and says what it notices.
type classifier interface {
	name() string
	classify(s *subject) []clue
}

var (
	requestClassifiers = []classifier{processClassifier{}, historyClassifier{}, repoClassifier{}}
	sessionClassifiers = []classifier{needsClassifier{}}
)

// classify runs the classifiers over s.
func classify(s *subject, cs []classifier) verdict {
	if s.now.IsZero() {
		s.now = time.Now()
	}
	v := verdict{Signals: []clue{}}
	for _, c := range cs {
		v.Signals = append(v.Signals, c.classify(s)...)
	}
	var asks, cautions []string
	for _, sg := range v.Signals {
		switch sg.Level {
		case lvAsk:
			asks = append(asks, sg.Text)
		case lvCaution:
			cautions = append(cautions, sg.Text)
		}
	}
	v.Ask = len(asks) > 0 || len(cautions) >= 2
	if v.Ask {
		v.Why = strings.Join(append(asks, cautions...), "; ")
	}
	if s.Kind == "request" {
		v.Agent = agentOf(s.Chain)
		v.Requester = requesterID(s.Chain)
		if p := s.Chain.leaf(); p != nil {
			v.PID = p.PID
		}
		v.Summary = describeChain(s.Chain, v.Agent)
	}
	return v
}

// requesterID is how the memory knows a program: a signed one by its
// identifier, anything else by its path (an interpreter by its script's).
func requesterID(c procChain) string {
	p := c.leaf()
	if p == nil {
		return ""
	}
	if s := p.Signer; s.trusted() && s.ID != "" {
		return s.ID
	}
	if isInterpreter(p.Name) {
		if script, inline := scriptOf(p); script != "" {
			return script
		} else if inline {
			return p.Exe + " (inline code)"
		}
	}
	return cmp.Or(p.Exe, p.Name)
}

// describeChain: "gh under Claude Code (asks before commands)".
func describeChain(c procChain, a *agentInfo) string {
	p := c.leaf()
	if p == nil {
		return "an unknown program"
	}
	who := displayName(p)
	if a != nil && a.PID != p.PID {
		who += " under " + a.Name
	} else if a != nil {
		who = a.Name
	}
	if a != nil && a.Mode != "" {
		who += " (" + modeText(a.Mode) + ")"
	}
	return who
}

// displayName: the program's name, a script's file for an interpreter.
func displayName(p *procInfo) string {
	name := cmp.Or(filepath.Base(p.Exe), p.Name)
	if p.Exe == "" {
		name = p.Name
	}
	if isInterpreter(name) {
		if script, _ := scriptOf(p); script != "" {
			return name + " " + filepath.Base(script)
		}
	}
	return name
}

func modeText(mode string) string {
	switch mode {
	case "asks":
		return "asks before running commands"
	case "edits":
		return "edits without asking, asks before commands"
	case "auto":
		return "auto mode: a classifier approves its commands"
	case "allowlist":
		return "runs only commands you allowed, refusing the rest"
	case "sandboxed":
		return "runs commands in a sandbox without asking"
	case "bypass":
		return "runs any command without asking"
	}
	return mode
}

// ---- who's asking ----

type processClassifier struct{}

func (processClassifier) name() string { return "process" }

func (processClassifier) classify(s *subject) []clue {
	var out []clue
	add := func(id, level, format string, a ...any) {
		out = append(out, clue{ID: id, Level: level, Text: fmt.Sprintf(format, a...)})
	}
	p := s.Chain.leaf()
	if p == nil {
		why := "no process found"
		if s.Err != nil {
			why = s.Err.Error()
		}
		add("unknown-process", lvCaution, "couldn't tell which program asked (%s)", why)
		return out
	}
	name := displayName(p)

	// The program itself.
	exe := p.Exe
	switch pm := packaged(exe); {
	case isTempPath(exe):
		add("temp-binary", lvAsk, "%s runs from a temporary folder (%s)", name, tildePath(filepath.Dir(exe)))
	case p.Signer.trusted():
		add("signed", lvInfo, "%s is %s", name, p.Signer)
	case pm != "":
		add("packaged", lvInfo, "%s was installed by %s", name, pm)
	case exe != "":
		add("unsigned", lvCaution, "%s isn't signed by a developer, and no package manager installed it (%s)", name, tildePath(exe))
	}
	if exe != "" && !p.Signer.trusted() {
		if st, err := os.Stat(exe); err == nil && s.now.Sub(st.ModTime()) < 15*time.Minute {
			add("fresh-binary", lvCaution, "%s was written %s ago", filepath.Base(exe), shortDur(s.now.Sub(st.ModTime())))
		}
	}
	if isInterpreter(p.Name) {
		script, inline := scriptOf(p)
		switch {
		case script != "" && isTempPath(script):
			add("temp-script", lvCaution, "it runs a script from a temporary folder (%s)", tildePath(script))
		case script != "":
			if st, err := os.Stat(script); err == nil && s.now.Sub(st.ModTime()) < 15*time.Minute {
				add("fresh-script", lvCaution, "its script %s was written %s ago", filepath.Base(script), shortDur(s.now.Sub(st.ModTime())))
			}
		case inline:
			add("inline-code", lvInfo, "%s runs code given on its command line", p.Name)
		}
	}
	for _, k := range []string{"DYLD_INSERT_LIBRARIES", "LD_PRELOAD"} {
		if v := p.Env[k]; v != "" {
			add("injected", lvAsk, "%s has extra code loaded into it (%s=%s)", name, k, v)
		}
	}

	// The agent it runs under.
	a := agentOf(s.Chain)
	switch {
	case a == nil:
		add("no-agent", lvInfo, "no coding agent started it: someone typed it in a terminal")
	case a.Vendor != "" && !a.Signed && a.Signer != nil && (a.Signer.Kind == "developer-id" || a.Signer.Kind == "development"):
		add("agent-impostor", lvAsk, "it says it's %s, but %s, not %s", a.Name, a.Signer, a.Vendor)
	case a.Vendor != "" && a.Signed:
		add("agent", lvInfo, "%s started it (signed by %s)", a.Name, a.Vendor)
	default:
		add("agent", lvInfo, "%s started it", a.Name)
	}
	if a != nil {
		switch a.Mode {
		case "bypass":
			add("agent-bypass", lvAsk, "%s runs commands without asking you (%s)", a.Name, a.ModeWhy)
		case "":
		default:
			add("agent-mode", lvInfo, "%s %s (%s)", a.Name, modeText(a.Mode), a.ModeWhy)
		}
		if a.Command != "" {
			add("agent-command", lvInfo, "%s's last command: %s", a.Name, a.Command)
		}
	}

	// Its terminal: the pane it says it's in, or none at all.
	if s.Pane != nil && s.Pane.TTY != "" {
		want := ttyDev(s.Pane.TTY)
		got := int64(-1)
		for _, q := range s.Chain {
			if q.TTY != -1 && q.TTY != 0 {
				got = q.TTY
				break
			}
		}
		switch {
		case want == -1:
		case got == -1:
			add("no-terminal", lvCaution, "nothing it descends from has a terminal, though it says it's in pane “%s”", cmp.Or(s.Pane.Label, s.Pane.Block))
		case got != want:
			add("other-pane", lvAsk, "it says it's in pane “%s”, but runs in another terminal", cmp.Or(s.Pane.Label, s.Pane.Block))
		}
	}
	if len(s.Chain) == 1 && p.PPID == 1 {
		add("detached", lvCaution, "%s is detached: whatever started it has exited", name)
	}
	return out
}

// ---- has it been lent this before ----

type historyClassifier struct{}

func (historyClassifier) name() string { return "history" }

func (historyClassifier) classify(s *subject) []clue {
	who := requesterID(s.Chain)
	if s.mem == nil || s.Cred == nil || who == "" {
		return nil
	}
	name := displayName(s.Chain.leaf())
	if r, ok := s.mem.seen(s.Cred.ID, who); ok {
		return []clue{{ID: "seen", Level: lvInfo, Text: fmt.Sprintf("%s was lent %s %d time%s before, last %s", name, s.Cred.Name, r.N, pluralS(r.N), agoText(s.now.Sub(r.Last)))}}
	}
	return []clue{{ID: "first-use", Level: lvCaution, Text: fmt.Sprintf("%s hasn't been lent %s before", name, s.Cred.Name)}}
}

func agoText(d time.Duration) string {
	if d < time.Minute {
		return "just now"
	}
	return shortDur(d) + " ago"
}

// ---- which repository ----

// repoClassifier: a session works in the repository it started in. The
// first time a session from there reaches another one, it asks; once you
// allow it, sessions from there reach that one without asking.
type repoClassifier struct{}

func (repoClassifier) name() string { return "repository" }

func (repoClassifier) classify(s *subject) []clue {
	if s.Cred == nil || !s.Cred.perRepo() || s.Repo == "" || s.Source == "" {
		return nil
	}
	if s.Repo == s.Source {
		return []clue{{ID: "repo-home", Level: lvInfo, Text: fmt.Sprintf("%s is the repository the session started in", s.Repo)}}
	}
	if t, ok := s.mem.linked(s.Source, s.Repo); ok {
		return []clue{{ID: "repo-linked", Level: lvInfo, Text: fmt.Sprintf("you allowed %s from %s sessions %s", s.Repo, s.Source, agoText(s.now.Sub(t)))}}
	}
	return []clue{{ID: "repo-new", Level: lvAsk, Text: fmt.Sprintf("the session started in %s and now wants %s: allowing it lets later sessions from %s reach it too", s.Source, s.Repo, s.Source)}}
}

// ---- what a session will want ----

// needsClassifier reads the last sessions from the same repository: each
// credential most of them used is likely wanted, and one that needs you to
// sign in again says so now, rather than when an agent hits it.
type needsClassifier struct{}

func (needsClassifier) name() string { return "needs" }

func (needsClassifier) classify(s *subject) []clue {
	var out []clue
	byID := map[int64]*known{}
	for _, k := range s.Catalog {
		byID[k.ID] = k
	}
	for _, u := range s.mem.likely(s.Source, s.Session, 5) {
		k := byID[u.ID]
		if k == nil {
			continue
		}
		used := fmt.Sprintf("%s was used in %d of the last %d sessions from %s", k.Name, u.Sessions, u.Of, s.Source)
		if h, ok := s.mem.healthOf(k.ID); ok {
			out = append(out, clue{ID: "likely-stale", Level: lvCaution, Cred: k.ID, Action: cmp.Or(h.Fix, "check"),
				Text: used + ", and " + cmp.Or(h.Hint, "it stopped working: "+h.Problem)})
			continue
		}
		out = append(out, clue{ID: "likely", Level: lvInfo, Cred: k.ID, Action: "ready", Text: used})
	}
	return out
}

// ---- repository lookups, cached ----

var repoDirCache = struct {
	sync.Mutex
	m map[string]repoDirEntry
}{m: map[string]repoDirEntry{}}

type repoDirEntry struct {
	repo string
	at   time.Time
}

// repoOfDirCached is repoOfDir, remembered for a minute per folder.
func repoOfDirCached(dir string) string {
	if dir == "" {
		return ""
	}
	repoDirCache.Lock()
	e, ok := repoDirCache.m[dir]
	repoDirCache.Unlock()
	if ok && time.Since(e.at) < time.Minute {
		return e.repo
	}
	r := repoOfDir(dir)
	repoDirCache.Lock()
	if len(repoDirCache.m) > 500 {
		repoDirCache.m = map[string]repoDirEntry{}
	}
	repoDirCache.m[dir] = repoDirEntry{r, time.Now()}
	repoDirCache.Unlock()
	return r
}

// sourceRepo is where a request's session most likely started: the
// agent's folder, else the program's, else the pane's.
func sourceRepo(c procChain, a *agentInfo, pane *paneInfo) string {
	if a != nil {
		if r := repoOfDirCached(a.Cwd); r != "" {
			return r
		}
	}
	if p := c.leaf(); p != nil {
		if r := repoOfDirCached(p.Cwd); r != "" {
			return r
		}
	}
	if pane != nil {
		return repoOfDirCached(pane.Cwd)
	}
	return ""
}
