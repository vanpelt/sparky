package main

// Who's asking: the process at the other end of a request for a secret,
// and the processes it descends from (classify.go reads them).
//
// prfectd sees a TCP connection to its proxy, a request on a base URL, or a
// connection to a pane's gh socket. Each has a process behind it, as you:
//
//	peerPIDTCP   the process holding the other end of a loopback connection
//	             (macOS: netstat's pid column; Linux: /proc/net/tcp's inode)
//	peerPIDUnix  the process on the other end of a Unix socket
//	readProc     its name, executable, arguments, a few variables (never a
//	             secret's), folder, terminal and start time
//	codeSigner   who signed its executable (macOS: codesign)
//
// None of this is proof against a program running as you: it can start
// itself under an agent, or pose as one. It's what tells an agent you can
// watch, running signed tools in your repository, from a binary written to
// /tmp a minute ago, or an agent told not to ask you anything.

import (
	"encoding/json"
	"errors"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"time"
)

// procInfo is one process, as far as prfectd can read it.
type procInfo struct {
	PID   int       `json:"pid"`
	PPID  int       `json:"ppid"`
	Name  string    `json:"name"`           // the short name (comm)
	Exe   string    `json:"exe,omitempty"`  // its executable
	Args  []string  `json:"args,omitempty"` // argv, each cut to 200 bytes
	Cwd   string    `json:"cwd,omitempty"`
	TTY   int64     `json:"-"` // its controlling terminal's device (-1: none)
	Start time.Time `json:"start,omitempty"`
	// Env holds only the variables in procEnvKeep: which agent, a
	// library injected into it. Never a secret's.
	Env    map[string]string `json:"env,omitempty"`
	Signer *codeSign         `json:"signer,omitempty"`
}

// procEnvKeep: the variables readProc keeps. Values here aren't secrets.
var procEnvKeep = []string{
	"CLAUDECODE", "CLAUDE_CODE_ENTRYPOINT", "AI_AGENT", "CODEX_SANDBOX", "CODEX_SANDBOX_NETWORK_DISABLED",
	"DYLD_INSERT_LIBRARIES", "DYLD_LIBRARY_PATH", "DYLD_FRAMEWORK_PATH", "LD_PRELOAD", "LD_LIBRARY_PATH",
	"REX_BLOCK", "PRFECT_SESSION", "PWD",
}

// codeSign is who signed an executable.
type codeSign struct {
	// Kind: "apple" (part of macOS), "developer-id", "app-store",
	// "development", "adhoc" (no identity: Homebrew's, a local build),
	// "unsigned", or "" when it couldn't be read. On Linux, "system" (a
	// root-owned file you can't change) or "user".
	Kind string `json:"kind"`
	ID   string `json:"id,omitempty"`   // its identifier: com.anthropic.claude-code
	Org  string `json:"org,omitempty"`  // Anthropic PBC
	Team string `json:"team,omitempty"` // Q6L2SF6YDW
}

func (s *codeSign) trusted() bool {
	return s != nil && (s.Kind == "apple" || s.Kind == "developer-id" || s.Kind == "app-store" || s.Kind == "system")
}

func (s *codeSign) String() string {
	switch {
	case s == nil || s.Kind == "":
		return "signature unknown"
	case s.Kind == "apple":
		return "part of macOS"
	case s.Kind == "system":
		return "a system file"
	case s.Org != "":
		return "signed by " + s.Org
	case s.Kind == "adhoc":
		return "not signed by a developer"
	}
	return s.Kind
}

// procChain is a process and its ancestors, nearest first.
type procChain []*procInfo

func (c procChain) leaf() *procInfo {
	if len(c) == 0 {
		return nil
	}
	return c[0]
}

// readChain reads pid and its ancestors, up to launchd or init.
func readChain(pid int) (procChain, error) {
	var c procChain
	seen := map[int]bool{}
	for pid > 1 && len(c) < 40 && !seen[pid] {
		seen[pid] = true
		p, err := readProc(pid)
		if err != nil {
			if len(c) == 0 {
				return nil, err
			}
			break
		}
		c = append(c, p)
		pid = p.PPID
	}
	return c, nil
}

// signerCache: codesign takes a few milliseconds, and an executable keeps
// its signature until it changes on disk.
var signerCache = struct {
	sync.Mutex
	m map[string]signerEntry
}{m: map[string]signerEntry{}}

type signerEntry struct {
	mod  time.Time
	size int64
	s    *codeSign
}

// signerOf reads exe's signature, from the cache while the file's unchanged.
func signerOf(exe string) *codeSign {
	if exe == "" {
		return nil
	}
	st, err := os.Stat(exe)
	if err != nil {
		return nil
	}
	signerCache.Lock()
	e, ok := signerCache.m[exe]
	signerCache.Unlock()
	if ok && e.mod.Equal(st.ModTime()) && e.size == st.Size() {
		return e.s
	}
	s := codeSigner(exe)
	signerCache.Lock()
	if len(signerCache.m) > 2000 {
		signerCache.m = map[string]signerEntry{}
	}
	signerCache.m[exe] = signerEntry{st.ModTime(), st.Size(), s}
	signerCache.Unlock()
	return s
}

// parseCodesign reads `codesign -dv --verbose=2`'s output.
func parseCodesign(out string) *codeSign {
	s := &codeSign{}
	if strings.Contains(out, "not signed at all") {
		s.Kind = "unsigned"
		return s
	}
	var auth []string
	for _, l := range strings.Split(out, "\n") {
		k, v, ok := strings.Cut(strings.TrimSpace(l), "=")
		if !ok {
			continue
		}
		switch k {
		case "Identifier":
			s.ID = v
		case "TeamIdentifier":
			if v != "not set" {
				s.Team = v
			}
		case "Signature":
			if v == "adhoc" {
				s.Kind = "adhoc"
			}
		case "Authority":
			auth = append(auth, v)
		}
	}
	if s.Kind == "adhoc" || len(auth) == 0 {
		if s.Kind == "" && s.ID == "" {
			return &codeSign{} // couldn't read it
		}
		s.Kind = "adhoc"
		return s
	}
	leaf := auth[0]
	switch {
	case leaf == "Software Signing" || leaf == "macOS Software Signing" || leaf == "Apple Code Signing Certification Authority":
		s.Kind, s.Org = "apple", "Apple"
	case leaf == "Apple Mac OS Application Signing" || leaf == "Apple iPhone OS Application Signing":
		s.Kind = "app-store"
	case strings.HasPrefix(leaf, "Developer ID Application: "):
		s.Kind = "developer-id"
		s.Org = strings.TrimPrefix(leaf, "Developer ID Application: ")
	case strings.HasPrefix(leaf, "Apple Development: "), strings.HasPrefix(leaf, "Mac Developer: "):
		s.Kind = "development"
		s.Org = leaf[strings.Index(leaf, ": ")+2:]
	default:
		s.Kind = "developer-id"
		s.Org = leaf
	}
	// "Anthropic PBC (Q6L2SF6YDW)": the team is said separately.
	if i := strings.LastIndex(s.Org, " ("); i > 0 && strings.HasSuffix(s.Org, ")") {
		s.Org = s.Org[:i]
	}
	return s
}

// ---- agents ----

// agentInfo is the coding agent a request comes from, if any: the nearest
// ancestor that's one.
type agentInfo struct {
	Name string `json:"name"` // "Claude Code", "Codex"…
	PID  int    `json:"pid"`
	// Mode is how it runs commands: "asks" (it asks you first, unless you
	// allowed the command), "allowlist" (only what you allowed, no asking),
	// "auto" (a classifier decides for you), "edits"
	// (edits without asking; commands still ask), "sandboxed" (runs
	// commands in a sandbox without asking), "bypass" (runs anything,
	// asks nothing), or "" when it can't be told.
	Mode    string    `json:"mode,omitempty"`
	ModeWhy string    `json:"mode_why,omitempty"` // where the mode came from: "--dangerously-skip-permissions"
	Vendor  string    `json:"vendor,omitempty"`   // who should sign it: "Anthropic PBC"
	Signer  *codeSign `json:"signer,omitempty"`
	Signed  bool      `json:"signed"` // by its vendor
	Cwd     string    `json:"cwd,omitempty"`
	// Command: the last command it said it was running (its hook,
	// agent_report.go), redacted.
	Command string `json:"command,omitempty"`
}

type agentKind struct {
	name, vendor, team string
	ids                []string // signing identifiers
	names              []string // executable names
	pkgs               []string // an npm or pip package in its arguments
	mode               func(p *procInfo) (string, string)
}

var agentKinds = []agentKind{
	{name: "Claude Code", vendor: "Anthropic PBC", team: "Q6L2SF6YDW", ids: []string{"com.anthropic.claude-code"}, names: []string{"claude"}, pkgs: []string{"@anthropic-ai/claude-code"}, mode: claudeMode},
	{name: "Codex", vendor: "OpenAI OpCo, LLC", team: "2DC432GLL2", ids: []string{"com.openai.codex"}, names: []string{"codex"}, pkgs: []string{"@openai/codex"}, mode: codexMode},
	{name: "Cursor Agent", names: []string{"cursor-agent"}},
	{name: "Gemini CLI", names: []string{"gemini"}, pkgs: []string{"@google/gemini-cli"}},
	{name: "opencode", names: []string{"opencode"}, pkgs: []string{"opencode-ai"}},
	{name: "Aider", names: []string{"aider"}},
	{name: "Goose", names: []string{"goose"}},
	{name: "Amp", names: []string{"amp"}, pkgs: []string{"@sourcegraph/amp"}},
	{name: "Copilot CLI", names: []string{"copilot"}, pkgs: []string{"@github/copilot"}},
}

// isAgent says which agent p is, if it's one.
func isAgent(p *procInfo) *agentKind {
	base := filepath.Base(p.Exe)
	for i := range agentKinds {
		a := &agentKinds[i]
		if p.Signer != nil && (a.team != "" && p.Signer.Team == a.team && slices.Contains(a.ids, p.Signer.ID) || slices.Contains(a.ids, p.Signer.ID)) {
			return a
		}
		if slices.Contains(a.names, p.Name) || slices.Contains(a.names, base) {
			return a
		}
		for _, arg := range p.Args {
			for _, pkg := range a.pkgs {
				if strings.Contains(arg, "/node_modules/"+pkg+"/") {
					return a
				}
			}
		}
	}
	return nil
}

// agentOf finds the nearest agent in c.
func agentOf(c procChain) *agentInfo {
	for _, p := range c {
		k := isAgent(p)
		if k == nil {
			continue
		}
		a := &agentInfo{Name: k.name, PID: p.PID, Vendor: k.vendor, Signer: p.Signer, Cwd: p.Cwd}
		a.Signed = k.team != "" && p.Signer != nil && p.Signer.Team == k.team
		if k.mode != nil {
			a.Mode, a.ModeWhy = k.mode(p)
		}
		// What it said itself, as it ran, beats how it started.
		if r, ok := reportFor(p); ok {
			if m := claudeModeName(r.Mode); m != "" {
				a.Mode, a.ModeWhy = m, r.Mode+", its hook said "+agoText(time.Since(r.At))
			}
			a.Command = r.Command
		}
		return a
	}
	return nil
}

// argValue reads a flag's value: --flag v, --flag=v (and -f v for short).
func argValue(args []string, names ...string) (string, bool) {
	for i, a := range args {
		for _, n := range names {
			if a == n && i+1 < len(args) {
				return args[i+1], true
			}
			if v, ok := strings.CutPrefix(a, n+"="); ok && strings.HasPrefix(n, "--") {
				return v, true
			}
		}
	}
	return "", false
}

// claudeMode: its flags first, then its settings (the project's local
// settings, the project's, yours), as Claude Code reads them.
func claudeMode(p *procInfo) (string, string) {
	if slices.Contains(p.Args, "--dangerously-skip-permissions") {
		return "bypass", "--dangerously-skip-permissions"
	}
	if v, ok := argValue(p.Args, "--permission-mode"); ok {
		return claudeModeName(v), "--permission-mode " + v
	}
	home, _ := os.UserHomeDir()
	var files []string
	if p.Cwd != "" {
		files = append(files, filepath.Join(p.Cwd, ".claude", "settings.local.json"), filepath.Join(p.Cwd, ".claude", "settings.json"))
	}
	files = append(files, filepath.Join(home, ".claude", "settings.json"))
	for _, f := range files {
		if v := jsonString(f, "permissions", "defaultMode"); v != "" {
			return claudeModeName(v), "defaultMode " + v + " in " + tildePath(f)
		}
	}
	return "asks", "Claude Code's default"
}

func claudeModeName(v string) string {
	switch v {
	case "bypassPermissions":
		return "bypass"
	case "acceptEdits":
		return "edits"
	case "auto":
		return "auto"
	case "dontAsk": // refuses whatever you haven't allowed: stricter than asking
		return "allowlist"
	case "default", "plan":
		return "asks"
	}
	return ""
}

// codexMode: its flags, then ~/.codex/config.toml.
func codexMode(p *procInfo) (string, string) {
	for _, f := range []string{"--dangerously-bypass-approvals-and-sandbox", "--yolo"} {
		if slices.Contains(p.Args, f) {
			return "bypass", f
		}
	}
	approval, aok := argValue(p.Args, "-a", "--ask-for-approval")
	sandbox, sok := argValue(p.Args, "-s", "--sandbox")
	why := ""
	if aok || sok {
		why = strings.TrimSpace(strings.Join([]string{map[bool]string{true: "--ask-for-approval " + approval}[aok], map[bool]string{true: "--sandbox " + sandbox}[sok]}, " "))
	}
	if slices.Contains(p.Args, "--full-auto") {
		approval, sandbox, why = "on-request", "workspace-write", "--full-auto"
	}
	if !aok || !sok {
		home, _ := os.UserHomeDir()
		f := filepath.Join(home, ".codex", "config.toml")
		if b, err := os.ReadFile(f); err == nil {
			top := string(b)
			if i := strings.Index(top, "\n["); i >= 0 {
				top = top[:i]
			}
			if v := tomlString(top, "approval_policy"); v != "" && !aok {
				approval, why = v, strings.TrimSpace(why+" approval_policy "+v+" in ~/.codex/config.toml")
			}
			if v := tomlString(top, "sandbox_mode"); v != "" && !sok {
				sandbox, why = v, strings.TrimSpace(why+" sandbox_mode "+v+" in ~/.codex/config.toml")
			}
		}
	}
	switch {
	case approval == "never" && sandbox == "danger-full-access":
		return "bypass", why
	case approval == "never":
		return "sandboxed", why
	case sandbox == "danger-full-access":
		return "asks", why
	case approval == "on-failure" || approval == "on-request":
		return "sandboxed", why
	}
	return "asks", cmpOr(why, "Codex's default")
}

func cmpOr(a, b string) string {
	if a != "" {
		return a
	}
	return b
}

// tomlString reads key = "value" from TOML text (one level, enough here).
func tomlString(text, key string) string {
	for _, l := range strings.Split(text, "\n") {
		k, v, ok := strings.Cut(l, "=")
		if !ok || strings.TrimSpace(k) != key {
			continue
		}
		v = strings.TrimSpace(v)
		if i := strings.Index(v, " #"); i > 0 {
			v = strings.TrimSpace(v[:i])
		}
		return strings.Trim(v, `"'`)
	}
	return ""
}

// ---- where a binary came from ----

// tempDirs: where a program written a moment ago lives.
func isTempPath(p string) bool {
	if p == "" {
		return false
	}
	home, _ := os.UserHomeDir()
	for _, d := range []string{"/tmp/", "/private/tmp/", "/var/tmp/", "/private/var/tmp/", "/private/var/folders/", "/var/folders/", "/dev/shm/",
		filepath.Join(home, "Downloads") + "/", filepath.Join(home, "Library", "Caches") + "/", filepath.Join(home, ".cache") + "/"} {
		if strings.HasPrefix(p, d) {
			return true
		}
	}
	return strings.HasPrefix(p, os.TempDir()+"/")
}

// packaged says which package manager put exe there, if one did.
func packaged(exe string) string {
	home, _ := os.UserHomeDir()
	for _, pm := range []struct{ prefix, name string }{
		{"/opt/homebrew/", "Homebrew"}, {"/usr/local/Cellar/", "Homebrew"}, {"/home/linuxbrew/", "Homebrew"},
		{"/nix/store/", "Nix"}, {"/usr/bin/", "the system"}, {"/bin/", "the system"}, {"/usr/sbin/", "the system"},
		{"/usr/libexec/", "the system"}, {"/System/", "the system"}, {"/Library/Developer/", "Xcode"}, {"/Applications/Xcode", "Xcode"},
		{filepath.Join(home, ".local", "share", "mise") + "/", "mise"}, {filepath.Join(home, ".asdf") + "/", "asdf"},
		{filepath.Join(home, ".nvm") + "/", "nvm"}, {filepath.Join(home, ".volta") + "/", "Volta"}, {filepath.Join(home, ".cargo", "bin") + "/", "Cargo"},
		{filepath.Join(home, "go", "bin") + "/", "go install"}, {filepath.Join(home, ".local", "share", "uv") + "/", "uv"},
		{filepath.Join(home, ".local", "share", "claude") + "/", "Claude Code's installer"}, {filepath.Join(home, ".local", "bin") + "/", "~/.local/bin"},
		{filepath.Join(home, ".pyenv") + "/", "pyenv"}, {filepath.Join(home, ".rbenv") + "/", "rbenv"}, {filepath.Join(home, ".bun") + "/", "Bun"},
		{"/Applications/", "an app"}, {filepath.Join(home, "Applications") + "/", "an app"}, {filepath.Join(home, "Library", "Application Support") + "/", "an app's support folder"},
	} {
		if strings.HasPrefix(exe, pm.prefix) {
			return pm.name
		}
	}
	return ""
}

// interpreters run a script: the script is what to look at.
var interpreters = []string{"python", "python3", "node", "ruby", "perl", "bash", "sh", "zsh", "dash", "fish", "deno", "bun", "php", "osascript", "tclsh", "lua"}

func isInterpreter(name string) bool {
	name = strings.TrimSuffix(name, ".exe")
	for _, i := range interpreters {
		if name == i || strings.HasPrefix(name, i) && strings.Trim(name[len(i):], "0123456789.") == "" {
			return true
		}
	}
	return false
}

// scriptOf: the script an interpreter runs ("" for none), and whether its
// code came inline (-c, -e, a pipe).
func scriptOf(p *procInfo) (string, bool) {
	if len(p.Args) < 2 {
		return "", false
	}
	for i := 1; i < len(p.Args); i++ {
		a := p.Args[i]
		switch {
		case a == "-c" || a == "-e" || a == "--eval" || a == "-p" || a == "--print":
			return "", true
		case a == "-m" && i+1 < len(p.Args):
			return "", false // a module: installed code
		case a == "--":
			continue
		case strings.HasPrefix(a, "-"):
			continue
		}
		if filepath.IsAbs(a) {
			return a, false
		}
		if p.Cwd != "" {
			return filepath.Join(p.Cwd, a), false
		}
		return a, false
	}
	return "", false
}

// ---- the peer ----

var errNoPeer = errors.New("no process found for the connection")

// peerChainFor reads the chain behind a request's connection. remote is
// the client's address as the proxy saw it (r.RemoteAddr), local the
// proxy's. A Unix connection names its peer itself.
func peerChainFor(remote, local string, uc *net.UnixConn) (procChain, error) {
	var pid int
	var err error
	switch {
	case uc != nil:
		pid, err = peerPIDUnix(uc)
	case remote != "" && remote != "@":
		pid, err = peerPIDTCP(remote, local)
	default:
		return nil, errNoPeer
	}
	if err != nil {
		return nil, err
	}
	if pid <= 0 {
		return nil, errNoPeer
	}
	return readChain(pid)
}

// jsonString reads a string at a path of keys in a JSON file ("" if any
// part is missing).
func jsonString(file string, keys ...string) string {
	b, err := os.ReadFile(file)
	if err != nil {
		return ""
	}
	var v any
	if json.Unmarshal(b, &v) != nil {
		return ""
	}
	for _, k := range keys {
		m, ok := v.(map[string]any)
		if !ok {
			return ""
		}
		v = m[k]
	}
	s, _ := v.(string)
	return s
}

// peerRef is the connection a request came on, kept to find who's asking
// only if it comes to that.
type peerRef struct {
	remote, local string
	uc            *net.UnixConn
}

func peerOf(r *http.Request) peerRef {
	p := peerRef{remote: r.RemoteAddr}
	if a, ok := r.Context().Value(http.LocalAddrContextKey).(net.Addr); ok && a != nil {
		p.local = a.String()
	}
	if uc, ok := r.Context().Value(peerConnKey{}).(*net.UnixConn); ok {
		p.uc = uc
	}
	return p
}

func (p peerRef) chain() (procChain, error) { return peerChainFor(p.remote, p.local, p.uc) }
