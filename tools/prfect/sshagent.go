package main

// prfect's SSH agent: a session's SSH_AUTH_SOCK, in front of where your keys
// really live (Secretive, 1Password, an ssh-agent; later, keys prfect holds
// itself). Listing keys passes through, and so does signing: the agent that
// holds a key already decides when it may be used (Secretive's own Touch ID
// or unlock policy), so prfect doesn't ask again. prfect names where each
// signature goes and logs it.
//
// A key you mark with prfect ssh require-approval also waits for your OK,
// per destination, exactly like a credential that requires approval: the
// pane, the prfect app or prfect daemon answer approve it with Touch ID
// (approve.go), for 15 minutes, an hour or the session.
//
// The destination is the host key OpenSSH binds each agent connection to
// (session-bind@openssh.com, OpenSSH 8.9+), checked against the host key's
// own signature: github.com by its published keys, anything else by your
// known_hosts. A connection that never binds is "an unknown host".
//
// What approval guards depends on where the keys are. A key that's only
// reachable through prfect (Secretive forwarded from another Mac, a key
// prfect holds) can't be used without you. A key whose agent socket is also
// on this machine (Secretive here) is guarded for everything that uses the
// session's environment, which is what an agent does; a program that dials
// Secretive's socket itself goes around it, as it would go around any
// ssh-agent. Likewise the list of keys that require approval is a file of
// yours (sshPolicyPath): it's a preference, not a lock against your own
// processes.

import (
	"bufio"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/spf13/cobra"
	"golang.org/x/crypto/ssh"
	"golang.org/x/crypto/ssh/agent"
)

// sshKeyKind is a key behind prfect's SSH agent, as a known: a lease per
// destination, approved with Touch ID, never from your tab.
const sshKeyKind = "ssh-key"

func (k *known) isSSH() bool { return k.Kind == sshKeyKind }

// sshBackend is where the keys live. A socket backend is any ssh-agent;
// a backend that holds keys itself (an imported key file) implements the
// same interface.
type sshBackend interface {
	Name() string  // "Secretive"
	Where() string // where it is, for status: a socket path
	// Open connects to it, once per agent connection.
	Open() (agent.ExtendedAgent, io.Closer, error)
}

// agentSocket is an ssh-agent's socket: Secretive's, 1Password's, ssh-agent.
type agentSocket struct{ name, path string }

func (a agentSocket) Name() string  { return a.name }
func (a agentSocket) Where() string { return a.path }
func (a agentSocket) Open() (agent.ExtendedAgent, io.Closer, error) {
	c, err := net.Dial("unix", a.path)
	if err != nil {
		return nil, nil, fmt.Errorf("%s isn't answering (%v)", a.name, err)
	}
	return agent.NewClient(c), c, nil
}

// agentName says whose agent a socket is, from where it lives.
func agentName(path string) string {
	switch {
	case strings.Contains(path, "com.maxgoedjen.Secretive"):
		return "Secretive"
	case strings.Contains(path, "1password") || strings.Contains(path, "1Password"):
		return "1Password"
	case strings.Contains(path, "/rex/agent/"):
		return "Rex's forwarded agent"
	}
	return "ssh-agent"
}

// sshForwardName is where the Mac you're at forwards its SSH agent, in the
// host's home folder (prfect rex approve --ssh): like the approver, it wins
// over this machine's own while it's there.
const sshForwardName = ".prfect-ssh-agent.sock"

func sshForwardPath() string {
	if p := os.Getenv("PRFECT_SSH_FORWARD_SOCK"); p != "" {
		return p
	}
	home, _ := os.UserHomeDir()
	return filepath.Join(home, sshForwardName)
}

// preferForwarded is the backend a session uses: the agent forwarded from
// the Mac you're at, while it answers, else this machine's (local, which
// may be nil).
type preferForwarded struct{ local sshBackend }

const sshForwardDesc = "the SSH agent forwarded from your Mac"

// openForwarded connects to the forwarded agent if it answers. A socket
// that accepts isn't enough: Rex keeps it bound after the Mac that
// forwarded it has gone, so the agent has to list its keys, quickly.
func openForwarded() (agent.ExtendedAgent, io.Closer, bool) {
	c, err := net.DialTimeout("unix", sshForwardPath(), 500*time.Millisecond)
	if err != nil {
		return nil, nil, false
	}
	c.SetDeadline(time.Now().Add(time.Second))
	a := agent.NewClient(c)
	if _, err := a.List(); err != nil {
		c.Close()
		return nil, nil, false
	}
	c.SetDeadline(time.Time{})
	return a, c, true
}

func (p preferForwarded) current() sshBackend {
	if _, c, ok := openForwarded(); ok {
		c.Close()
		return agentSocket{sshForwardDesc, sshForwardPath()}
	}
	return p.local
}

func (p preferForwarded) Name() string {
	if b := p.current(); b != nil {
		return b.Name()
	}
	return "no SSH agent"
}

func (p preferForwarded) Where() string {
	if b := p.current(); b != nil {
		return b.Where()
	}
	return ""
}

func (p preferForwarded) Open() (agent.ExtendedAgent, io.Closer, error) {
	if a, c, ok := openForwarded(); ok {
		return a, c, nil
	}
	if p.local == nil {
		return nil, nil, errors.New("no SSH agent here, and none forwarded (prfect rex approve --ssh on your Mac)")
	}
	return p.local.Open()
}

// sessionSSH is the backend for a new session and what was found about
// ssh here. There's always a backend: with no agent here, a forward that
// arrives later (prfect rex approve --ssh) is used once it answers.
func sessionSSH() (sshBackend, sshPlan) {
	p := cachedSSHPlan()
	return preferForwarded{p.Backend}, p
}

// ---- finding your setup ----

// sshPlan is what prfect found for one SSH host (github.com): where ssh
// would get its keys, and what gh does for git.
type sshPlan struct {
	Host        string     `json:"host"`
	Agent       string     `json:"agent,omitempty"`     // the agent socket ssh would use ("" none)
	Backend     sshBackend `json:"-"`                   // nil: nothing prfect can sit in front of
	BackendName string     `json:"backend,omitempty"`   // its name, for status
	KeyFiles    []string   `json:"key_files,omitempty"` // identity files that exist: not covered yet
	ConfigAgent bool       `json:"config_agent"`        // ssh_config sets IdentityAgent: SSH_AUTH_SOCK alone isn't enough
	GitProtocol string     `json:"git_protocol"`        // gh's for the host: "https" (its default) or "ssh"
	GitSSH      string     `json:"git_ssh,omitempty"`   // git's global core.sshCommand ("" none): kept when sessions point git at prfect
	Note        string     `json:"note,omitempty"`      // why there's no backend
}

// sshG is what detectSSH reads; a test replaces it. ssh -G can run your
// config's Match exec commands, so it gets a deadline.
var sshG = func(host string) (string, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	out, err := exec.CommandContext(ctx, "ssh", "-G", host).Output()
	return string(out), err
}

// gitSSHCommand is git's global core.sshCommand, if any; a test replaces it.
var gitSSHCommand = func() string {
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	out, _ := exec.CommandContext(ctx, "git", "config", "--global", "--get", "core.sshCommand").Output()
	return strings.TrimSpace(string(out))
}

// detectSSH works out host's SSH setup the way ssh would (ssh -G: your
// config, its Includes and Matches), and gh's git protocol for it.
func detectSSH(host string) sshPlan {
	p := sshPlan{Host: host, GitProtocol: ghGitProtocol(host)}
	out, err := sshG(host)
	if err != nil {
		p.Note = "ssh -G failed: " + err.Error()
		return p
	}
	home, _ := os.UserHomeDir()
	agentOpt := ""
	for _, line := range strings.Split(out, "\n") {
		k, v, _ := strings.Cut(strings.TrimSpace(line), " ")
		switch k {
		case "identityagent":
			agentOpt = v
		case "identityfile":
			f := v
			if rest, ok := strings.CutPrefix(f, "~/"); ok {
				f = filepath.Join(home, rest)
			}
			if isFile(f) {
				p.KeyFiles = append(p.KeyFiles, f)
			}
		}
	}
	sock := ""
	switch agentOpt {
	case "none":
		p.Note = "ssh_config says IdentityAgent none"
		return p
	case "", "SSH_AUTH_SOCK":
		sock = os.Getenv("SSH_AUTH_SOCK")
	default:
		p.ConfigAgent = true
		p.GitSSH = gitSSHCommand()
		sock = os.ExpandEnv(strings.Replace(agentOpt, "~", home, 1))
	}
	if sock == "" {
		p.Note = "no agent: SSH_AUTH_SOCK isn't set and ssh_config names none"
		return p
	}
	if isPrfectAgent(sock) {
		p.Note = "SSH_AUTH_SOCK is prfect's own agent: run this outside a prfect session"
		return p
	}
	if fi, err := os.Stat(sock); err != nil || fi.Mode()&os.ModeSocket == 0 {
		p.Agent, p.Note = sock, "the agent's socket isn't there"
		return p
	}
	p.Agent = sock
	p.Backend = agentSocket{agentName(sock), sock}
	p.BackendName = p.Backend.Name()
	return p
}

// ghGitProtocol is gh's git_protocol for host: its per-host setting, else
// its global one, else https (gh's default).
func ghGitProtocol(host string) string {
	dir := os.Getenv("GH_CONFIG_DIR")
	if dir == "" {
		if x := os.Getenv("XDG_CONFIG_HOME"); x != "" {
			dir = filepath.Join(x, "gh")
		} else {
			home, _ := os.UserHomeDir()
			dir = filepath.Join(home, ".config", "gh")
		}
	}
	if v := yamlValue(filepath.Join(dir, "hosts.yml"), host, "git_protocol"); v != "" {
		return v
	}
	if v := yamlValue(filepath.Join(dir, "config.yml"), "", "git_protocol"); v != "" {
		return v
	}
	return "https"
}

// yamlValue reads key from gh's simple YAML: at the top level (section ""),
// or directly under section. Enough for gh's two files, no YAML library.
func yamlValue(path, section, key string) string {
	f, err := os.Open(path)
	if err != nil {
		return ""
	}
	defer f.Close()
	in := section == ""
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		line := sc.Text()
		if strings.TrimSpace(line) == "" || strings.HasPrefix(strings.TrimSpace(line), "#") {
			continue
		}
		indent := len(line) - len(strings.TrimLeft(line, " "))
		k, v, ok := strings.Cut(strings.TrimSpace(line), ":")
		if !ok {
			continue
		}
		if section != "" && indent == 0 {
			in = k == section
			continue
		}
		if in && k == key && (section == "" && indent == 0 || section != "" && indent > 0) {
			return strings.Trim(strings.TrimSpace(v), `"'`)
		}
	}
	return ""
}

// ---- the agent a session gets ----

// sshGate is a session's agent: one socket per pane, so a signature knows
// which pane asked, in front of one backend.
type sshGate struct {
	b           *broker
	backend     sshBackend
	configAgent bool
	gitSSH      string // the ssh command git would run ("" plain ssh)
	ctx         context.Context
	cancel      context.CancelFunc // close: requests waiting on you end
	mu          sync.Mutex
	closed      bool
	socks       map[string]net.Listener // block -> its socket
	conns       map[io.Closer]bool      // open agent connections, both ends: close ends them
	keys        map[string]*known       // fingerprint -> the key, as a known
	used        map[string]bool         // pane, key and destination signed for (firstUse)
}

// sshDir holds the agent sockets. Short: a Unix socket's path is at most
// 104 bytes on macOS. A test replaces it.
var sshDir = func() string { return filepath.Join(configDir(), "ssh") }

// isPrfectAgent says whether sock is one of prfect's own agent sockets.
func isPrfectAgent(sock string) bool {
	return strings.HasPrefix(sock, sshDir()+string(filepath.Separator))
}

// sshAuthSock is block's agent socket, made on first use. "" without a
// backend.
func (b *broker) sshAuthSock(block string) string {
	b.mu.Lock()
	g := b.ssh
	b.mu.Unlock()
	if g == nil {
		return ""
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.closed {
		return ""
	}
	h := sha256.Sum256([]byte(b.session.SessionID + "\x00" + b.pass + "\x00" + block))
	path := filepath.Join(sshDir(), fmt.Sprintf("%x.sock", h[:6]))
	if _, ok := g.socks[block]; ok {
		return path
	}
	os.MkdirAll(sshDir(), 0o700)
	os.Remove(path)
	ln, err := net.Listen("unix", path)
	if err != nil {
		b.logf(false, "no SSH agent for this pane: %v", err)
		return ""
	}
	os.Chmod(path, 0o600)
	g.socks[block] = ln
	go g.serve(ln, block)
	return path
}

// useSSH puts an agent in front of backend for this session's panes.
// When ssh_config names an IdentityAgent, which ssh prefers to
// SSH_AUTH_SOCK, git is told to use the session's (sshEnv).
func (b *broker) useSSH(backend sshBackend, p sshPlan) {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.ssh == nil && backend != nil {
		ctx, cancel := context.WithCancel(context.Background())
		b.ssh = &sshGate{b: b, backend: backend, configAgent: p.ConfigAgent, gitSSH: p.GitSSH, ctx: ctx, cancel: cancel,
			socks: map[string]net.Listener{}, conns: map[io.Closer]bool{}, keys: map[string]*known{}}
	}
}

// sshEnv is what a pane needs to use the session's agent: SSH_AUTH_SOCK,
// and, when ssh_config names an IdentityAgent (which ssh would use
// instead), a GIT_SSH_COMMAND that points ssh back at it: your global
// core.sshCommand with the option added, else plain ssh. (The shell hooks
// add it to a GIT_SSH_COMMAND the pane already had, and restore that when
// the broker goes.) Plain ssh still follows your ssh_config:
// PRFECT_SSH_AUTH_SOCK is there for a Match block (prfect ssh status
// shows it).
func (b *broker) sshEnv(block string) []string {
	sock := b.sshAuthSock(block)
	if sock == "" {
		return nil
	}
	env := []string{"SSH_AUTH_SOCK=" + sock, "PRFECT_SSH_AUTH_SOCK=" + sock}
	if b.ssh.configAgent {
		env = append(env, "GIT_SSH_COMMAND="+cmpStr(b.ssh.gitSSH, "ssh")+" "+sshAgentOpt)
	}
	return env
}

// sshAgentOpt points ssh at SSH_AUTH_SOCK, over ssh_config's IdentityAgent.
const sshAgentOpt = "-o IdentityAgent=SSH_AUTH_SOCK"

func (b *broker) sshBackendName() string {
	b.mu.Lock()
	g := b.ssh
	b.mu.Unlock()
	if g == nil {
		return "your SSH agent"
	}
	return g.backend.Name()
}

// decideSSH waits for your answer to one SSH key's request: a deny, or an
// approval the approver signs with Touch ID, which is checked against the
// approver's key, the one your tab allowed. It returns the lease's length
// (0: the session).
func (b *broker) decideSSH(k *known, p *pendingGrant) (time.Duration, error) {
	t := time.NewTimer(askTimeout)
	defer t.Stop()
	for {
		select {
		case <-t.C:
			return 0, errAskTimeout
		case ch := <-p.decide:
			if ch.ttl == 0 {
				if ch.done != nil {
					ch.done(nil)
				}
				return 0, errDenied{"in prfect"}
			}
			err := b.approveSSH(k, p.req.Repo, ch)
			if ch.done != nil {
				ch.done(err)
			}
			if err != nil {
				continue // say why in the pane, and wait for another answer
			}
			if ch.ttl < 0 {
				return 0, nil
			}
			return ch.ttl, nil
		}
	}
}

// approveSSH has the approver sign this approval, as it signs one for your
// tab (approve.go), and checks the signature itself: nothing else vouches
// for an SSH approval.
func (b *broker) approveSSH(k *known, dest string, ch paneChoice) error {
	b.mu.Lock()
	ak := b.approver
	b.mu.Unlock()
	if ak == nil {
		return errors.New("approving an SSH key needs Touch ID: this Mac's, or one forwarded with prfect rex approve")
	}
	msg := approvalMsg("ssh", newNonce(), k.ID, "ssh:"+strings.ReplaceAll(dest, " ", "_"), ch.ttl)
	what := ch.what
	if _, remote := ak.(*remoteApprover); !remote {
		a, _ := parseApproval(msg)
		what, _ = approvalReason(a, ch.what) // a forwarded approver words its own prompt
	}
	sig, err := ak.SignFor(msg, what)
	if err != nil {
		return err
	}
	if !verifyDeviceSig(ak.Public(), msg, sig) {
		return errors.New("the approver's signature doesn't check out")
	}
	return nil
}

// cachedSSHPlan is detectSSH for github.com, looked at again at most once
// a minute (each session start asks).
func cachedSSHPlan() sshPlan {
	sshPlanCache.Lock()
	defer sshPlanCache.Unlock()
	if time.Since(sshPlanCache.at) > time.Minute {
		sshPlanCache.p, sshPlanCache.at = detectSSH("github.com"), time.Now()
	}
	return sshPlanCache.p
}

var sshPlanCache struct {
	sync.Mutex
	at time.Time
	p  sshPlan
}

// close ends the session's agent: its sockets, the connections they
// accepted (a pane's ssh, and the backend each one dialed), and any
// signature waiting on you. Nothing opens again after.
func (g *sshGate) close() {
	g.mu.Lock()
	defer g.mu.Unlock()
	g.closed = true
	if g.cancel != nil {
		g.cancel()
	}
	for _, ln := range g.socks {
		os.Remove(ln.Addr().String())
		ln.Close()
	}
	g.socks = map[string]net.Listener{}
	for c := range g.conns {
		c.Close()
	}
	g.conns = map[io.Closer]bool{}
}

// track keeps c until untrack, or closes it now if the gate is closed.
func (g *sshGate) track(c io.Closer) bool {
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.closed {
		c.Close()
		return false
	}
	g.conns[c] = true
	return true
}

func (g *sshGate) untrack(c io.Closer) {
	g.mu.Lock()
	delete(g.conns, c)
	g.mu.Unlock()
	c.Close()
}

func (g *sshGate) serve(ln net.Listener, block string) {
	for {
		c, err := ln.Accept()
		if err != nil {
			return
		}
		go func() {
			if !g.track(c) {
				return
			}
			defer g.untrack(c)
			if uc, ok := c.(*net.UnixConn); ok {
				if uid, err := peerUID(uc); err != nil || uid != os.Getuid() {
					return
				}
			}
			up, closer, err := g.backend.Open()
			if err != nil {
				g.b.logf(false, "SSH: %v", err)
				return
			}
			if !g.track(closer) {
				return
			}
			defer g.untrack(closer)
			agent.ServeAgent(&gatedAgent{g: g, block: block, up: up}, c)
		}()
	}
}

// key is the known a public key is approved as: one per key, named by its
// comment in the backend. Whether it requires approval is read once per
// session; a policy file prfect can't read is an error, never "no".
func (g *sshGate) key(pub ssh.PublicKey, comment string) (*known, error) {
	fp := ssh.FingerprintSHA256(pub)
	g.mu.Lock()
	defer g.mu.Unlock()
	if k := g.keys[fp]; k != nil {
		return k, nil
	}
	ask, err := sshRequiresApproval(fp)
	if err != nil {
		return nil, err
	}
	h := sha256.Sum256([]byte(fp))
	// Negative: never one of your vault's ids.
	id := -int64(binary.BigEndian.Uint64(h[:8]) >> 1)
	name := "SSH key " + cmpStr(comment, fp)
	k := &known{catalogEntry: catalogEntry{ID: id, Name: name, Hosts: []string{}, Kind: sshKeyKind, RequireApproval: ask}, shape: &credential{}}
	g.keys[fp] = k
	return k, nil
}

// sshPolicy is which SSH keys wait for your OK: by SHA256 fingerprint.
// Every other key signs as its own agent allows.
type sshPolicy struct {
	RequireApproval []string `json:"require_approval"`
}

// sshPolicyPath holds it. A test replaces it.
var sshPolicyPath = func() string { return filepath.Join(configDir(), "ssh.json") }

// readSSHPolicy reads it. No file means no key requires approval; any
// other failure is an error, so a key you marked never signs unasked
// because the file couldn't be read.
func readSSHPolicy() (sshPolicy, error) {
	var p sshPolicy
	b, err := os.ReadFile(sshPolicyPath())
	if errors.Is(err, os.ErrNotExist) {
		return p, nil
	}
	if err == nil {
		err = json.Unmarshal(b, &p)
	}
	if err != nil {
		return p, fmt.Errorf("can't read which SSH keys need your OK (%s): %v", sshPolicyPath(), err)
	}
	return p, nil
}

func sshRequiresApproval(fp string) (bool, error) {
	p, err := readSSHPolicy()
	return slices.Contains(p.RequireApproval, fp), err
}

var sshPolicyMu sync.Mutex

// setSSHRequireApproval changes the policy file, replacing it whole (a
// rename), so a session never reads half of it.
func setSSHRequireApproval(fp string, on bool) error {
	sshPolicyMu.Lock()
	defer sshPolicyMu.Unlock()
	p, err := readSSHPolicy()
	if err != nil {
		return err
	}
	p.RequireApproval = slices.DeleteFunc(p.RequireApproval, func(s string) bool { return s == fp })
	if on {
		p.RequireApproval = append(p.RequireApproval, fp)
	}
	b, _ := json.MarshalIndent(p, "", "  ")
	path := sshPolicyPath()
	os.MkdirAll(filepath.Dir(path), 0o700)
	f, err := os.CreateTemp(filepath.Dir(path), ".ssh-*.json")
	if err != nil {
		return err
	}
	defer os.Remove(f.Name())
	if _, err = f.Write(append(b, '\n')); err == nil {
		err = f.Chmod(0o600)
	}
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	if err != nil {
		return err
	}
	return os.Rename(f.Name(), path)
}

func cmpStr(a, b string) string {
	if a != "" {
		return a
	}
	return b
}

// gatedAgent is one agent connection: what ssh bound it to, and the
// backend it signs with once you approve.
type gatedAgent struct {
	g        *sshGate
	block    string
	up       agent.ExtendedAgent
	dest     string   // where the signature is for: "github.com", or a host key
	sessions [][]byte // the session ids ssh bound this connection to, each checked against its host key
}

var errAgentReadOnly = errors.New("prfect's SSH agent doesn't change keys: do that in the agent that holds them")

func (a *gatedAgent) List() ([]*agent.Key, error)    { return a.up.List() }
func (a *gatedAgent) Add(agent.AddedKey) error       { return errAgentReadOnly }
func (a *gatedAgent) Remove(ssh.PublicKey) error     { return errAgentReadOnly }
func (a *gatedAgent) RemoveAll() error               { return errAgentReadOnly }
func (a *gatedAgent) Lock([]byte) error              { return errAgentReadOnly }
func (a *gatedAgent) Unlock([]byte) error            { return errAgentReadOnly }
func (a *gatedAgent) Signers() ([]ssh.Signer, error) { return nil, errAgentReadOnly }

func (a *gatedAgent) Sign(key ssh.PublicKey, data []byte) (*ssh.Signature, error) {
	return a.SignWithFlags(key, data, 0)
}

func (a *gatedAgent) SignWithFlags(key ssh.PublicKey, data []byte, flags agent.SignatureFlags) (*ssh.Signature, error) {
	comment := ""
	if ks, err := a.up.List(); err == nil {
		for _, k := range ks {
			if string(k.Marshal()) == string(key.Marshal()) {
				comment = k.Comment
			}
		}
	}
	k, err := a.g.key(key, comment)
	if err != nil {
		a.g.b.logf(false, "SSH: %v", err)
		return nil, err
	}
	dest := cmpStr(a.dest, "an unknown host")
	if !k.RequireApproval {
		// Its agent decides; prfect says where it went, once per pane,
		// key and destination.
		sig, err := a.up.SignWithFlags(key, data, flags)
		if a.g.firstUse(a.block, ssh.FingerprintSHA256(key), dest) {
			who := describeRequester(grantRequest{Requester: userForBlock(a.block), Pane: rexPane(a.block), Command: "ssh " + dest})
			if err != nil {
				a.g.b.logf(false, "%s didn't sign for %s (%v) ← %s", k.Name, dest, err, who)
			} else {
				a.g.b.logf(true, "%s signed for %s, by %s ← %s", k.Name, dest, a.g.backend.Name(), who)
			}
		}
		return sig, err
	}
	// A key that requires approval signs only an SSH login to the host
	// this connection is bound to: the data must be a userauth request for
	// one of the sessions ssh bound, so an approval for github.com can't
	// sign for anything else, and a connection that never binds (older
	// OpenSSH, or something that isn't ssh) gets nothing.
	if a.dest == "" {
		return nil, errSSHUnbound
	}
	if !a.boundLogin(data) {
		return nil, errSSHNotLogin
	}
	req := grantRequest{Requester: userForBlock(a.block), Pane: rexPane(a.block), Command: "ssh " + dest, Repo: dest}
	if _, err := a.g.b.acquire(a.g.ctx, k, req); err != nil {
		return nil, err
	}
	return a.up.SignWithFlags(key, data, flags)
}

var (
	errSSHUnbound  = errors.New("this key needs your OK per host, and this connection didn't say which host (session-bind, OpenSSH 8.9+)")
	errSSHNotLogin = errors.New("this key needs your OK per host, and signs only an SSH login to the host this connection is bound to")
)

// boundLogin says whether data is an SSH userauth request (RFC 4252 7:
// string session id, byte SSH_MSG_USERAUTH_REQUEST, ...) for a session
// this connection is bound to.
func (a *gatedAgent) boundLogin(data []byte) bool {
	if len(data) < 4 {
		return false
	}
	n := binary.BigEndian.Uint32(data)
	if uint64(len(data)) < 5+uint64(n) || data[4+n] != 50 {
		return false
	}
	sid := data[4 : 4+n]
	for _, s := range a.sessions {
		if string(s) == string(sid) {
			return true
		}
	}
	return false
}

// firstUse says whether this is the first signature in the session for
// this pane, key and destination: what's worth a line in the log.
func (g *sshGate) firstUse(block, key, dest string) bool {
	g.mu.Lock()
	defer g.mu.Unlock()
	u := block + "\x00" + key + "\x00" + dest
	if g.used[u] {
		return false
	}
	if g.used == nil {
		g.used = map[string]bool{}
	}
	g.used[u] = true
	return true
}

// Extension takes session-bind@openssh.com (where this connection's
// signatures are for), and passes it on: the backend may have keys
// constrained to destinations, which it checks against the binds on its own
// connection. The rest go to the backend.
func (a *gatedAgent) Extension(typ string, contents []byte) ([]byte, error) {
	if typ != "session-bind@openssh.com" {
		return a.up.Extension(typ, contents)
	}
	dest, sid, err := sessionBind(contents)
	if err != nil {
		return nil, err
	}
	if _, err := a.up.Extension(typ, contents); err != nil && !errors.Is(err, agent.ErrExtensionUnsupported) {
		return nil, err
	}
	a.sessions = append(a.sessions, sid)
	if a.dest != "" && a.dest != dest {
		// ssh -J and friends bind one connection twice: the last hop is
		// where the signature goes, and naming both is the honest label.
		dest = a.dest + " → " + dest
	}
	a.dest = dest
	return nil, nil
}

// sessionBind reads a session-bind request: the host key, the session id
// it signed (checked here), and whether it's a forwarded agent's. It names
// the host, and returns the session id.
func sessionBind(contents []byte) (string, []byte, error) {
	var m struct {
		HostKey    []byte
		SessionID  []byte
		Signature  []byte
		Forwarding bool
	}
	if err := ssh.Unmarshal(contents, &m); err != nil {
		return "", nil, err
	}
	hk, err := ssh.ParsePublicKey(m.HostKey)
	if err != nil {
		return "", nil, err
	}
	var sig ssh.Signature
	if err := ssh.Unmarshal(m.Signature, &sig); err != nil {
		return "", nil, err
	}
	if err := hk.Verify(m.SessionID, &sig); err != nil {
		return "", nil, errors.New("session-bind: the host key's signature doesn't verify")
	}
	name := hostName(hk)
	if m.Forwarding {
		name += " (forwarded)"
	}
	return name, m.SessionID, nil
}

// githubHostKeys are github.com's published SSH host keys
// (docs.github.com, "GitHub's SSH key fingerprints").
var githubHostKeys = []string{
	"AAAAC3NzaC1lZDI1NTE5AAAAIOMqqnkVzrm0SdG6UOoqKLsabgH5C9okWi0dh2l9GKJl",
	"AAAAE2VjZHNhLXNoYTItbmlzdHAyNTYAAAAIbmlzdHAyNTYAAABBBEmKSENjQEezOmxkZMy7opKgwFB9nkt5YRrYMjNuG5N87uRgg6CLrbo5wAdT/y6v0mKV0U2w0WZ2YB/++Tpockg=",
	"AAAAB3NzaC1yc2EAAAADAQABAAABgQCj7ndNxQowgcQnjshcLrqPEiiphnt+VTTvDP6mHBL9j1aNUkY4Ue1gvwnGLVlOhGeYrnZaMgRK6+PKCUXaDbC7qtbW8gIkhL7aGCsOr/C56SJMy/BCZfxd1nWzAOxSDPgVsmerOBYfNqltV9/hWCqBywINIR+5dIg6JTJ72pcEpEjcYgXkE2YEFXV1JHnsKgbLWNlhScqb2UmyRkQyytRLtL+38TGxkxCflmO+5Z8CSSNY7GidjMIZ7Q4zMjA2n1nGrlTDkzwDCsw+wqFPGQA179cnfGWOWRVruj16z6XyvxvjJwbz0wQZ75XK5tKSb7FNyeIEs4TT4jk+S4dhPeAUC5y+bDYirYgM4GC7uEnztnZyaVWQ7B381AK4Qdrwt51ZqExKbQpTUNn+EjqoTwvqNj4kqx5QUCI0ThS/YkOxJCXmPUWZbhjpCg56i+2aB6CmK2JGhn57K5mj0MNdBXA4/WnwH6XoPWJzK5Nyu2zB3nAZp+S5hpQs+p1vN1/wsjk=",
}

// knownHostsFile is read to name other hosts; a test replaces it.
var knownHostsFile = func() string {
	home, _ := os.UserHomeDir()
	return filepath.Join(home, ".ssh", "known_hosts")
}

// hostName names a host key: github.com, else its first plain (unhashed)
// name in known_hosts, else its fingerprint.
func hostName(hk ssh.PublicKey) string {
	b64 := base64.StdEncoding.EncodeToString(hk.Marshal())
	for _, k := range githubHostKeys {
		if k == b64 {
			return "github.com"
		}
	}
	if f, err := os.Open(knownHostsFile()); err == nil {
		defer f.Close()
		sc := bufio.NewScanner(f)
		sc.Buffer(make([]byte, 64<<10), 1<<20)
		for sc.Scan() {
			fs := strings.Fields(sc.Text())
			if len(fs) > 0 && strings.HasPrefix(fs[0], "@") {
				if fs[0] != "@cert-authority" {
					continue // @revoked
				}
				fs = fs[1:]
			}
			if len(fs) < 3 || fs[2] != b64 || strings.HasPrefix(fs[0], "|") {
				continue
			}
			name := strings.Split(fs[0], ",")[0]
			if h, port, err := net.SplitHostPort(strings.Trim(name, "[]")); err == nil && strings.HasPrefix(name, "[") {
				name = h + ":" + port
			}
			return name
		}
	}
	return "host " + ssh.FingerprintSHA256(hk)
}

// cleanSSHDir removes agent sockets nobody serves any more (an earlier
// prfectd's).
func cleanSSHDir() {
	socks, _ := filepath.Glob(filepath.Join(sshDir(), "*.sock"))
	for _, s := range socks {
		if c, err := net.Dial("unix", s); err == nil {
			c.Close()
			continue
		}
		os.Remove(s)
	}
}

// ---- prfect ssh ----

func sshCommand() *cobra.Command {
	c := &cobra.Command{
		Use:   "ssh",
		Short: "SSH keys through prfect, in a Rex session",
		Long: `A prfect session's panes get an SSH agent of prfect's (SSH_AUTH_SOCK) in front
of where your keys live: Secretive, 1Password or an ssh-agent, found the way
ssh finds it (ssh -G github.com). Keys sign as the agent that holds them
allows: Secretive already asks for Touch ID or needs your Mac unlocked, so
prfect doesn't ask again, and logs where each key signed for.

A key you mark with "prfect ssh require-approval" also waits for your OK per
destination (github.com, or a host in your known_hosts), with Touch ID, for 15
minutes, an hour or the session, like a credential that requires approval.`,
		GroupID: "vault",
	}
	c.AddCommand(sshStatusCommand(), sshRequireApprovalCommand())
	return c
}

func sshRequireApprovalCommand() *cobra.Command {
	c := &cobra.Command{
		Use:   "require-approval <key>",
		Short: "Make a Rex session ask you before an SSH key signs (or --off to stop asking)",
		Long: `The key is its SHA256 fingerprint, or its name in your agent (what prfect ssh
status lists). Sessions started after this ask for it; one that's running
keeps what it saw when the key was first used.`,
		Args: cobra.ExactArgs(1),
	}
	off := c.Flags().Bool("off", false, "stop asking: the key signs as its agent allows")
	c.RunE = func(_ *cobra.Command, args []string) error {
		fp := args[0]
		if !strings.HasPrefix(fp, "SHA256:") {
			if s := os.Getenv("PRFECT_SSH_AUTH_SOCK"); s != "" && os.Getenv("SSH_AUTH_SOCK") == s {
				os.Unsetenv("SSH_AUTH_SOCK")
			}
			// The agent a session would sign with: the forwarded one first.
			be := preferForwarded{detectSSH("github.com").Backend}
			up, closer, err := be.Open()
			if err != nil {
				return fmt.Errorf("no SSH agent to look %q up in (%v): give its SHA256 fingerprint", fp, err)
			}
			ks, _ := up.List()
			closer.Close()
			var found []string
			for _, k := range ks {
				if k.Comment == fp {
					found = append(found, ssh.FingerprintSHA256(k))
				}
			}
			if len(found) != 1 {
				return fmt.Errorf("%d keys in %s are named %q: give its SHA256 fingerprint (prfect ssh status)", len(found), be.Name(), fp)
			}
			fp = found[0]
		}
		if err := setSSHRequireApproval(fp, !*off); err != nil {
			return err
		}
		if *off {
			fmt.Fprintf(stdout, "%s %s signs as its agent allows, without asking you\n", okStyle.Render("●"), fp)
		} else {
			fmt.Fprintf(stdout, "%s %s waits for your OK in new sessions, per destination\n", okStyle.Render("●"), fp)
		}
		return nil
	}
	return c
}

func sshStatusCommand() *cobra.Command {
	c := &cobra.Command{Use: "status [host]", Short: "Where your SSH keys are, and what a prfect session does with them", Args: cobra.MaximumNArgs(1)}
	asJSON := c.Flags().Bool("json", false, "print JSON")
	c.Run = func(_ *cobra.Command, args []string) {
		host := "github.com"
		if len(args) == 1 {
			host = args[0]
		}
		// Outside a session's environment, so SSH_AUTH_SOCK is yours.
		if s := os.Getenv("PRFECT_SSH_AUTH_SOCK"); s != "" && os.Getenv("SSH_AUTH_SOCK") == s {
			os.Unsetenv("SSH_AUTH_SOCK")
		}
		p := detectSSH(host)
		if *asJSON {
			json.NewEncoder(os.Stdout).Encode(p)
			return
		}
		fmt.Fprintf(stdout, "%s\n", boldStyle.Render("SSH to "+host))
		// What a session signs with: a forward from your Mac first.
		be := preferForwarded{p.Backend}.current()
		if be == nil {
			fmt.Fprintf(stdout, "  %s no agent prfect can sit in front of: %s\n", warnStyle.Render("◆"), p.Note)
		} else {
			fmt.Fprintf(stdout, "  %s keys: %s %s\n", okStyle.Render("●"), boldStyle.Render(be.Name()), dimStyle.Render(be.Where()))
			if up, closer, err := be.Open(); err != nil {
				fmt.Fprintf(stdout, "    %s\n", warnStyle.Render(err.Error()))
			} else {
				ks, _ := up.List()
				closer.Close()
				for _, k := range ks {
					fp := ssh.FingerprintSHA256(k)
					how := "signs as its agent allows"
					if ask, err := sshRequiresApproval(fp); err != nil {
						how = err.Error()
					} else if ask {
						how = "asks you first, per host (prfect ssh require-approval --off undoes it)"
					}
					fmt.Fprintf(stdout, "    %s %s %s\n", k.Comment, dimStyle.Render(fp), dimStyle.Render("· "+how))
				}
			}
			fmt.Fprintf(stdout, "  %s a prfect session's panes get prfect's agent in front of it (SSH_AUTH_SOCK)\n", okStyle.Render("●"))
		}
		if p.ConfigAgent {
			fmt.Fprintf(stdout, "  %s your ssh_config names an IdentityAgent, which ssh prefers to SSH_AUTH_SOCK:\n", dimStyle.Render("○"))
			fmt.Fprintf(stdout, "    git goes through prfect anyway (the session sets GIT_SSH_COMMAND). For plain ssh too,\n")
			fmt.Fprintf(stdout, "    put this in ~/.ssh/config above the block that sets IdentityAgent:\n\n")
			fmt.Fprintf(stdout, "      Match exec \"test -n \\\"$PRFECT_SSH_AUTH_SOCK\\\"\"\n        IdentityAgent SSH_AUTH_SOCK\n\n")
		}
		if len(p.KeyFiles) > 0 {
			fmt.Fprintf(stdout, "  %s key files ssh would also try, which prfect doesn't cover yet: %s\n", warnStyle.Render("◆"), strings.Join(p.KeyFiles, ", "))
		}
		if host == "github.com" {
			switch p.GitProtocol {
			case "ssh":
				fmt.Fprintf(stdout, "  %s gh uses SSH for git: clones and pushes go through prfect's agent\n", okStyle.Render("●"))
			default:
				fmt.Fprintf(stdout, "  %s gh uses HTTPS for git (%s): new clones use your GitHub token, which prfect lends\n", okStyle.Render("●"), p.GitProtocol)
				fmt.Fprintf(stdout, "    one repository at a time; a remote that's git@github.com: goes through prfect's agent\n")
			}
		}
	}
	return c
}
