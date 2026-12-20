package main

import (
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"
	"golang.org/x/crypto/ssh/agent"
)

// keyringBackend is a backend holding keys in memory, as Secretive would.
type keyringBackend struct{ kr agent.Agent }

func (k keyringBackend) Name() string  { return "Test agent" }
func (k keyringBackend) Where() string { return "memory" }
func (k keyringBackend) Open() (agent.ExtendedAgent, io.Closer, error) {
	return k.kr.(agent.ExtendedAgent), nopCloser{}, nil
}

type nopCloser struct{}

func (nopCloser) Close() error { return nil }

// sshTestBroker is a session broker with an SSH gate in front of a keyring
// holding one key, and an approver; it returns an agent client for a pane.
// ask: the key requires approval (prfect ssh require-approval).
func sshTestBroker(t *testing.T, approver, ask bool) (*broker, agent.ExtendedAgent, ssh.PublicKey) {
	t.Helper()
	dir, err := os.MkdirTemp("", "pss")
	must(t, err)
	t.Cleanup(func() { os.RemoveAll(dir) })
	old, oldPolicy := sshDir, sshPolicyPath
	sshDir = func() string { return dir }
	sshPolicyPath = func() string { return filepath.Join(dir, "ssh.json") }
	t.Cleanup(func() { sshDir, sshPolicyPath = old, oldPolicy })

	kr := agent.NewKeyring()
	_, priv, _ := ed25519.GenerateKey(rand.Reader)
	must(t, kr.Add(agent.AddedKey{PrivateKey: priv, Comment: "work@laptop"}))
	signer, _ := ssh.NewSignerFromKey(priv)
	if ask {
		must(t, setSSHRequireApproval(ssh.FingerprintSHA256(signer.PublicKey()), true))
	}

	b := newSessionBroker(rexInfo{SessionID: "session:test", Session: "test"}, nil, nil, "pw")
	if approver {
		k, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		ak := testApprover{&fileKey{k}}
		b.setApprover(ak, approverIdentity{Pub: b64u(ak.Public()), Label: "laptop"})
	}
	b.useSSH(keyringBackend{kr}, sshPlan{ConfigAgent: true})
	t.Cleanup(b.ssh.close)
	env := b.sshEnv("")
	if len(env) != 3 || !strings.HasPrefix(env[0], "SSH_AUTH_SOCK=") || env[2] != "GIT_SSH_COMMAND=ssh -o IdentityAgent=SSH_AUTH_SOCK" {
		t.Fatalf("env: %q", env)
	}
	c, err := net.Dial("unix", strings.TrimPrefix(env[0], "SSH_AUTH_SOCK="))
	must(t, err)
	t.Cleanup(func() { c.Close() })
	return b, agent.NewClient(c), signer.PublicKey()
}

// signAsync signs on another goroutine, as ssh waits on the agent.
func signAsync(a agent.ExtendedAgent, key ssh.PublicKey, data []byte) chan error {
	done := make(chan error, 1)
	go func() {
		sig, err := a.Sign(key, data)
		if err == nil {
			err = key.Verify(data, sig)
		}
		done <- err
	}()
	return done
}

// waitPending returns the request waiting for an answer, once there is one.
func waitPending(t *testing.T, b *broker) *pendingGrant {
	t.Helper()
	for i := 0; i < 500; i++ {
		b.mu.Lock()
		for _, p := range b.pending {
			b.mu.Unlock()
			return p
		}
		b.mu.Unlock()
		time.Sleep(5 * time.Millisecond)
	}
	t.Fatal("nothing waited for an answer")
	return nil
}

// bindTo binds the agent connection to a host key, as ssh does, and
// returns the session id it bound.
func bindTo(t *testing.T, a agent.ExtendedAgent, host ssh.Signer, forwarding bool) ([]byte, error) {
	t.Helper()
	sid := make([]byte, 32)
	rand.Read(sid)
	sig, err := host.Sign(rand.Reader, sid)
	must(t, err)
	msg := ssh.Marshal(struct {
		HostKey, SessionID, Signature []byte
		Forwarding                    bool
	}{host.PublicKey().Marshal(), sid, ssh.Marshal(sig), forwarding})
	_, err = a.Extension("session-bind@openssh.com", msg)
	return sid, err
}

// userauth is what ssh asks the agent to sign to log in (RFC 4252 7).
func userauth(sid []byte, key ssh.PublicKey) []byte {
	return ssh.Marshal(struct {
		SessionID         []byte
		Type              byte
		User, Service, PK string
		HasSig            bool
		Alg               string
		Key               []byte
	}{sid, 50, "git", "ssh-connection", "publickey", true, key.Type(), key.Marshal()})
}

// testHost is a host key named in a known_hosts file the test uses.
func testHost(t *testing.T, name string) ssh.Signer {
	t.Helper()
	_, hpriv, _ := ed25519.GenerateKey(rand.Reader)
	host, _ := ssh.NewSignerFromKey(hpriv)
	kh := filepath.Join(t.TempDir(), "known_hosts")
	must(t, os.WriteFile(kh, []byte(name+" "+string(ssh.MarshalAuthorizedKey(host.PublicKey()))), 0o600))
	oldKH := knownHostsFile
	knownHostsFile = func() string { return kh }
	t.Cleanup(func() { knownHostsFile = oldKH })
	return host
}

// Listing passes through; a signature waits for your OK, then the lease
// covers that key and destination, and another destination asks again.
func TestSSHAgentSignsOnceApproved(t *testing.T) {
	b, a, key := sshTestBroker(t, true, true)
	ks, err := a.List()
	if err != nil || len(ks) != 1 || ks[0].Comment != "work@laptop" {
		t.Fatalf("list: %v %v", ks, err)
	}

	_, hpriv, _ := ed25519.GenerateKey(rand.Reader)
	host, _ := ssh.NewSignerFromKey(hpriv)
	kh := filepath.Join(t.TempDir(), "known_hosts")
	must(t, os.WriteFile(kh, []byte("|1|hashed= ssh-ed25519 AAAA\nbuild.example,10.0.0.5 "+host.PublicKey().Type()+" "+base64.StdEncoding.EncodeToString(host.PublicKey().Marshal())+"\n"), 0o600))
	oldKH := knownHostsFile
	knownHostsFile = func() string { return kh }
	defer func() { knownHostsFile = oldKH }()
	sid, err := bindTo(t, a, host, false)
	must(t, err)

	done := signAsync(a, key, userauth(sid, key))
	p := waitPending(t, b)
	if !p.k.isSSH() || p.req.Repo != "build.example" || p.k.Name != "SSH key work@laptop" || p.req.Command != "ssh build.example" {
		t.Fatalf("waiting on %+v for %q (%q)", p.k.catalogEntry, p.req.Repo, p.req.Command)
	}
	select {
	case err := <-done:
		t.Fatalf("signed before an answer: %v", err)
	case <-time.After(20 * time.Millisecond):
	}
	b.answer(p, 15*time.Minute)
	if err := <-done; err != nil {
		t.Fatalf("approved, but: %v", err)
	}
	b.mu.Lock()
	l := b.leases[leaseKey(p.k, "build.example")]
	b.mu.Unlock()
	if l == nil || l.until.IsZero() {
		t.Fatalf("no 15-minute lease: %+v", l)
	}

	// The lease covers the next login without asking.
	if err := <-signAsync(a, key, userauth(sid, key)); err != nil {
		t.Fatal(err)
	}
	// It signs only a login for the session this connection is bound to.
	if err := <-signAsync(a, key, []byte("anything else")); err == nil {
		t.Fatal("signed arbitrary data under a host's lease")
	}
	other := make([]byte, 32)
	if err := <-signAsync(a, key, userauth(other, key)); err == nil {
		t.Fatal("signed a login for a session nobody bound")
	}

	// A connection that never binds gets nothing, and nothing waits on you.
	c2, err := net.Dial("unix", strings.TrimPrefix(b.sshEnv("")[0], "SSH_AUTH_SOCK="))
	must(t, err)
	defer c2.Close()
	a2 := agent.NewClient(c2)
	if err := <-signAsync(a2, key, userauth(sid, key)); err == nil || !strings.Contains(err.Error(), "agent") {
		// The agent protocol carries only "failure"; the pane's log says why.
		t.Fatalf("unbound connection: %v", err)
	}

	// Another host asks again, and a deny refuses it.
	sid3, err := bindTo(t, a2, testHost(t, "other.example"), false)
	must(t, err)
	done = signAsync(a2, key, userauth(sid3, key))
	p = waitPending(t, b)
	if p.req.Repo != "other.example" {
		t.Fatalf("second host waits on %q", p.req.Repo)
	}
	b.answer(p, 0)
	if err := <-done; err == nil {
		t.Fatal("signed after a deny")
	}
}

// Without an approver an approval can't be given: the pane says why, and
// the request still waits (a deny or a timeout ends it).
func TestSSHAgentNeedsAnApprover(t *testing.T) {
	b, a, key := sshTestBroker(t, false, true)
	sid, err := bindTo(t, a, testHost(t, "build.example"), false)
	must(t, err)
	done := signAsync(a, key, userauth(sid, key))
	p := waitPending(t, b)
	b.answer(p, time.Hour)
	b.mu.Lock()
	touch := p.touch
	b.mu.Unlock()
	if !strings.Contains(touch, "Touch ID") {
		t.Fatalf("pane says %q", touch)
	}
	b.answer(p, 0)
	if err := <-done; err == nil {
		t.Fatal("signed without an approver")
	}
}

// A session-bind whose signature doesn't verify is refused, and nothing
// changes keys through prfect's agent.
func TestSSHAgentRefusesBadBindsAndChanges(t *testing.T) {
	_, a, key := sshTestBroker(t, true, true)
	_, hpriv, _ := ed25519.GenerateKey(rand.Reader)
	host, _ := ssh.NewSignerFromKey(hpriv)
	_, other, _ := ed25519.GenerateKey(rand.Reader)
	liar, _ := ssh.NewSignerFromKey(other)
	sid := []byte("session")
	sig, _ := liar.Sign(rand.Reader, sid)
	msg := ssh.Marshal(struct {
		HostKey, SessionID, Signature []byte
		Forwarding                    bool
	}{host.PublicKey().Marshal(), sid, ssh.Marshal(sig), false})
	if _, err := a.Extension("session-bind@openssh.com", msg); err == nil {
		t.Fatal("took a bind signed by another key")
	}
	if a.Remove(key) == nil || a.RemoveAll() == nil || a.Lock([]byte("p")) == nil {
		t.Fatal("prfect's agent changed keys")
	}
}

// github.com is named by its published host keys, whatever known_hosts says.
func TestHostNameGitHub(t *testing.T) {
	b, _ := base64.StdEncoding.DecodeString(githubHostKeys[0])
	k, err := ssh.ParsePublicKey(b)
	must(t, err)
	if got := hostName(k); got != "github.com" {
		t.Fatalf("got %q", got)
	}
}

// detectSSH finds the agent the way ssh would, and gh's protocol.
func TestDetectSSH(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("GH_CONFIG_DIR", filepath.Join(home, "gh"))
	sock := filepath.Join(home, "Library/Containers/com.maxgoedjen.Secretive.SecretAgent/Data/socket.ssh")
	must(t, os.MkdirAll(filepath.Dir(sock), 0o700))
	dir, _ := os.MkdirTemp("", "pss")
	defer os.RemoveAll(dir)
	short := filepath.Join(dir, "s")
	ln, err := net.Listen("unix", short)
	must(t, err)
	defer ln.Close()
	must(t, os.Symlink(short, sock))
	must(t, os.MkdirAll(filepath.Join(home, ".ssh"), 0o700))
	must(t, os.WriteFile(filepath.Join(home, ".ssh/id_ed25519"), []byte("k"), 0o600))

	old := sshG
	defer func() { sshG = old }()
	sshG = func(string) (string, error) {
		return "user git\nidentityagent " + sock + "\nidentityfile ~/.ssh/id_rsa\nidentityfile ~/.ssh/id_ed25519\n", nil
	}
	must(t, os.MkdirAll(filepath.Join(home, "gh"), 0o700))
	must(t, os.WriteFile(filepath.Join(home, "gh/config.yml"), []byte("version: 1\ngit_protocol: https\naliases:\n    co: pr checkout\n"), 0o600))
	must(t, os.WriteFile(filepath.Join(home, "gh/hosts.yml"), []byte("github.com:\n    git_protocol: ssh\n    user: me\n"), 0o600))

	p := detectSSH("github.com")
	if p.Backend == nil || p.Backend.Name() != "Secretive" || !p.ConfigAgent || p.GitProtocol != "ssh" ||
		len(p.KeyFiles) != 1 || filepath.Base(p.KeyFiles[0]) != "id_ed25519" {
		t.Fatalf("got %+v", p)
	}
	if ghGitProtocol("ghe.example") != "https" {
		t.Fatal("another host: the global setting")
	}

	sshG = func(string) (string, error) { return "identityagent none\n", nil }
	if p := detectSSH("github.com"); p.Backend != nil {
		t.Fatalf("IdentityAgent none: got %+v", p)
	}
	t.Setenv("SSH_AUTH_SOCK", filepath.Join(sshDir(), "abc.sock"))
	sshG = func(string) (string, error) { return "user git\n", nil }
	if p := detectSSH("github.com"); p.Backend != nil {
		t.Fatalf("prfect's own agent as the backend: %+v", p)
	}
}

// PRFECT_SSH_E2E=<repository> runs git push -u origin HEAD there through
// prfect's agent in front of your real one (Secretive), approved by a
// software approver: the whole path but your finger.
func TestSSHPushThroughRealAgent(t *testing.T) {
	repo := os.Getenv("PRFECT_SSH_E2E")
	if repo == "" {
		t.Skip("PRFECT_SSH_E2E=<repository> pushes it through your real agent")
	}
	sb, configAgent := sessionSSH()
	if sb == nil {
		t.Fatal("no SSH agent here and none forwarded")
	}
	t.Logf("signing with %s (%s)", sb.Name(), sb.Where())
	dir, err := os.MkdirTemp("", "pss")
	must(t, err)
	defer os.RemoveAll(dir)
	old := sshDir
	sshDir = func() string { return dir }
	defer func() { sshDir = old }()

	b := newSessionBroker(rexInfo{SessionID: "session:e2e", Session: "e2e"}, nil, nil, "pw")
	k, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	ak := testApprover{&fileKey{k}}
	b.setApprover(ak, approverIdentity{Pub: b64u(ak.Public()), Label: "test approver"})
	oldPolicy := sshPolicyPath
	sshPolicyPath = func() string { return filepath.Join(dir, "ssh.json") } // nothing asks: the agent decides
	defer func() { sshPolicyPath = oldPolicy }()
	b.useSSH(sb, configAgent)
	defer b.ssh.close()

	cmd := exec.Command("git", "-C", repo, "push", "-u", "origin", "HEAD")
	for _, kv := range os.Environ() {
		if !strings.HasPrefix(kv, "SSH_AUTH_SOCK=") && !strings.HasPrefix(kv, "GIT_SSH_COMMAND=") {
			cmd.Env = append(cmd.Env, kv)
		}
	}
	cmd.Env = append(cmd.Env, b.sshEnv("")...)
	out := make(chan string, 1)
	go func() { o, err := cmd.CombinedOutput(); out <- fmt.Sprintf("%s(err: %v)", o, err) }()
	res := <-out
	t.Logf("git push: %s", res)
	if !strings.HasSuffix(res, "(err: <nil>)") {
		t.Fatal("push failed")
	}
	b.mu.Lock()
	for _, e := range b.events {
		t.Logf("broker: %s", e.text)
	}
	b.mu.Unlock()
}

// The agent forwarded from the Mac you're at wins over this machine's
// while it answers; when it goes, this machine's is back.
func TestSSHPrefersTheForwardedAgent(t *testing.T) {
	dir, _ := os.MkdirTemp("", "pss")
	defer os.RemoveAll(dir)
	fwd := filepath.Join(dir, "fwd.sock")
	t.Setenv("PRFECT_SSH_FORWARD_SOCK", fwd)
	local := agentSocket{"Secretive", "/nowhere"}
	b := preferForwarded{local}
	if b.Name() != "Secretive" {
		t.Fatalf("no forward: got %q", b.Name())
	}
	ln, err := net.Listen("unix", fwd)
	must(t, err)
	// A socket that's bound but doesn't answer (Rex keeps it after the
	// Mac goes) isn't used.
	if b.Where() != "/nowhere" {
		t.Fatalf("a silent forward was picked: %q", b.Where())
	}
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go agent.ServeAgent(agent.NewKeyring(), c)
		}
	}()
	if b.Where() != fwd || !strings.Contains(b.Name(), "forwarded") {
		t.Fatalf("forwarded: got %q at %q", b.Name(), b.Where())
	}
	up, closer, err := b.Open()
	must(t, err)
	if _, err := up.List(); err != nil {
		t.Fatal(err)
	}
	closer.Close()
	ln.Close()
	if b.Where() != "/nowhere" {
		t.Fatalf("forward gone: got %q", b.Where())
	}
	if _, _, err := (preferForwarded{}).Open(); err == nil || !strings.Contains(err.Error(), "prfect rex approve --ssh") {
		t.Fatalf("nothing anywhere: %v", err)
	}
}

// By default a key signs as its agent allows: nothing waits on you, and the
// log says where it went, once.
func TestSSHAgentSignsWithoutAskingByDefault(t *testing.T) {
	b, a, key := sshTestBroker(t, false, false)
	host, _ := ssh.NewSignerFromKey(ed25519.NewKeyFromSeed(make([]byte, 32)))
	dir := t.TempDir()
	kh := filepath.Join(dir, "known_hosts")
	must(t, os.WriteFile(kh, []byte("git.example.com "+string(ssh.MarshalAuthorizedKey(host.PublicKey()))), 0o600))
	oldKH := knownHostsFile
	knownHostsFile = func() string { return kh }
	defer func() { knownHostsFile = oldKH }()
	_, err := bindTo(t, a, host, false)
	must(t, err)
	for range 2 {
		sig, err := a.Sign(key, []byte("data"))
		must(t, err)
		must(t, key.Verify([]byte("data"), sig))
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	if len(b.pending) != 0 || len(b.leases) != 0 {
		t.Fatalf("nothing should wait or lease: %d pending, %d leases", len(b.pending), len(b.leases))
	}
	n := 0
	for _, e := range b.events {
		if strings.Contains(e.text, "signed for git.example.com") {
			n++
		}
	}
	if n != 1 {
		t.Fatalf("want one log line for the destination, got %d", n)
	}
}

func TestSSHRequireApprovalPolicy(t *testing.T) {
	dir := t.TempDir()
	old := sshPolicyPath
	sshPolicyPath = func() string { return filepath.Join(dir, "ssh.json") }
	defer func() { sshPolicyPath = old }()
	asks := func(fp string) bool {
		t.Helper()
		ok, err := sshRequiresApproval(fp)
		must(t, err)
		return ok
	}
	if asks("SHA256:a") {
		t.Fatal("asks by default")
	}
	must(t, setSSHRequireApproval("SHA256:a", true))
	must(t, setSSHRequireApproval("SHA256:a", true))
	must(t, setSSHRequireApproval("SHA256:b", true))
	p, _ := readSSHPolicy()
	if !asks("SHA256:a") || len(p.RequireApproval) != 2 {
		t.Fatalf("policy: %+v", p)
	}
	must(t, setSSHRequireApproval("SHA256:a", false))
	if asks("SHA256:a") || !asks("SHA256:b") {
		t.Fatalf("policy: %+v", p)
	}
	// A file that can't be read is an error, never "doesn't ask", and it
	// isn't overwritten.
	must(t, os.WriteFile(sshPolicyPath(), []byte(`{"require_approval": ["SHA256:b"`), 0o600))
	if _, err := sshRequiresApproval("SHA256:b"); err == nil {
		t.Fatal("a torn policy file read as no policy")
	}
	if setSSHRequireApproval("SHA256:c", true) == nil {
		t.Fatal("overwrote a policy file it couldn't read")
	}
}

// A marked key's signature is refused, not let through, when the policy
// file can't be read.
func TestSSHAgentFailsClosedOnABadPolicy(t *testing.T) {
	b, a, key := sshTestBroker(t, true, true)
	must(t, os.WriteFile(sshPolicyPath(), []byte("{not json"), 0o600))
	sid, err := bindTo(t, a, testHost(t, "build.example"), false)
	must(t, err)
	if err := <-signAsync(a, key, userauth(sid, key)); err == nil {
		t.Fatal("signed with an unreadable policy")
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	if len(b.pending) != 0 || len(b.leases) != 0 {
		t.Fatal("asked or leased anyway")
	}
}

// Closing the gate ends connections it already accepted, and a signature
// waiting on you; no socket opens after.
func TestSSHGateCloseEndsConnections(t *testing.T) {
	b, a, key := sshTestBroker(t, true, true)
	sid, err := bindTo(t, a, testHost(t, "build.example"), false)
	must(t, err)
	done := signAsync(a, key, userauth(sid, key))
	waitPending(t, b)
	b.ssh.close()
	select {
	case err := <-done:
		if err == nil {
			t.Fatal("signed after close")
		}
	case <-time.After(2 * time.Second):
		t.Fatal("a waiting signature outlived close")
	}
	if _, err := a.List(); err == nil {
		t.Fatal("an accepted connection still answers after close")
	}
	if s := b.sshAuthSock("another"); s != "" {
		t.Fatalf("a closed gate opened %s", s)
	}
}

// session-bind goes on to the backend too, which may hold keys constrained
// to destinations; one that doesn't know the extension is fine.
func TestSSHAgentRelaysSessionBind(t *testing.T) {
	kr := &bindRecorder{ExtendedAgent: agent.NewKeyring().(agent.ExtendedAgent)}
	g := &sshGate{b: newSessionBroker(rexInfo{SessionID: "session:t"}, nil, nil, "pw"), keys: map[string]*known{}}
	a := &gatedAgent{g: g, up: kr}
	if _, err := bindTo(t, a, testHost(t, "build.example"), false); err != nil {
		t.Fatal(err)
	}
	if kr.binds != 1 || a.dest != "build.example" {
		t.Fatalf("binds relayed: %d, dest %q", kr.binds, a.dest)
	}
	kr.fail = errors.New("constraint says no")
	if _, err := bindTo(t, a, testHost(t, "x.example"), false); err == nil {
		t.Fatal("ignored the backend refusing a bind")
	}
}

type bindRecorder struct {
	agent.ExtendedAgent
	binds int
	fail  error
}

func (r *bindRecorder) Extension(typ string, b []byte) ([]byte, error) {
	if typ == "session-bind@openssh.com" {
		r.binds++
		if r.fail != nil {
			return nil, r.fail
		}
	}
	return nil, agent.ErrExtensionUnsupported
}
