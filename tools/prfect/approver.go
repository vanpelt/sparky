package main

// Where Touch ID happens: the approver.
//
// The broker runs where the agents run: the Rex server, which may be a Mac
// mini across the room or a Linux box in a closet. Touch ID has to happen
// where your finger is: the Mac you're sitting at. So the two are apart:
//
//   - On the Mac you're at, `prfect rex approve --host <rex host>` holds a
//     Secure Enclave key that needs Touch ID for every signature, and Rex
//     forwards its socket into the server (like `rex forward ssh-agent`), at
//     ~/.prfect-approver.sock there.
//   - The broker uses, in this order: a forwarded approver; its own Mac's
//     Touch ID, if that Mac has a sensor now; or none, and you approve in
//     your tab. The pane says which.
//   - Each approver key comes with a certificate: its machine's enrolled
//     prfect device key signs it. The tab checks it against your account's
//     devices, and you allow "Touch ID on <that machine>" once; then it
//     approves for any session, on any Rex server, that it's forwarded to.
//
// The approver signs approvals and nothing else: it parses what it's asked
// to sign, and builds the Touch ID prompt's repository and duration from it,
// not from the broker's words. Anything on the server running as you can
// reach the forwarded socket, as with ssh-agent forwarding; it can't get a
// signature without your finger, and can't make a useful approval without
// the request's nonce, which only the broker and the tab hold.

import (
	"bufio"
	"cmp"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
	"time"

	"log"

	"github.com/spf13/cobra"
)

// approverIdentity is what the tab needs to trust an approver key: whose
// machine it's on, and that machine's device key vouching for it.
type approverIdentity struct {
	Pub    string `json:"pub"`    // the approver key, base64url (uncompressed P-256)
	Device string `json:"device"` // the enrolled prfect device it's on
	Label  string `json:"label"`  // that machine's name, for people
	Cert   string `json:"cert"`   // the device key's signature over approverCertMsg
}

func approverCertMsg(device string, pub []byte) []byte {
	return append([]byte("prfect/v3/approver\x00"+device+"\x00"), pub...)
}

// approverSockPath is where a forwarded approver appears on the Rex server.
func approverSockPath() string {
	if p := os.Getenv("PRFECT_APPROVER_SOCK"); p != "" {
		return p
	}
	home, _ := os.UserHomeDir()
	return filepath.Join(home, ".prfect-approver.sock")
}

// hasTouchID says whether this Mac can do Touch ID now: a Secure Enclave
// alone isn't enough (a Mac mini without a Touch ID keyboard would ask for
// the login password, on its own screen).
func hasTouchID() bool {
	if os.Getenv("PRFECT_TEST_APPROVER") != "" {
		return true
	}
	bin, err := seHelper()
	return err == nil && exec.Command(bin, "biometry").Run() == nil
}

// identify certifies an approver key with this machine's device key for srv.
func identify(k approverKey, srv string) (approverIdentity, error) {
	dev := loadDevices()[srv]
	if dev == nil {
		return approverIdentity{}, fmt.Errorf("this machine isn't a trusted device of %s: run `%s` first", srv, cmdLine("login", srv))
	}
	dk, err := loadDeviceKey(dev.KeyFile)
	if err != nil {
		return approverIdentity{}, err
	}
	sig, err := dk.Sign(approverCertMsg(dev.ID, k.Public()))
	if err != nil {
		return approverIdentity{}, err
	}
	label := dev.Label
	if label == "" {
		label, _ = os.Hostname()
	}
	return approverIdentity{Pub: b64u(k.Public()), Device: dev.ID, Label: strings.TrimSuffix(label, ".local"), Cert: b64u(sig)}, nil
}

// parsedApproval reads an approvalMsg back: what an approver will sign.
type parsedApproval struct {
	pair, nonce, repo string
	item              int64
	ttl               time.Duration
}

func parseApproval(msg []byte) (parsedApproval, error) {
	var a parsedApproval
	lines := strings.Split(string(msg), "\n")
	field := func(i int, name string) (string, bool) {
		v, ok := strings.CutPrefix(lines[i], name+" ")
		return v, ok && !strings.ContainsAny(v, " \t")
	}
	bad := errors.New("not a prfect approval")
	if len(lines) != 6 || lines[0] != "prfect rex approval v1" {
		return a, bad
	}
	var ok [5]bool
	var item, ttl string
	a.pair, ok[0] = field(1, "pair")
	a.nonce, ok[1] = field(2, "nonce")
	item, ok[2] = field(3, "item")
	a.repo, ok[3] = field(4, "repo")
	ttl, ok[4] = field(5, "ttl")
	for _, o := range ok {
		if !o {
			return a, bad
		}
	}
	var secs int64
	if _, err := fmt.Sscan(item, &a.item); err != nil {
		return a, bad
	}
	if _, err := fmt.Sscan(ttl, &secs); err != nil || (secs != -1 && secs <= 0) {
		return a, bad
	}
	a.ttl = time.Duration(secs) * time.Second
	if secs == -1 {
		a.ttl = -1
	}
	if string(approvalMsg(a.pair, a.nonce, a.item, a.repo, a.ttl)) != string(msg) {
		return a, bad
	}
	return a, nil
}

// approvalReason is the Touch ID prompt: its facts (repository, duration)
// from what's signed, then the broker's description, labeled as such.
func approvalReason(a parsedApproval, what string) (reason, cleaned string) {
	facts := untilText(a.ttl)
	if a.repo != "" {
		facts = a.repo + ", " + facts
	}
	cleaned = strings.Map(func(r rune) rune {
		if r < 0x20 || r == 0x7f || r >= 0x80 && r <= 0x9f {
			return ' '
		}
		return r
	}, what)
	if len(cleaned) > 120 {
		cleaned = cleaned[:120] + "…"
	}
	return fmt.Sprintf("approve a prfect request (%s): %s", facts, cleaned), cleaned
}

// approverWire is the forwarded socket's protocol: one JSON object a line.
type approverWire struct {
	Op    string            `json:"op,omitempty"` // hello | sign
	Msg   string            `json:"msg,omitempty"`
	What  string            `json:"what,omitempty"` // the broker's description: the prompt shows it as such
	Sig   string            `json:"sig,omitempty"`
	Err   string            `json:"err,omitempty"`
	Hello *approverIdentity `json:"hello,omitempty"`
}

// remoteApprover is a forwarded approver, as the broker sees it.
type remoteApprover struct {
	path string
	id   approverIdentity
}

func (r *remoteApprover) Public() []byte { b, _ := unb64u(r.id.Pub); return b }

func (r *remoteApprover) SignFor(msg []byte, what string) ([]byte, error) {
	var out approverWire
	if err := approverCall(r.path, approverWire{Op: "sign", Msg: b64u(msg), What: what}, &out, 2*time.Minute); err != nil {
		return nil, err
	}
	if out.Err != "" {
		return nil, errors.New(out.Err)
	}
	return unb64u(out.Sig)
}

func approverCall(path string, in approverWire, out *approverWire, timeout time.Duration) error {
	c, err := net.DialTimeout("unix", path, time.Second)
	if err != nil {
		return err
	}
	defer c.Close()
	c.SetDeadline(time.Now().Add(timeout))
	b, _ := json.Marshal(in)
	if _, err := c.Write(append(b, '\n')); err != nil {
		return err
	}
	line, err := bufio.NewReader(c).ReadBytes('\n')
	if err != nil {
		return fmt.Errorf("the approver didn't answer: %v", err)
	}
	return json.Unmarshal(line, out)
}

// forwardedApprover finds an approver forwarded to this machine, if any.
func forwardedApprover() *remoteApprover {
	path := approverSockPath()
	var out approverWire
	if err := approverCall(path, approverWire{Op: "hello"}, &out, 3*time.Second); err != nil || out.Hello == nil || out.Hello.Pub == "" {
		return nil
	}
	return &remoteApprover{path: path, id: *out.Hello}
}

// localApprover is this machine's own, when it has Touch ID now.
func localApprover(srv string) (approverKey, approverIdentity, error) {
	if !hasTouchID() {
		return nil, approverIdentity{}, errors.New("no Touch ID on this machine")
	}
	k, err := loadApprover()
	if err != nil {
		return nil, approverIdentity{}, err
	}
	id, err := identify(k, srv)
	return k, id, err
}

// ---- prfect rex approve: the approver, on the Mac you're at ----

func rexApproveCommand() *cobra.Command {
	c := &cobra.Command{
		Use:   "approve",
		Short: "Approve a remote Rex session's requests with this Mac's Touch ID",
		Long: `Run this on the Mac you're sitting at, when the Rex session runs elsewhere
(a Mac mini, a Linux box). It forwards this Mac's Touch ID approver into the
Rex server, like rex forward ssh-agent, so the session's prfect pane can
approve with your finger here. Leave it running; Ctrl-C stops it.

The first time a session's broker sees it, your prfect tab asks whether
Touch ID on this Mac may approve for it.`,
		Example: `  prfect rex approve --host home-lab-m6
  prfect rex approve --host devbox --session work`,
		Args: cobra.NoArgs,
	}
	server := serverFlag(c)
	host := c.Flags().String("host", "", "the Rex host to forward to, as rex -S takes it (default: rex's own default)")
	session := c.Flags().String("session", "", "keep the forward's block in this Rex session")
	socket := c.Flags().String("socket", "", "serve the approver on this socket instead of forwarding it (testing)")
	withSSH := c.Flags().Bool("ssh", true, "also forward this Mac's SSH agent (Secretive…), for prfect's SSH agent there to sign with; like ssh -A, the forwarded socket follows only that agent's own policy")
	c.Run = func(*cobra.Command, []string) {
		srv := strings.TrimRight(*server, "/")
		var k approverKey
		if os.Getenv("PRFECT_TEST_APPROVER") != "" {
			k, _ = loadApprover()
		} else {
			if !hasTouchID() {
				log.Fatal("no Touch ID on this Mac now: run this where your finger is (a Mac with Touch ID, or a Touch ID keyboard)")
			}
			var err error
			if k, err = loadApprover(); err != nil {
				log.Fatal(err)
			}
		}
		id, err := identify(k, srv)
		if err != nil {
			log.Fatal(err)
		}
		local := *socket
		if local == "" {
			os.MkdirAll(configDir(), 0o700)
			local = filepath.Join(configDir(), fmt.Sprintf("approver-%d.sock", os.Getpid()))
		}
		os.Remove(local)
		ln, err := net.Listen("unix", local)
		if err != nil {
			log.Fatal(err)
		}
		os.Chmod(local, 0o600)
		defer os.Remove(local)
		var mu sync.Mutex // one Touch ID prompt at a time
		go func() {
			for {
				conn, err := ln.Accept()
				if err != nil {
					return
				}
				go serveApprover(conn, k, id, &mu)
			}
		}()

		sig := make(chan os.Signal, 1)
		signal.Notify(sig, os.Interrupt, syscall.SIGTERM, syscall.SIGHUP)
		if *socket != "" {
			okf("approver listening on %s (Touch ID on %s)", local, id.Label)
			<-sig
			return
		}
		args := []string{}
		if *host != "" {
			args = append(args, "-S", *host)
		}
		args = append(args, "forward", "new")
		// The socket is the server's (every session's broker finds it), but
		// its tunnel block lives in a session, and rex won't guess one.
		sess := *session
		if sess == "" {
			sess = forwardSession(*host)
		}
		if sess != "" {
			args = append(args, "-s", sess)
		}
		// A forward whose client went away (an approver killed, an app
		// quit) keeps the socket bound, and every new one fails to listen.
		closeOrphanedApprovers(*host)
		args = append(args, "-R", "~/.prfect-approver.sock:"+local)
		// This Mac's SSH agent too: the host's prfect agent prefers it to
		// its own (sshagent.go), and it's unlocked while you're here.
		if *withSSH {
			if p := detectSSH("github.com"); p.Backend != nil {
				args = append(args, "-R", "~/"+sshForwardName+":"+p.Backend.Where())
				okf("forwarding %s too: prfect's SSH agent there signs with this Mac's keys. Like ssh -A, anything running as you there can reach it; only %s's own policy (Touch ID for a key) guards that. --ssh=false keeps it here", p.Backend.Name(), p.Backend.Name())
			}
		}
		// And the host's prfectd back here, so the app shows its sessions
		// (remote.go). Same forward, same lifetime.
		back := remoteDaemonSock(*host)
		os.MkdirAll(filepath.Dir(back), 0o700)
		// A live one is another approver on this Mac forwarding to the same
		// host (a second copy of the app): removing it cut that one off
		// from the host's prfectd, and its answers went nowhere.
		if !socketDead(back) {
			log.Fatalf("this Mac already approves for %s (another prfect rex approve, or a second copy of the prfect app): stop that one first", cmp.Or(*host, "the Rex server"))
		}
		os.Remove(back)
		args = append(args, "-L", back+":"+remotePrfectdPath(*host))
		defer os.Remove(back)
		fwd := exec.Command("rex", args...)
		// Keep rex's last word: "exit status 1" alone says nothing.
		var why lastLine
		fwd.Stdout, fwd.Stderr = os.Stdout, io.MultiWriter(os.Stderr, &why)
		if err := fwd.Start(); err != nil {
			log.Fatalf("rex forward: %v", err)
		}
		done := make(chan error, 1)
		go func() { done <- fwd.Wait() }()
		// rex forward prints nothing once it's up: give it a moment to fail.
		select {
		case err := <-done:
			log.Fatalf("rex forward ended before it started: %v", cmp.Or(why.String(), fmt.Sprint(err)))
		case <-sig:
			fwd.Process.Signal(os.Interrupt)
			return
		case <-time.After(2 * time.Second):
		}
		where := cmp.Or(*host, "the Rex server")
		okf("Touch ID on %s now approves prfect requests from %s", boldStyle.Render(id.Label), where)
		notef("  Its prfectd is reachable here too: prfect daemon status --host %s", cmp.Or(*host, `""`))
		notef("  Every session there can use it (the tunnel's block is in %q). A session's prfect pane", sess)
		notef("  switches to it within seconds; your prfect tab asks once whether it may.")
		notef("  Leave this running. Ctrl-C stops it.")
		select {
		case <-sig:
			fwd.Process.Signal(os.Interrupt)
			<-done
		case err := <-done:
			if err != nil {
				log.Fatalf("rex forward ended: %v", cmp.Or(why.String(), fmt.Sprint(err)))
			}
		}
	}
	return c
}

// serveApprover answers one connection: hello, or one approval to sign.
func serveApprover(conn net.Conn, k approverKey, id approverIdentity, mu *sync.Mutex) {
	defer conn.Close()
	conn.SetDeadline(time.Now().Add(3 * time.Minute))
	line, err := bufio.NewReader(conn).ReadBytes('\n')
	if err != nil {
		return
	}
	var in approverWire
	reply := func(w approverWire) { b, _ := json.Marshal(w); conn.Write(append(b, '\n')) }
	if json.Unmarshal(line, &in) != nil {
		return
	}
	switch in.Op {
	case "hello":
		reply(approverWire{Hello: &id})
	case "sign":
		msg, err := unb64u(in.Msg)
		if err != nil {
			reply(approverWire{Err: "bad message"})
			return
		}
		a, err := parseApproval(msg)
		if err != nil {
			// Only approvals: this key is no general signing service.
			reply(approverWire{Err: "the approver signs prfect approvals only"})
			return
		}
		reason, what := approvalReason(a, in.What)
		mu.Lock()
		fmt.Fprintf(stdout, "%s Touch ID for: %s\n", dimStyle.Render(time.Now().Format("15:04")), what)
		sig, err := k.SignFor(msg, reason)
		mu.Unlock()
		if err != nil {
			fmt.Fprintf(stdout, "  %s %v\n", errStyle.Render("✗"), err)
			reply(approverWire{Err: "Touch ID: " + err.Error()})
			return
		}
		fmt.Fprintf(stdout, "  %s signed\n", okStyle.Render("✓"))
		reply(approverWire{Sig: b64u(sig)})
	}
}

// approverAskRetry is how long after a failed question (not a no) the tab
// is asked again whether a forwarded approver may approve.
var approverAskRetry = 30 * time.Second

// refusedApprover says whether the tab's answer about an approver was a
// no. Anything else is a question that didn't get through (a locked Mac's
// device key can't sign, no tab, a timeout) and is asked again: making it
// a refusal held a locked Mac mini's requests for itself until a restart.
func refusedApprover(err error) bool {
	var no errDenied
	return errors.As(err, &no)
}

// watchApprover follows the approver as it comes and goes: a forwarded one
// (prfect rex approve on the Mac you're at) takes over from this machine's
// own; the tab is asked once about each new key; one that's gone hands back.
func (b *broker) watchApprover() {
	asked := map[string]bool{}
	for {
		var k approverKey
		var id approverIdentity
		if r := forwardedApprover(); r != nil {
			k, id = r, r.id
		} else if b.localApprover != nil {
			k, id = b.localApprover, b.localID
		}
		b.mu.Lock()
		cur, allowed, refused := b.session.Approver, b.allowed[id.Pub], b.refused[id.Pub]
		if t, ok := b.askAgain[id.Pub]; ok && time.Now().After(t) {
			delete(b.askAgain, id.Pub)
			delete(asked, id.Pub)
		}
		b.mu.Unlock()
		switch {
		case id.Pub == cur:
		case id.Pub == "":
			b.setApprover(nil, approverIdentity{})
			b.logf(false, "no Touch ID approver now: answer in your prfect tab")
		case allowed:
			b.setApprover(k, id)
			b.logf(true, "Touch ID on %s approves from this pane", id.Label)
		case refused || asked[id.Pub]:
		default:
			asked[id.Pub] = true
			b.logf(false, "asking your tab whether Touch ID on %s may approve", id.Label)
			b.mu.Lock()
			info := b.session
			b.mu.Unlock()
			info.setApprover(id)
			go func() {
				err := b.ask.allowApprover(&info)
				b.mu.Lock()
				switch {
				case err == nil:
					b.allowed[id.Pub] = true
				case refusedApprover(err):
					b.refused[id.Pub] = true
				default:
					b.askAgain[id.Pub] = time.Now().Add(approverAskRetry)
				}
				b.mu.Unlock()
				switch {
				case err == nil:
				case refusedApprover(err):
					b.logf(false, "Touch ID on %s wasn't allowed (%v)", id.Label, err)
				default:
					b.logf(false, "couldn't ask your tab about Touch ID on %s (%v): asking again in %s", id.Label, err, approverAskRetry)
				}
				b.poke()
			}()
		}
		time.Sleep(3 * time.Second)
	}
}

func (b *broker) setApprover(k approverKey, id approverIdentity) {
	b.mu.Lock()
	b.approver = k
	b.session.setApprover(id)
	b.mu.Unlock()
	b.poke()
}

// forwardSession picks a session on the Rex host to keep the approver's
// tunnel in: the only one, else one with a prfect pane, else the first.
func forwardSession(host string) string {
	rex := func(args ...string) []byte {
		if host != "" {
			args = append([]string{"-S", host}, args...)
		}
		out, _ := exec.Command("rex", args...).Output()
		return out
	}
	var ls struct {
		Sessions []struct {
			ID    string `json:"session_id"`
			Label string `json:"label"`
		} `json:"sessions"`
	}
	if json.Unmarshal(rex("session", "ls", "--json"), &ls) != nil || len(ls.Sessions) == 0 {
		return ""
	}
	if len(ls.Sessions) > 1 {
		for _, s := range ls.Sessions {
			var bl struct {
				Blocks []struct {
					Label string `json:"label"`
				} `json:"blocks"`
			}
			if json.Unmarshal(rex("block", "ls", "-s", s.ID, "--json"), &bl) == nil {
				for _, b := range bl.Blocks {
					if b.Label == "prfect" {
						return s.ID
					}
				}
			}
		}
	}
	return ls.Sessions[0].ID
}

// approverSockName is the end of the forwarded approver's path on any host.
const approverSockName = ".prfect-approver.sock"

// staleApprovers picks, from `rex forward ls --json`, the approver
// forwards nothing will carry again, as session and block:
//   - orphaned: no client at all;
//   - away (its client gone, held for a reconnect) when the client is this
//     machine (self) and the socket it connects to here is dead: an
//     approver that was killed. Another Mac's, asleep, is left alone.
func staleApprovers(out []byte, self string, dead func(path string) bool) [][2]string {
	var ls struct {
		Forwards []struct {
			Session string `json:"session_id"`
			Block   string `json:"block_id"`
			State   string `json:"state"`
			Client  string `json:"client_label"`
			Listen  string `json:"listen"`
			Connect string `json:"connect"`
		} `json:"forwards"`
	}
	if json.Unmarshal(out, &ls) != nil {
		return nil
	}
	var o [][2]string
	for _, f := range ls.Forwards {
		if f.Block == "" || !strings.HasSuffix(f.Listen, "/"+approverSockName) {
			continue
		}
		mine := self != "" && strings.EqualFold(f.Client, self) && dead(f.Connect)
		if f.State == "orphaned" || (f.State == "away" && mine) {
			o = append(o, [2]string{f.Session, f.Block})
		}
	}
	return o
}

// shortHostname is this machine's name as Rex labels its client.
func shortHostname() string {
	h, _ := os.Hostname()
	h, _, _ = strings.Cut(h, ".")
	return h
}

// socketDead says whether nothing answers on a Unix socket here.
func socketDead(path string) bool {
	c, err := net.DialTimeout("unix", path, time.Second)
	if err != nil {
		return true
	}
	c.Close()
	return false
}

// closeOrphanedApprovers closes approver forwards on host that nothing
// will carry again (staleApprovers). A live one is another Mac's approver.
func closeOrphanedApprovers(host string) {
	rex := func(args ...string) *exec.Cmd {
		if host != "" {
			args = append([]string{"-S", host}, args...)
		}
		return exec.Command("rex", args...)
	}
	out, _ := rex("forward", "ls", "--json").Output()
	for _, f := range staleApprovers(out, shortHostname(), socketDead) {
		if rex("forward", "close", "-s", f[0], f[1]).Run() == nil {
			notef("  closed a forward left from an earlier approver (%s)", f[1])
		}
	}
}

// lastLine keeps the last non-empty line written to it.
type lastLine struct {
	mu   sync.Mutex
	line string
	part string
}

func (l *lastLine) Write(p []byte) (int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	lines := strings.Split(l.part+string(p), "\n")
	l.part = lines[len(lines)-1]
	for _, ln := range lines[:len(lines)-1] {
		if t := strings.TrimSpace(ln); t != "" {
			l.line = t
		}
	}
	return len(p), nil
}

func (l *lastLine) String() string {
	l.mu.Lock()
	defer l.mu.Unlock()
	return cmp.Or(strings.TrimSpace(l.part), l.line)
}

// rexHost is a host Rex knows, which `prfect rex approve --host` can take.
type rexHost struct {
	Name     string `json:"name"`
	Endpoint string `json:"endpoint,omitempty"`
}

// parseRexHosts reads `rex hosts --json`: every host but this machine.
func parseRexHosts(out []byte) ([]rexHost, error) {
	var ls struct {
		Hosts []struct {
			Host struct {
				Label     string   `json:"label"`
				Endpoints []string `json:"endpoints"`
			} `json:"host"`
		} `json:"hosts"`
	}
	if err := json.Unmarshal(out, &ls); err != nil {
		return nil, fmt.Errorf("reading rex hosts: %w", err)
	}
	hosts := []rexHost{}
	for _, h := range ls.Hosts {
		if h.Host.Label == "" {
			continue
		}
		r := rexHost{Name: h.Host.Label}
		if len(h.Host.Endpoints) > 0 {
			r.Endpoint = h.Host.Endpoints[0]
		}
		hosts = append(hosts, r)
	}
	return hosts, nil
}

func rexHostsCommand() *cobra.Command {
	var asJSON bool
	c := &cobra.Command{
		Use:   "hosts",
		Short: "List the Rex hosts this Mac's Touch ID can approve for",
		Long: `List the hosts Rex knows (rex hosts), by the name prfect rex approve --host
takes. The prfect app offers them under Remote Hosts.`,
		Args: cobra.NoArgs,
		RunE: func(c *cobra.Command, _ []string) error {
			out, err := rexCLI("hosts", "--json")
			if err != nil {
				return fmt.Errorf("rex hosts: %w", err)
			}
			hosts, err := parseRexHosts(out)
			if err != nil {
				return err
			}
			if asJSON {
				return json.NewEncoder(os.Stdout).Encode(hosts)
			}
			for _, h := range hosts {
				fmt.Printf("%s\t%s\n", h.Name, h.Endpoint)
			}
			return nil
		},
	}
	c.Flags().BoolVar(&asJSON, "json", false, "print JSON")
	return c
}
