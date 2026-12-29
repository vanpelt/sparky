package main

// prfectd: one broker per machine that every session talks to (DAEMON.md).
//
// The per-session broker (broker.go) runs in a pane, one per Rex session,
// each with its own proxy, CA and catalog. prfectd keeps the per-session
// part (leases, pending requests, events, the approver) and shares the
// rest:
//
//   - one proxy on 127.0.0.1, whose Basic-auth password says which session
//     a request belongs to. Each session gets its own password, so a
//     session's variables reach only that session's leases: a leaked
//     HTTPS_PROXY reaches one session, not the machine.
//   - one CA, name-constrained to the catalog's hosts. A refresh that brings
//     new hosts adds a CA for them, so programs that trust only the old one
//     keep working for its hosts.
//   - one catalog, fetched from your tab once (it shares it silently with a
//     trusted device) and again on demand: `prfect add`, or `prfect daemon
//     connect`.
//   - one control socket, configDir()/prfectd.sock, mode 0600, that checks
//     the caller's uid: the same JSON-over-HTTP API as a session broker's,
//     with ?session= (or "session" in the body) saying which session, plus
//     /v1/events (a stream of snapshots, for the app and the pane) and
//     /v1/answer (an approval from the app or the pane, signed with Touch ID
//     here, exactly like a pane's keypress).
//
// A session is a Rex session, keyed by its id, which ends when Rex no longer
// lists it; or a name a caller chose (PRFECT_SESSION: the Claude hook uses
// claude:<its session id> outside Rex), which ends after --idle without a
// request. Restarting prfectd drops every lease, as closing the pane does.

import (
	"bufio"
	"bytes"
	"cmp"
	"crypto/subtle"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"reflect"
	"regexp"
	"slices"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/spf13/cobra"
)

type daemon struct {
	srv  string
	ask  asker
	sock string
	now  func() time.Time

	strict bool
	idle   time.Duration // a non-Rex session ends after this long without a request

	// Set once the first catalog arrives.
	proxy  *credProxy
	addr   string // the proxy's 127.0.0.1:port
	dir    string // the CA files
	caFile string
	bundle string
	ln     net.Listener

	// caMu serializes writing the CA files: a catalog refresh and the
	// repair loop (keepCAFiles) both write them, and each must take its
	// snapshot and write both files without the other in between, or an
	// older snapshot could land last. caClosed, set by close() under it,
	// stops any write after the folder is removed.
	caMu     sync.Mutex
	caClosed bool

	mu       sync.Mutex
	known    []*known
	catErr   string // why there's no catalog yet
	fetching bool
	sessions map[string]*dsession
	passes   map[string]string // session key -> its proxy password, for the daemon's life
	events   []brokerEvent
	tab      string // the browser your prfect tab answered from last
	subs     map[chan struct{}]bool
	gen      string

	// The approver: one for every session (approver.go).
	approver      approverKey
	approverID    approverIdentity // the current one, allowed or not
	localApprover approverKey
	localID       approverIdentity
	forwarded     bool // the approver came over a forward (prfect rex approve on another Mac)
	allowed       map[string]bool
	refused       map[string]bool
	askAgain      map[string]time.Time
	lock          lockWatch // this Mac's screen lock (lock.go) // approvers to ask the tab about again, and when (refusedApprover)

	vault *macVault // the Mac app's vault, while it's registered (vault.go)

	// mem: what the classifiers remember between sessions (memory.go).
	// nil: no classifier; every credential lends as it says.
	mem *memory
}

type dsession struct {
	key  string
	rex  bool // a Rex session: ends when Rex says it's gone
	b    *broker
	seen atomic.Int64 // unix seconds of its last request
	ctl  http.Handler
}

func newDaemon(srv string, ask asker, sock string) *daemon {
	return &daemon{
		srv: srv, ask: ask, sock: sock, now: time.Now, strict: true, idle: 8 * time.Hour,
		sessions: map[string]*dsession{}, passes: map[string]string{}, subs: map[chan struct{}]bool{},
		allowed: map[string]bool{}, refused: map[string]bool{}, askAgain: map[string]time.Time{},
	}
}

// daemonSock is where prfectd listens: $PRFECT_DAEMON_SOCK, or in the
// config folder.
func daemonSock() string {
	if daemonHost != "" {
		return remoteDaemonSock(daemonHost)
	}
	if s := os.Getenv("PRFECT_DAEMON_SOCK"); s != "" {
		return s
	}
	return filepath.Join(configDir(), "prfectd.sock")
}

// daemonUp says whether prfectd is listening.
func daemonUp() bool { return brokerUp(daemonSock()) }

func (d *daemon) logf(ok bool, format string, a ...any) {
	d.mu.Lock()
	d.events = append(d.events, brokerEvent{d.now(), ok, fmt.Sprintf(format, a...)})
	if len(d.events) > 200 {
		d.events = d.events[len(d.events)-200:]
	}
	d.mu.Unlock()
	log.Printf("%s", fmt.Sprintf(format, a...))
	d.notify()
}

// ---- watchers: the app and panes follow /v1/events ----

func (d *daemon) subscribe() chan struct{} {
	ch := make(chan struct{}, 1)
	d.mu.Lock()
	d.subs[ch] = true
	d.mu.Unlock()
	return ch
}

func (d *daemon) unsubscribe(ch chan struct{}) {
	d.mu.Lock()
	delete(d.subs, ch)
	d.mu.Unlock()
}

func (d *daemon) notify() {
	d.mu.Lock()
	defer d.mu.Unlock()
	for ch := range d.subs {
		select {
		case ch <- struct{}{}:
		default:
		}
	}
}

// ---- the catalog ----

// fetchCatalog asks your tab for the catalog: online, only a tab that's
// already open (the background fetch); otherwise it may open one.
func (d *daemon) fetchCatalog(online bool) error {
	d.mu.Lock()
	if d.fetching {
		d.mu.Unlock()
		return errors.New("already asking your tab")
	}
	d.fetching = true
	info := d.info()
	offered := d.approverID
	d.mu.Unlock()
	defer func() {
		d.mu.Lock()
		d.fetching = false
		d.mu.Unlock()
		d.notify()
	}()
	if offered.Pub != "" {
		info.setApprover(offered)
	}
	ask := d.ask
	if t, ok := ask.(tabAsker); ok {
		t.online = online
		t.command = "prfectd"
		t.purpose = "Share your credentials' names and hosts (never a secret) with prfectd on " + info.Session + ", so agents in its sessions can ask for one when they need it."
		ask = t
	}
	entries, err := ask.catalog(&info)
	if err != nil {
		d.mu.Lock()
		d.catErr = err.Error()
		d.mu.Unlock()
		return err
	}
	if err := d.setCatalog(entries); err != nil {
		d.mu.Lock()
		d.catErr = err.Error()
		d.mu.Unlock()
		return err
	}
	// The tab echoes the approver key if you allowed it for this machine.
	if offered.Pub != "" {
		d.mu.Lock()
		if info.Approver == offered.Pub {
			d.allowed[offered.Pub] = true
		}
		d.mu.Unlock()
		d.applyApprover()
	}
	return nil
}

// heardTab notes which browser your tab answered from.
func (d *daemon) heardTab(browser string) {
	d.mu.Lock()
	changed := d.tab != browser
	d.tab = browser
	d.mu.Unlock()
	if changed {
		d.notify()
	}
}

// ready says whether the catalog is here (and so the proxy).
func (d *daemon) ready() bool {
	d.mu.Lock()
	defer d.mu.Unlock()
	return d.proxy != nil
}

// info is how the tab sees prfectd: by its machine's name.
func (d *daemon) info() rexInfo {
	host, _ := os.Hostname()
	host = strings.TrimSuffix(host, ".local")
	return rexInfo{Session: "prfectd on " + host, SessionID: "prfectd"}
}

// setCatalog takes a catalog from the tab: the first one starts the proxy;
// a later one keeps the placeholders (and leases) of credentials that
// didn't change, ends the leases of ones that did or are gone, and adds a
// CA if there are new hosts.
func (d *daemon) setCatalog(entries []catalogEntry) error {
	fresh, err := validCatalog(entries)
	if err != nil {
		return fmt.Errorf("the catalog from your tab: %v", err)
	}
	if len(fresh) == 0 {
		return errors.New("your vault has no credentials yet: make one with “+ New credential”, or prfect add")
	}
	d.mu.Lock()
	byID := map[int64]*known{}
	for _, k := range d.known {
		byID[k.ID] = k
	}
	changed := len(d.known) != len(fresh)
	for i, k := range fresh {
		if o := byID[k.ID]; o != nil && reflect.DeepEqual(o.catalogEntry, k.catalogEntry) {
			fresh[i] = o
		} else {
			changed = true
		}
	}
	first := d.proxy == nil
	d.known, d.catErr = fresh, ""
	sessions := d.sessionList()
	d.mu.Unlock()

	if first {
		if err := d.startProxy(fresh); err != nil {
			return err
		}
	} else if err := d.coverHosts(fresh); err != nil {
		return err
	}
	keep := map[*known]bool{}
	for _, k := range fresh {
		keep[k] = true
	}
	for _, s := range sessions {
		s.b.setCatalog(fresh)
		s.b.mu.Lock()
		var gone []*lease
		for _, l := range s.b.leases {
			// An SSH key's lease isn't from the catalog: it keeps to its
			// own expiry and revocation.
			if !keep[l.known] && !l.known.isSSH() {
				gone = append(gone, l)
			}
		}
		s.b.mu.Unlock()
		for _, l := range gone {
			s.b.endLease(l, "ended: it changed in your vault")
		}
	}
	if changed || first {
		d.bumpGen()
	}
	// A credential that's gone (replaced: prfect relogin) has no trouble.
	for _, h := range d.mem.health() {
		if !slices.ContainsFunc(fresh, func(k *known) bool { return k.ID == h.ID }) {
			d.mem.well(h.ID)
		}
	}
	d.logf(true, "your tab shared %d credential%s", len(fresh), pluralS(len(fresh)))
	return nil
}

func (d *daemon) shapes(ks []*known) []*credential {
	out := make([]*credential, len(ks))
	for i, k := range ks {
		out[i] = k.shape
	}
	return out
}

// startProxy starts the shared proxy with a CA for the catalog's hosts.
// The CA lasts a year; its key lives only in this process.
func (d *daemon) startProxy(ks []*known) error {
	p, err := newCredProxy(nil, time.Time{})
	if err != nil {
		return err
	}
	if p.ca, err = newLocalCA(d.shapes(ks), d.now().Add(365*24*time.Hour)); err != nil {
		return err
	}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return err
	}
	dir, err := newCADir("prfectd")
	if err != nil {
		ln.Close()
		return err
	}
	p.onResult = d.credResult
	p.enableOAuthReseal(d.srv, func(f string, a ...any) { d.logf(false, f, a...) })
	d.mu.Lock()
	d.proxy, d.ln, d.addr, d.dir = p, ln, ln.Addr().String(), dir
	d.caFile, d.bundle = filepath.Join(dir, "ca.pem"), filepath.Join(dir, "bundle.pem")
	d.mu.Unlock()
	d.writeCAs()
	go keepCAFiles(nil, time.Minute, d.writeCAs, d.caFile, d.bundle) // for as long as prfectd runs
	go (&http.Server{Handler: d, ReadHeaderTimeout: time.Minute, ErrorLog: log.New(io.Discard, "", 0)}).Serve(ln)
	return nil
}

// coverHosts adds a CA if the catalog has hosts no CA covers.
func (d *daemon) coverHosts(ks []*known) error {
	var missing []*credential
	for _, k := range ks {
		if !k.shape.intercepted() {
			continue // lent by base URL: no CA covers it
		}
		for _, h := range k.Hosts {
			h, _ := splitHostPort(h)
			if !d.proxy.caFor(strings.TrimPrefix(h, "*.")).covers(strings.TrimPrefix(h, "*.")) {
				missing = append(missing, k.shape)
				break
			}
		}
	}
	if len(missing) == 0 {
		return nil
	}
	ca, err := newLocalCA(missing, d.now().Add(365*24*time.Hour))
	if err != nil {
		return err
	}
	d.proxy.addCA(ca)
	d.writeCAs()
	return nil
}

func (d *daemon) writeCAs() {
	d.caMu.Lock()
	defer d.caMu.Unlock()
	if d.caClosed {
		return
	}
	pems := d.proxy.caPEMs()
	afterCASnapshot()
	os.MkdirAll(filepath.Dir(d.caFile), 0o700) // a cleaner may have taken the folder
	writeAtomic(d.caFile, pems, 0o644)
	writeAtomic(d.bundle, append(append(systemRoots(), '\n'), pems...), 0o644)
}

// afterCASnapshot runs between writeCAs's snapshot and its writes: tests
// hold a write there to show a refresh can't slip in between.
var afterCASnapshot = func() {}

func writeAtomic(path string, b []byte, mode os.FileMode) error {
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, b, mode); err != nil {
		return err
	}
	return os.Rename(tmp, path)
}

// bumpGen tells shells to load their variables again: the shell hooks
// compare <socket>.gen with what they loaded.
func (d *daemon) bumpGen() {
	d.mu.Lock()
	d.gen = newNonce()
	gen := d.gen
	d.mu.Unlock()
	writeAtomic(d.sock+".gen", []byte(gen+"\n"), 0o600)
}

// ---- sessions ----

var sessionKeyRe = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9:._@-]{0,127}$`)

func (d *daemon) sessionList() []*dsession {
	out := make([]*dsession, 0, len(d.sessions))
	for _, s := range d.sessions {
		out = append(out, s)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].key < out[j].key })
	return out
}

func (d *daemon) session(key string) *dsession {
	d.mu.Lock()
	defer d.mu.Unlock()
	return d.sessions[key]
}

// register returns key's session, starting it if it's new.
func (d *daemon) register(key string) (*dsession, error) {
	if !sessionKeyRe.MatchString(key) {
		return nil, errors.New("which session? Run it in a Rex pane, or set PRFECT_SESSION to a name for this terminal")
	}
	// Before the lock: finding the SSH setup can run ssh -G, which runs
	// your config's Match exec commands (cached for a minute).
	sshBack, sshPlan := sessionSSH()
	d.mu.Lock()
	if s := d.sessions[key]; s != nil {
		d.mu.Unlock()
		s.seen.Store(d.now().Unix())
		return s, nil
	}
	if d.proxy == nil {
		why := cmp.Or(d.catErr, "waiting for your prfect tab")
		d.mu.Unlock()
		return nil, fmt.Errorf("prfectd has no credential list yet (%s): run `prfect daemon connect`", why)
	}
	pass := d.passes[key]
	if pass == "" {
		pass = randHex(16)
		if len(d.passes) > 10000 {
			d.passes = map[string]string{}
		}
		d.passes[key] = pass
	}
	isRex := strings.HasPrefix(key, "session:")
	info := rexInfo{SessionID: key, Session: strings.TrimPrefix(key, "session:")}
	if isRex {
		// What the tab and the app call it. (One quick rex call, the first
		// time; the reaper keeps it current.)
		d.mu.Unlock()
		label := rexSessionLabel(key)
		d.mu.Lock()
		if s := d.sessions[key]; s != nil { // started meanwhile
			d.mu.Unlock()
			return s, nil
		}
		info.Session = cmp.Or(label, info.Session)
	}
	b := newSessionBroker(info, d.ask, d.proxy, pass)
	b.vault = d.vaultHas
	b.mem = d.mem
	b.daemon, b.strict = true, d.strict
	b.addr, b.caFile, b.bundle, b.sock = d.addr, d.caFile, d.bundle, d.sock
	b.now = d.now
	b.setCatalog(d.known)
	b.localApprover, b.localID = d.localApprover, d.localID
	b.useSSH(sshBack, sshPlan)
	if d.approver != nil && d.allowed[d.approverID.Pub] {
		b.approver = d.approver
		b.session.setApprover(d.approverID)
	}
	s := &dsession{key: key, rex: isRex, b: b}
	s.ctl = b.control()
	s.seen.Store(d.now().Unix())
	d.sessions[key] = s
	d.mu.Unlock()

	go b.janitor()
	go func() {
		for {
			select {
			case <-b.done:
				return
			case <-b.changed:
				d.notify()
			}
		}
	}()
	b.logf(true, "session started: %d credential%s it can ask for", len(b.catalog()), pluralS(len(b.catalog())))
	d.logf(true, "session %s started", key)
	return s, nil
}

// end ends a session and every lease it holds.
func (d *daemon) end(key, why string) bool {
	d.mu.Lock()
	s := d.sessions[key]
	delete(d.sessions, key)
	d.mu.Unlock()
	if s == nil {
		return false
	}
	s.b.revoke(nil)
	if s.b.ssh != nil {
		s.b.ssh.close()
	}
	s.b.closeGH()
	close(s.b.done)
	d.logf(false, "session %s ended (%s)", key, why)
	return true
}

// byPass finds the session a proxy password belongs to.
func (d *daemon) byPass(pass string) *dsession {
	if pass == "" {
		return nil
	}
	d.mu.Lock()
	var found *dsession
	var key string
	for k, p := range d.passes {
		if subtle.ConstantTimeCompare([]byte(p), []byte(pass)) == 1 {
			key = k
		}
	}
	if key != "" {
		found = d.sessions[key]
	}
	d.mu.Unlock()
	if found == nil && key != "" {
		// Its session ended (idle), but this is its password: start it again.
		found, _ = d.register(key)
	}
	if found != nil {
		found.seen.Store(d.now().Unix())
	}
	return found
}

// reap ends sessions that are over: Rex ones Rex no longer lists, others
// idle for too long.
func (d *daemon) reap() {
	d.mu.Lock()
	sessions := d.sessionList()
	d.mu.Unlock()
	var live map[string]string
	for _, s := range sessions {
		if s.rex && live == nil {
			live = rexSessions()
		}
	}
	now := d.now()
	for _, s := range sessions {
		label, ok := live[s.key]
		if ok && label != "" {
			s.b.mu.Lock()
			if s.b.session.Session != label {
				s.b.session.Session = label
				defer d.notify()
			}
			s.b.mu.Unlock()
		}
		switch {
		case s.rex && live != nil && !ok:
			d.end(s.key, "its Rex session closed")
		case !s.rex && now.Sub(time.Unix(s.seen.Load(), 0)) > d.idle:
			s.b.mu.Lock()
			waiting := len(s.b.pending) > 0
			s.b.mu.Unlock()
			if !waiting {
				d.end(s.key, "idle for "+shortDur(d.idle))
			}
		}
	}
}

// rexSessions lists Rex's sessions and their labels; nil if Rex can't be
// asked (then none is ended for it).
func rexSessions() map[string]string {
	out, err := rexCLI("ls", "--json")
	if err != nil {
		return nil
	}
	var ls struct {
		Sessions []struct {
			ID    string `json:"session_id"`
			Label string `json:"label"`
		} `json:"sessions"`
	}
	if json.Unmarshal(out, &ls) != nil {
		return nil
	}
	m := map[string]string{}
	for _, s := range ls.Sessions {
		m[s.ID] = s.Label
	}
	return m
}

// ---- the approver: one for every session ----

// applyApprover gives every session the approver, if the tab allowed it.
func (d *daemon) applyApprover() {
	d.mu.Lock()
	k, id := d.approver, d.approverID
	ok := id.Pub != "" && d.allowed[id.Pub]
	sessions := d.sessionList()
	d.mu.Unlock()
	for _, s := range sessions {
		if ok {
			s.b.setApprover(k, id)
		} else {
			s.b.setApprover(nil, approverIdentity{})
		}
	}
	d.notify()
}

// watchApprover follows the approver as it comes and goes, as a session
// broker's does (approver.go), for every session at once.
func (d *daemon) watchApprover() {
	asked := map[string]bool{}
	for {
		var k approverKey
		var id approverIdentity
		if r := forwardedApprover(); r != nil {
			k, id = r, r.id
		} else if d.localApprover != nil {
			k, id = d.localApprover, d.localID
		}
		d.mu.Lock()
		cur := d.approverID.Pub
		allowed, refused := d.allowed[id.Pub], d.refused[id.Pub]
		if t, ok := d.askAgain[id.Pub]; ok && time.Now().After(t) {
			delete(d.askAgain, id.Pub)
			delete(asked, id.Pub)
		}
		hasCatalog := d.proxy != nil
		forwarded := id.Pub != "" && id.Pub != d.localID.Pub
		if id.Pub != cur {
			d.approver, d.approverID, d.forwarded = k, id, forwarded
		}
		d.mu.Unlock()
		switch {
		case id.Pub == cur:
		case id.Pub == "":
			d.applyApprover()
			d.logf(false, "no Touch ID approver now: answer in your prfect tab")
		case allowed:
			d.applyApprover()
			d.logf(true, "Touch ID on %s approves%s", id.Label, stepAside(forwarded))
		}
		if id.Pub != "" && !allowed && !refused && !asked[id.Pub] && hasCatalog {
			asked[id.Pub] = true
			d.logf(false, "asking your tab whether Touch ID on %s may approve", id.Label)
			info := d.info()
			info.setApprover(id)
			go func() {
				err := d.ask.allowApprover(&info)
				d.mu.Lock()
				switch {
				case err == nil:
					d.allowed[id.Pub] = true
				case refusedApprover(err):
					d.refused[id.Pub] = true
				default:
					d.askAgain[id.Pub] = time.Now().Add(approverAskRetry)
				}
				d.mu.Unlock()
				if err != nil && !refusedApprover(err) {
					d.logf(false, "couldn't ask your tab about Touch ID on %s (%v): asking again in %s", id.Label, err, approverAskRetry)
				} else if err != nil {
					d.logf(false, "Touch ID on %s wasn't allowed (%v)", id.Label, err)
				} else {
					d.logf(true, "Touch ID on %s approves%s", id.Label, stepAside(forwarded))
				}
				d.applyApprover()
			}()
		}
		time.Sleep(3 * time.Second)
	}
}

// ---- the proxy: every session's, told apart by password ----

func (d *daemon) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if pass, user, ok := gceHost(r.Host); ok && r.Method != http.MethodConnect && !r.URL.IsAbs() {
		if s := d.byPass(pass); s != nil {
			s.b.serveGCE(w, r, r.URL.Path, cmp.Or(user, "prfect"))
		} else {
			http.NotFound(w, r)
		}
		return
	}
	if r.Method == http.MethodConnect || r.URL.IsAbs() {
		user, pass, ok := parseBasic(r.Header.Get("Proxy-Authorization"))
		var s *dsession
		if ok {
			s = d.byPass(pass)
		}
		if s == nil {
			proxyAuthRequired(w)
			return
		}
		s.b.serveProxy(w, r, user)
		return
	}
	// base URL mode: /<session password>/<host>/<path>
	pass, rest, _ := strings.Cut(strings.TrimPrefix(r.URL.EscapedPath(), "/"), "/")
	s := d.byPass(pass)
	if s == nil {
		http.NotFound(w, r)
		return
	}
	s.b.serveBase(w, r, rest)
}

// ---- the control socket ----

// daemonSnapshot is everything the app and the panes show: /v1/events.
type daemonSnapshot struct {
	Version   string `json:"version"`
	PID       int    `json:"pid"`
	Server    string `json:"server"`
	Ready     bool   `json:"ready"`               // the catalog is here
	Fetching  bool   `json:"fetching,omitempty"`  // asking your tab for it now
	Waiting   string `json:"waiting,omitempty"`   // why there's no catalog
	Approver  string `json:"approver,omitempty"`  // "Touch ID on <Mac>", when allowed
	Approving string `json:"approving,omitempty"` // one the tab hasn't allowed (yet)
	// ControlledFrom names the Mac whose Touch ID is forwarded here and
	// allowed (prfect rex approve --host): requests go there, and this
	// Mac's vault steps aside while it's connected (remote.go).
	ControlledFrom string `json:"controlled_from,omitempty"`
	// LockedSince: this Mac's screen is locked, so nothing can be asked of
	// your tab until someone unlocks it (lock.go). Questions wait for it.
	// While its remote key signs instead (remotekey.go), the lock is no
	// one's problem: LockedSince is left out, and RemoteKey says why.
	LockedSince *time.Time     `json:"locked_since,omitempty"`
	RemoteKey   bool           `json:"remote_key,omitempty"` // locked, and the remote key signs for another Mac in control
	Vault       []string       `json:"vault,omitempty"`      // the credentials the Mac app's vault answers for, with Touch ID there
	Tab         string         `json:"tab,omitempty"`        // the browser your prfect tab answered from last: "Chrome", "Safari"…
	Strict      bool           `json:"strict"`
	Catalog     []catalogEntry `json:"catalog"`
	Sessions    []sessionSnap  `json:"sessions"`
	Events      []eventSnap    `json:"events"`
	// Health: credentials that stopped working, and how to fix each
	// (prfect relogin).
	Health []credHealth `json:"health,omitempty"`
	// Classifying: requests are looked at before they're lent, and ask
	// only when something's off (classify.go).
	Classifying bool `json:"classifying,omitempty"`
}

// approvedBy says who answers requests: this Mac's vault for what it
// holds (Touch ID here), then the approver or your tab for the rest.
func (st daemonSnapshot) approvedBy() string {
	rest := cmp.Or(st.Approver, "approve in your tab")
	switch n := len(st.Vault); {
	case n == 0:
		return rest
	case n == len(st.Catalog):
		return "Touch ID on this Mac (the prfect app's vault)"
	default:
		return "Touch ID on this Mac for " + strings.Join(st.Vault, ", ") + "; the rest: " + rest
	}
}

type sessionSnap struct {
	Key      string      `json:"key"`
	Label    string      `json:"label"`
	Rex      bool        `json:"rex"`
	Approver string      `json:"approver,omitempty"`
	Waiting  []waitSnap  `json:"waiting"`
	Leases   []leaseSnap `json:"leases"`
	Events   []eventSnap `json:"events"`
	Seen     time.Time   `json:"seen"`
	Source   string      `json:"source,omitempty"`  // the repository it started in
	Suggest  []clue      `json:"suggest,omitempty"` // what it'll likely want (classify.go)
}

type waitSnap struct {
	Key      string            `json:"key"`
	ID       int64             `json:"id"`
	Name     string            `json:"name"`
	Label    string            `json:"label"`
	Kind     string            `json:"kind,omitempty"`
	Hosts    []string          `json:"hosts"`
	Repo     string            `json:"repo,omitempty"`
	Perms    map[string]string `json:"perms,omitempty"`
	Allow    []string          `json:"allow,omitempty"` // its limits (limits.go)
	Command  string            `json:"command"`
	Why      string            `json:"why,omitempty"`
	Who      string            `json:"who"`
	Pane     *paneInfo         `json:"pane,omitempty"`
	AskedFor int64             `json:"asked_for,omitempty"` // seconds
	Since    time.Time         `json:"since"`
	Expires  time.Time         `json:"expires"`
	Touch    string            `json:"touch,omitempty"`
	Vault    bool              `json:"vault,omitempty"` // the Mac app's vault answers it, with the secret (vault.go)
	// Verdict: what the classifiers made of who's asking (classify.go).
	// Ask: it waits for you because of them; the app doesn't answer it
	// under an unlock.
	Verdict *verdict `json:"verdict,omitempty"`
}

type leaseSnap struct {
	Key      string            `json:"key"`
	ID       int64             `json:"id"`
	Name     string            `json:"name"`
	Label    string            `json:"label"`
	Kind     string            `json:"kind,omitempty"`
	Hosts    []string          `json:"hosts"`
	Repo     string            `json:"repo,omitempty"`
	Perms    map[string]string `json:"perms,omitempty"`
	Allow    []string          `json:"allow,omitempty"` // its limits (limits.go)
	For      string            `json:"for"`
	Granted  time.Time         `json:"granted"`
	Until    *time.Time        `json:"until,omitempty"` // nil: until the session ends
	Requests int               `json:"requests"`
	Unpinned int               `json:"unpinned,omitempty"`
	TokenExp *time.Time        `json:"token_exp,omitempty"`
	Who      string            `json:"who,omitempty"` // the program it was lent to, as the classifiers saw it
}

type eventSnap struct {
	At   time.Time `json:"at"`
	OK   bool      `json:"ok"`
	Text string    `json:"text"`
}

func eventSnaps(es []brokerEvent, n int) []eventSnap {
	if len(es) > n {
		es = es[len(es)-n:]
	}
	out := make([]eventSnap, len(es))
	for i, e := range es {
		out[i] = eventSnap{e.at, e.ok, e.text}
	}
	return out
}

// snap is one session's state.
func (b *broker) snap(key string, events int) sessionSnap {
	b.mu.Lock()
	defer b.mu.Unlock()
	now := b.now()
	s := sessionSnap{Key: key, Label: b.session.Session, Rex: strings.HasPrefix(key, "session:"), Waiting: []waitSnap{}, Leases: []leaseSnap{}}
	if b.session.Approver != "" {
		s.Approver = b.session.ApproverLabel
	}
	for k, p := range b.pending {
		w := waitSnap{Key: k, ID: p.k.ID, Name: p.k.Name, Label: p.k.label(p.req.Repo), Kind: p.k.Kind, Hosts: p.k.Hosts,
			Repo: p.req.Repo, Perms: p.req.Perms, Command: p.req.Command, Why: p.req.Why, Who: describeRequester(p.req),
			AskedFor: int64(p.req.TTL / time.Second), Since: p.since, Expires: p.since.Add(askTimeout), Touch: p.touch, Vault: p.vault, Verdict: p.req.Verdict, Allow: p.k.Allow}
		if p.req.Pane != nil {
			pane := *p.req.Pane
			pane.TTY = ""
			w.Pane = &pane
			if w.Why == "" {
				w.Why = pane.Doing
			}
		}
		if p.k.isApp() && w.Perms == nil {
			w.Perms = leasePerms
		}
		s.Waiting = append(s.Waiting, w)
	}
	sort.Slice(s.Waiting, func(i, j int) bool { return s.Waiting[i].Since.Before(s.Waiting[j].Since) })
	for k, l := range b.leases {
		if !l.live(now) {
			continue
		}
		ls := leaseSnap{Key: k, ID: l.known.ID, Name: l.known.Name, Label: l.known.label(l.repo), Kind: l.known.Kind, Hosts: l.known.Hosts,
			Repo: l.repo, Perms: l.perms, For: l.for_, Granted: l.grantedAt, Unpinned: l.unpinned, Allow: l.cred.Allow}
		if l.verdict != nil {
			ls.Who = l.verdict.Summary
		}
		if !l.until.IsZero() {
			u := l.until
			ls.Until = &u
		}
		if !l.tokenExp.IsZero() {
			t := l.tokenExp
			ls.TokenExp = &t
		}
		for _, n := range l.panes {
			ls.Requests += n
		}
		s.Leases = append(s.Leases, ls)
	}
	sort.Slice(s.Leases, func(i, j int) bool { return s.Leases[i].Granted.Before(s.Leases[j].Granted) })
	s.Events = eventSnaps(b.events, events)
	s.Source, s.Suggest = b.source, append([]clue(nil), b.suggest...)
	return s
}

func (d *daemon) snapshot(only string, events int) daemonSnapshot {
	remoteKey := hasRemoteKey(d.srv) // a file read: before the lock
	d.mu.Lock()
	st := daemonSnapshot{Version: version, PID: os.Getpid(), Server: d.srv, Ready: d.proxy != nil, Fetching: d.fetching,
		Waiting: d.catErr, Strict: d.strict, Tab: d.tab, Catalog: []catalogEntry{}, Sessions: []sessionSnap{}}
	if locked, since := d.lock.state(); locked {
		if remoteKey && d.forwarded && d.approverID.Pub != "" {
			st.RemoteKey = true
		} else {
			st.LockedSince = &since
		}
	}
	if d.approverID.Pub != "" {
		if d.allowed[d.approverID.Pub] {
			st.Approver = "Touch ID on " + d.approverID.Label
			if d.forwarded {
				st.ControlledFrom = d.approverID.Label
			}
		} else {
			st.Approving = "Touch ID on " + d.approverID.Label
		}
	}
	vault := d.vault != nil && time.Since(d.vault.seen) < vaultHeartbeat && !d.remoteInControl()
	for _, k := range d.known {
		st.Catalog = append(st.Catalog, k.catalogEntry)
		if vault && d.vault.ids[k.ID] && !k.isApp() {
			st.Vault = append(st.Vault, k.Name)
		}
	}
	sessions := d.sessionList()
	st.Events = eventSnaps(d.events, 50)
	st.Classifying = d.mem != nil
	mem := d.mem
	d.mu.Unlock()
	st.Health = mem.health()
	for _, s := range sessions {
		if only != "" && s.key != only {
			continue
		}
		ss := s.b.snap(s.key, events)
		ss.Seen = time.Unix(s.seen.Load(), 0)
		st.Sessions = append(st.Sessions, ss)
	}
	return st
}

// sessionOf reads which session a control request is for: ?session=, or
// "session" in a JSON body (which is put back for the session's handler).
func sessionOf(r *http.Request) string {
	if s := r.URL.Query().Get("session"); s != "" {
		return s
	}
	if r.Body == nil || r.Method != http.MethodPost {
		return ""
	}
	body, _ := io.ReadAll(io.LimitReader(r.Body, 1<<16))
	r.Body = io.NopCloser(bytes.NewReader(body))
	var q struct{ Session string }
	json.Unmarshal(body, &q)
	return q.Session
}

func (d *daemon) control() http.Handler {
	mux := http.NewServeMux()
	fail := func(w http.ResponseWriter, code int, err error) {
		http.Error(w, err.Error(), code)
	}
	d.vaultRoutes(mux)
	agentRoute(mux)
	d.memoryRoutes(mux)
	// The session API, as a session broker serves it (broker.go).
	mux.HandleFunc("GET /v1/env", func(w http.ResponseWriter, r *http.Request) {
		s, err := d.register(sessionOf(r))
		if err != nil {
			// Nothing to export yet: the shell hooks try again later.
			w.WriteHeader(http.StatusServiceUnavailable)
			fmt.Fprintf(w, "# prfectd: %v\n", err)
			return
		}
		s.ctl.ServeHTTP(w, r)
	})
	mux.HandleFunc("GET /v1/want/where", func(w http.ResponseWriter, r *http.Request) {
		s, err := d.register(sessionOf(r))
		if err != nil {
			http.Error(w, err.Error(), http.StatusNotFound)
			return
		}
		s.ctl.ServeHTTP(w, r)
	})
	mux.HandleFunc("POST /v1/want", func(w http.ResponseWriter, r *http.Request) {
		s, err := d.register(sessionOf(r))
		if err != nil {
			json.NewEncoder(w).Encode(wantReply{Error: err.Error()})
			return
		}
		s.ctl.ServeHTTP(w, r)
	})
	mux.HandleFunc("GET /v1/status", func(w http.ResponseWriter, r *http.Request) {
		key := sessionOf(r)
		if key == "" {
			json.NewEncoder(w).Encode(d.snapshot("", 50))
			return
		}
		s := d.session(key)
		if s == nil {
			// Not started yet: what it could ask for.
			d.mu.Lock()
			st := brokerStatus{Session: key}
			for _, k := range d.known {
				st.Known = append(st.Known, leaseStatus{ID: k.ID, Name: k.Name, Hosts: k.Hosts, Env: k.Env, Kind: k.Kind, Allow: k.Allow})
			}
			d.mu.Unlock()
			json.NewEncoder(w).Encode(st)
			return
		}
		s.ctl.ServeHTTP(w, r)
	})
	mux.HandleFunc("POST /v1/revoke", func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(io.LimitReader(r.Body, 1<<16))
		var q struct {
			Session, Query, Key string
			All                 bool
		}
		json.Unmarshal(body, &q)
		switch {
		case q.Session == "" && q.All:
			n := 0
			d.mu.Lock()
			sessions := d.sessionList()
			d.mu.Unlock()
			for _, s := range sessions {
				n += s.b.revoke(nil)
			}
			fmt.Fprintf(w, "%d\n", n)
		case q.Session == "":
			fail(w, http.StatusBadRequest, errors.New("which session?"))
		default:
			s := d.session(q.Session)
			if s == nil {
				fail(w, http.StatusNotFound, fmt.Errorf("no session %q", q.Session))
				return
			}
			if q.Key != "" {
				s.b.mu.Lock()
				l := s.b.leases[q.Key]
				s.b.mu.Unlock()
				if l == nil {
					fail(w, http.StatusNotFound, errors.New("no such lease"))
					return
				}
				n := 0
				if s.b.dropLease(l) {
					n = 1
					s.b.logf(false, "revoked %s", l.known.label(l.repo))
				}
				fmt.Fprintf(w, "%d\n", n)
				return
			}
			r.Body = io.NopCloser(bytes.NewReader(body))
			s.ctl.ServeHTTP(w, r)
		}
	})
	// The app's and the panes' API.
	mux.HandleFunc("GET /v1/events", func(w http.ResponseWriter, r *http.Request) {
		fl, _ := w.(http.Flusher)
		only, n := r.URL.Query().Get("session"), 50
		if only != "" {
			n = 300 // the pane scrolls back through them
		}
		ch := d.subscribe()
		defer d.unsubscribe(ch)
		w.Header().Set("Content-Type", "application/x-ndjson")
		enc := json.NewEncoder(w)
		for {
			if err := enc.Encode(d.snapshot(only, n)); err != nil {
				return
			}
			if fl != nil {
				fl.Flush()
			}
			select {
			case <-r.Context().Done():
				return
			case <-ch:
				time.Sleep(50 * time.Millisecond) // one snapshot for a burst of changes
			case <-time.After(15 * time.Second):
			}
		}
	})
	mux.HandleFunc("POST /v1/answer", func(w http.ResponseWriter, r *http.Request) {
		var q struct {
			Session, Key string
			TTL          int64  // seconds; -1: the session; 0: deny
			Secret       string // for a request the app's vault answers: what its box opened to (vault.go), base64url
			Unlocked     bool   // the vault opened it under an unlock you'd given the session, without asking
		}
		json.NewDecoder(io.LimitReader(r.Body, 1<<16)).Decode(&q)
		s := d.session(q.Session)
		if s == nil {
			fail(w, http.StatusNotFound, fmt.Errorf("no session %q", q.Session))
			return
		}
		s.b.mu.Lock()
		p := s.b.pending[q.Key]
		s.b.mu.Unlock()
		if p == nil {
			fail(w, http.StatusNotFound, errors.New("that request isn't waiting any more"))
			return
		}
		ttl := time.Duration(q.TTL) * time.Second
		if q.TTL < 0 {
			ttl = -1
		}
		if p.vault {
			// The app's vault answers it: the secret, or a deny. A secret
			// only from the app itself (vault.go): any process of yours
			// may deny, none but the app may supply what's lent.
			if q.TTL != 0 {
				if err := vaultPeer(r); err != nil {
					d.refusePeer(w, "answer for the vault", err)
					return
				}
			}
			a := vaultAnswer{ttl: ttl, unlocked: q.Unlocked}
			switch plain, err := base64.RawURLEncoding.DecodeString(q.Secret); {
			case q.TTL == 0:
				a.err = errDenied{"in the prfect app"}
			case err != nil || len(plain) == 0:
				fail(w, http.StatusBadRequest, errors.New("this request waits for the prfect app's vault: answer with the secret, or deny"))
				return
			default:
				a.plain = plain
			}
			select {
			case p.supply <- a:
			default:
				fail(w, http.StatusConflict, errors.New("already answered"))
				return
			}
			json.NewEncoder(w).Encode(map[string]string{})
			return
		}
		// A deny goes as is; an approval needs Touch ID here, and the tab
		// checks its signature (approve.go): a call to this socket alone
		// can't approve anything.
		s.b.answer(p, ttl)
		s.b.mu.Lock()
		touch := p.touch
		s.b.mu.Unlock()
		json.NewEncoder(w).Encode(map[string]string{"touch": touch})
	})
	mux.HandleFunc("POST /v1/connect", func(w http.ResponseWriter, r *http.Request) {
		var q struct{ Online bool }
		json.NewDecoder(io.LimitReader(r.Body, 1<<16)).Decode(&q)
		if err := d.fetchCatalog(q.Online); err != nil {
			fail(w, http.StatusBadGateway, err)
			return
		}
		d.mu.Lock()
		n := len(d.known)
		d.mu.Unlock()
		fmt.Fprintf(w, "%d\n", n)
	})
	mux.HandleFunc("POST /v1/end", func(w http.ResponseWriter, r *http.Request) {
		key := sessionOf(r)
		if !d.end(key, "ended by you") {
			fail(w, http.StatusNotFound, fmt.Errorf("no session %q", key))
		}
	})
	return mux
}

// ---- running it ----

// peerListener only accepts connections from processes running as this
// user (the socket is 0600 too).
type peerListener struct{ net.Listener }

func (l peerListener) Accept() (net.Conn, error) {
	for {
		c, err := l.Listener.Accept()
		if err != nil {
			return nil, err
		}
		if uc, ok := c.(*net.UnixConn); ok {
			if uid, err := peerUID(uc); err == nil && uid == os.Getuid() {
				return c, nil
			}
		}
		c.Close()
	}
}

func (d *daemon) listen() (net.Listener, error) {
	if brokerUp(d.sock) {
		return nil, fmt.Errorf("prfectd is already running (%s)", d.sock)
	}
	if err := os.MkdirAll(filepath.Dir(d.sock), 0o700); err != nil {
		return nil, err
	}
	os.Remove(d.sock)
	os.Remove(d.sock + ".gen")
	ln, err := net.Listen("unix", d.sock)
	if err != nil {
		return nil, err
	}
	os.Chmod(d.sock, 0o600)
	return peerListener{ln}, nil
}

func (d *daemon) close() {
	d.mu.Lock()
	sessions := d.sessionList()
	d.mu.Unlock()
	for _, s := range sessions {
		d.end(s.key, "prfectd stopped")
	}
	os.Remove(d.sock)
	os.Remove(d.sock + ".gen")
	d.caMu.Lock()
	d.caClosed = true
	if d.dir != "" {
		os.RemoveAll(d.dir)
	}
	d.caMu.Unlock()
}

// daemonConfig is what `prfect daemon config` saves, for a prfectd started
// without flags (by the app's LaunchAgent).
type daemonConfig struct {
	Server string `json:"server,omitempty"`
	Strict *bool  `json:"strict,omitempty"`
}

func daemonConfigPath() string { return filepath.Join(configDir(), "daemon.json") }

func loadDaemonConfig() daemonConfig {
	var c daemonConfig
	if b, err := os.ReadFile(daemonConfigPath()); err == nil {
		json.Unmarshal(b, &c)
	}
	return c
}

// replacedSignal stops prfectd for its own upgrade (watchExecutable).
type replacedSignal struct{}

func (replacedSignal) String() string { return "prfect was replaced" }
func (replacedSignal) Signal()        {}

// watchExecutable: an upgrade or a rebuild replaces prfect's file under a
// running prfectd, which then runs the old code, and macOS can no longer
// vouch for it (the app refuses to talk to a process it can't check). Once
// nothing is lent or waiting, a prfectd that launchd or systemd runs stops,
// so they start the new one; one started by hand only says so.
func (d *daemon) watchExecutable(stop chan<- os.Signal, exe string, managed bool, every time.Duration) {
	start, err := os.Stat(exe)
	if err != nil {
		return
	}
	said := false
	t := time.NewTicker(every)
	defer t.Stop()
	for range t.C {
		now, err := os.Stat(exe)
		if err == nil && os.SameFile(start, now) && now.ModTime().Equal(start.ModTime()) {
			continue
		}
		busy := d.busy()
		switch {
		case managed && !busy:
			d.logf(true, "%s was replaced (an upgrade?): restarting with the new one", exe)
			stop <- replacedSignal{}
			return
		case !said && managed:
			d.logf(false, "%s was replaced (an upgrade?): prfectd restarts with it once nothing is lent or waiting", exe)
		case !said:
			d.logf(false, "%s was replaced (an upgrade?): restart prfectd to run it", exe)
		}
		said = true
	}
}

// underServiceManager says whether launchd or systemd runs this process,
// and starts it again when it exits with a failure.
func underServiceManager() bool {
	if s := os.Getenv("XPC_SERVICE_NAME"); s != "" && s != "0" {
		return true // launchd: the job's label
	}
	return os.Getenv("INVOCATION_ID") != "" // systemd
}

// busy says whether any session holds a lease or waits for an answer.
func (d *daemon) busy() bool {
	d.mu.Lock()
	sessions := d.sessionList()
	d.mu.Unlock()
	for _, s := range sessions {
		s.b.mu.Lock()
		n := len(s.b.pending)
		for _, l := range s.b.leases {
			if l.live(s.b.now()) {
				n++
			}
		}
		s.b.mu.Unlock()
		if n > 0 {
			return true
		}
	}
	return false
}

// ensureRexOnPath: under launchd, PATH is short. Rex installs its CLI in
// its server app.
func ensureRexOnPath() {
	if _, err := exec.LookPath("rex"); err == nil {
		return
	}
	home, _ := os.UserHomeDir()
	for _, dir := range []string{
		filepath.Join(home, "Library/Application Support/com.superlogical.rex/RexServer/Versions/Current/Rex Server.app/Contents/MacOS"),
		"/opt/homebrew/bin", "/usr/local/bin", filepath.Join(home, ".local/bin"),
	} {
		if isFile(filepath.Join(dir, "rex")) {
			os.Setenv("PATH", os.Getenv("PATH")+string(os.PathListSeparator)+dir)
			return
		}
	}
}

func daemonCommand() *cobra.Command {
	c := &cobra.Command{
		Use:   "daemon",
		Short: "Run prfectd: one credential broker for every session on this machine",
		Long: `prfectd is one broker for the whole machine: every Rex session (and any
terminal or Claude Code session that names itself) gets its own leases and
its own proxy password, through one proxy, one CA and one copy of your
credential list. The prfect app, the prfect pane and your tab approve.

  prfect daemon install      run it at login (launchd, or a systemd user unit)
  prfect daemon status       what's lent, to which session
  prfect daemon connect      fetch the credential list from your tab again

Restarting it ends every lease, as closing a prfect pane does.`,
		GroupID: "vault",
		Args:    cobra.NoArgs,
	}
	server := serverFlag(c)
	strict := c.Flags().Bool("strict", true, "refuse requests to a lent credential's hosts that carry some other token")
	touchID := c.Flags().Bool("touchid", true, "approve with this Mac's Touch ID (your tab must allow it once)")
	idle := c.Flags().Duration("idle", 8*time.Hour, "end a session outside Rex after this long without a request")
	c.PersistentFlags().StringVar(&daemonHost, "host", "", "act on this Rex host's prfectd, through the forward prfect rex approve --host keeps")
	c.Run = func(cmd *cobra.Command, _ []string) {
		if daemonHost != "" {
			log.Fatal("--host is for the daemon's subcommands (status, events, answer…): prfectd itself runs on the host")
		}
		cfg := loadDaemonConfig()
		if !cmd.Flags().Changed("server") && cfg.Server != "" {
			*server = cfg.Server
		}
		if !cmd.Flags().Changed("strict") && cfg.Strict != nil {
			*strict = *cfg.Strict
		}
		log.SetFlags(log.LstdFlags)
		log.SetPrefix("prfectd: ")
		ensureRexOnPath()
		// The pane's broker variables mustn't leak in from a shell that had them.
		os.Unsetenv("PRFECT_BROKER")
		os.Unsetenv("REX_BLOCK")
		srv := strings.TrimRight(*server, "/")
		d := newDaemon(srv, nil, daemonSock())
		d.ask = tabAsker{srv: srv, browser: true, onHello: d.heardTab}
		d.strict, d.idle = *strict, *idle
		d.mem = loadMemory(memoryPath())
		if daemonUp() {
			// Another one (the app's, or prfect daemon install's) has it: a
			// clean exit, so launchd doesn't start this one again.
			log.Printf("prfectd is already running (%s)", d.sock)
			return
		}
		ln, err := d.listen()
		if err != nil {
			log.Fatal(err)
		}
		defer d.close()
		if *touchID {
			if k, id, err := localApprover(srv); err == nil {
				d.localApprover, d.localID = k, id
				d.approver, d.approverID = k, id
			} else {
				log.Printf("no Touch ID approver here (%v): approve in your tab, or forward one (prfect rex approve)", err)
			}
		}
		go (&http.Server{Handler: d.control(), ConnContext: withPeerConn, ErrorLog: log.New(io.Discard, "", 0)}).Serve(ln)
		d.logf(true, "prfectd %s listening on %s (vault %s)", version, d.sock, srv)
		// The catalog: from a tab that's open now, else again every minute
		// until one is (prfect daemon connect asks with the browser).
		go func() {
			for !d.ready() {
				if err := d.fetchCatalog(true); err == nil {
					return
				}
				time.Sleep(time.Minute)
			}
		}()
		if *touchID {
			go d.watchApprover()
		}
		cleanSSHDir()
		if p := cachedSSHPlan(); p.Backend != nil {
			d.logf(true, "SSH: sessions get prfect's agent in front of %s", p.Backend.Name())
		}
		go d.lock.run(func(locked bool) {
			switch {
			case locked && hasRemoteKey(d.srv):
				d.logf(false, "this Mac's screen is locked: its remote key signs while another Mac's Touch ID is in control; otherwise requests wait until someone unlocks it")
			case locked:
				d.logf(false, "this Mac's screen is locked: requests wait until someone unlocks it")
			default:
				d.logf(true, "this Mac's screen is unlocked")
			}
			d.notify()
		})
		go func() {
			for range time.Tick(15 * time.Second) {
				d.reap()
			}
		}()
		sig := make(chan os.Signal, 1)
		signal.Notify(sig, os.Interrupt, syscall.SIGTERM, syscall.SIGHUP)
		if exe, err := os.Executable(); err == nil {
			go d.watchExecutable(sig, exe, underServiceManager(), 30*time.Second)
		}
		if _, ok := (<-sig).(replacedSignal); ok {
			// A failed exit: launchd (KeepAlive) or systemd (on-failure)
			// starts the new prfect in its place.
			d.close()
			os.Exit(75)
		}
		log.Print("stopping: every lease ends")
	}
	c.AddCommand(daemonInstallCommand(), daemonUninstallCommand(), daemonStatusCommand(), daemonEventsCommand(),
		daemonAnswerCommand(), daemonRevokeCommand(), daemonConnectCommand(), daemonEndCommand(), daemonConfigCommand(), daemonVaultCommand())
	return c
}

// daemonCall calls prfectd's control socket.
func daemonCall(method, path string, body any) ([]byte, error) {
	var rd io.Reader
	if body != nil {
		b, _ := json.Marshal(body)
		rd = bytes.NewReader(b)
	}
	req, _ := http.NewRequest(method, "http://prfectd"+path, rd)
	resp, err := brokerClient(daemonSock()).Do(req)
	if err != nil {
		return nil, fmt.Errorf("prfectd isn't running (%v): start it with `prfect daemon install`, or the prfect app", err)
	}
	defer resp.Body.Close()
	out, _ := io.ReadAll(resp.Body)
	if resp.StatusCode >= 300 {
		return out, errors.New(strings.TrimSpace(string(out)))
	}
	return out, nil
}

func daemonStatusCommand() *cobra.Command {
	c := &cobra.Command{Use: "status", Short: "What prfectd has lent, to which session", Args: cobra.NoArgs}
	asJSON := c.Flags().Bool("json", false, "print the snapshot as JSON")
	c.Run = func(*cobra.Command, []string) {
		out, err := daemonCall("GET", "/v1/status", nil)
		if err != nil {
			log.Fatal(err)
		}
		if *asJSON {
			os.Stdout.Write(out)
			return
		}
		var st daemonSnapshot
		if err := json.Unmarshal(out, &st); err != nil {
			log.Fatal(err)
		}
		head := fmt.Sprintf("prfectd %s (pid %d) · %s", st.Version, st.PID, st.Server)
		fmt.Fprintln(stdout, boldStyle.Render(head))
		switch {
		case st.Ready:
			fmt.Fprintf(stdout, "  %d credential%s · %s\n", len(st.Catalog), pluralS(len(st.Catalog)), st.approvedBy())
		case st.Fetching:
			fmt.Fprintln(stdout, "  "+warnStyle.Render("asking your prfect tab for your credential list…"))
		default:
			fmt.Fprintln(stdout, "  "+warnStyle.Render("no credential list yet: ")+cmdStyle.Render("prfect daemon connect")+dimStyle.Render(" ("+cmp.Or(st.Waiting, "no tab open")+")"))
		}
		for _, s := range st.Sessions {
			fmt.Fprintf(stdout, "\n%s %s\n", boldStyle.Render(cmp.Or(s.Label, s.Key)), dimStyle.Render(s.Key))
			for _, w := range s.Waiting {
				fmt.Fprintf(stdout, "  %s %-22s %s\n", warnStyle.Render("◆"), w.Label, dimStyle.Render(w.Who+" · "+w.Command))
			}
			for _, l := range s.Leases {
				until := "the session ends"
				if l.Until != nil {
					until = l.Until.Format("15:04")
				}
				fmt.Fprintf(stdout, "  %s %-22s %s\n", okStyle.Render("●"), l.Label, dimStyle.Render(fmt.Sprintf("until %s · %d req", until, l.Requests)))
			}
			if len(s.Waiting)+len(s.Leases) == 0 {
				fmt.Fprintln(stdout, "  "+dimStyle.Render("nothing lent"))
			}
		}
	}
	return c
}

func daemonEventsCommand() *cobra.Command {
	c := &cobra.Command{Use: "events", Short: "Stream prfectd's state, one JSON snapshot a line (for the app)", Args: cobra.NoArgs}
	session := c.Flags().String("session", "", "only this session")
	c.Run = func(*cobra.Command, []string) {
		q := ""
		if *session != "" {
			q = "?session=" + *session
		}
		resp, err := brokerClient(daemonSock()).Get("http://prfectd/v1/events" + q)
		if err != nil {
			log.Fatalf("prfectd isn't running: %v", err)
		}
		defer resp.Body.Close()
		sc := bufio.NewScanner(resp.Body)
		sc.Buffer(make([]byte, 1<<20), 16<<20)
		for sc.Scan() {
			os.Stdout.Write(append(sc.Bytes(), '\n'))
		}
	}
	return c
}

// answerTTL reads how long an answer approves for: 15m, 1h, session or deny.
func answerTTL(s string) (int64, error) {
	switch strings.ToLower(s) {
	case "deny", "no", "d":
		return 0, nil
	case "session", "s":
		return -1, nil
	}
	ttl, err := parseFor(s)
	if err != nil || ttl <= 0 {
		return 0, fmt.Errorf("%q: 15m, 1h, session or deny", s)
	}
	return int64(ttl / time.Second), nil
}

func daemonAnswerCommand() *cobra.Command {
	var secretStdin bool
	c := &cobra.Command{
		Use:   "answer <session> <request> <15m|1h|session|deny>",
		Short: "Answer a waiting request (an approval asks for Touch ID)",
		Args:  cobra.ExactArgs(3),
		Run: func(_ *cobra.Command, args []string) {
			ttl, err := answerTTL(args[2])
			if err != nil {
				log.Fatal(err)
			}
			body := map[string]any{"session": args[0], "key": args[1], "ttl": ttl}
			if secretStdin {
				// The prfect app's vault answers with what a box opened
				// to (vault.go): on stdin, never in argv.
				plain, err := io.ReadAll(io.LimitReader(os.Stdin, 1<<20))
				if err != nil {
					log.Fatal(err)
				}
				body["secret"] = b64u(plain)
				clear(plain)
			}
			out, err := daemonCall("POST", "/v1/answer", body)
			if err != nil {
				log.Fatal(err)
			}
			var r struct{ Touch string }
			json.Unmarshal(out, &r)
			if r.Touch != "" {
				notef("%s", r.Touch)
			}
		},
	}
	c.Flags().BoolVar(&secretStdin, "secret-stdin", false, "answer for the prfect app's vault: the opened box on stdin")
	c.Flags().MarkHidden("secret-stdin")
	return c
}

func daemonRevokeCommand() *cobra.Command {
	c := &cobra.Command{Use: "revoke", Short: "End leases: one (--session, --key), a session's, or every one (--all)", Args: cobra.NoArgs}
	session := c.Flags().String("session", "", "the session")
	key := c.Flags().String("key", "", "the lease (as status --json names it)")
	all := c.Flags().Bool("all", false, "every lease in every session")
	c.Run = func(*cobra.Command, []string) {
		if *session == "" && !*all {
			log.Fatal("--session, or --all")
		}
		out, err := daemonCall("POST", "/v1/revoke", map[string]any{"session": *session, "key": *key, "all": *all})
		if err != nil {
			log.Fatal(err)
		}
		okf("ended %s lease(s)", strings.TrimSpace(string(out)))
	}
	return c
}

func daemonConnectCommand() *cobra.Command {
	c := &cobra.Command{Use: "connect", Short: "Fetch your credential list from your prfect tab again", Args: cobra.NoArgs}
	online := c.Flags().Bool("online", false, "only from a tab that's open now (don't open the browser)")
	c.Run = func(*cobra.Command, []string) {
		if !*online {
			notef("%s", dimStyle.Render("prfectd is asking your prfect tab for your credential list…"))
		}
		out, err := daemonCall("POST", "/v1/connect", map[string]any{"online": *online})
		if err != nil {
			log.Fatal(err)
		}
		okf("prfectd has %s credential(s)", strings.TrimSpace(string(out)))
	}
	return c
}

func daemonEndCommand() *cobra.Command {
	return &cobra.Command{
		Use: "end <session>", Short: "End a session and every lease it holds", Args: cobra.ExactArgs(1),
		Run: func(_ *cobra.Command, args []string) {
			if _, err := daemonCall("POST", "/v1/end", map[string]any{"session": args[0]}); err != nil {
				log.Fatal(err)
			}
			okf("ended %s", args[0])
		},
	}
}

func daemonConfigCommand() *cobra.Command {
	c := &cobra.Command{Use: "config", Short: "Save prfectd's settings (used when it starts without flags)", Args: cobra.NoArgs}
	server := c.Flags().String("server", "", "the vault server")
	strict := c.Flags().Bool("strict", true, "refuse tokens prfect didn't lend")
	c.Run = func(cmd *cobra.Command, _ []string) {
		cfg := loadDaemonConfig()
		if cmd.Flags().Changed("server") {
			cfg.Server = strings.TrimRight(*server, "/")
		}
		if cmd.Flags().Changed("strict") {
			cfg.Strict = strict
		}
		b, _ := json.MarshalIndent(cfg, "", "  ")
		os.MkdirAll(configDir(), 0o700)
		if err := os.WriteFile(daemonConfigPath(), append(b, '\n'), 0o600); err != nil {
			log.Fatal(err)
		}
		os.Stdout.Write(append(b, '\n'))
		if cmd.Flags().NFlag() > 0 && daemonUp() {
			notef("restart prfectd for it to take effect (it ends every lease)")
		}
	}
	return c
}

// daemonSession is the session a command in this terminal belongs to:
// $PRFECT_SESSION, else its Rex session.
func daemonSession() string {
	if s := os.Getenv("PRFECT_SESSION"); s != "" {
		return s
	}
	if w, err := rexWho(); err == nil {
		return w.SessionID
	}
	return ""
}
