package main

import (
	"bufio"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// onlyTab approves for one session and denies every other: what a session
// is lent must never reach another.
type onlyTab struct {
	fakeTab
	allow string
	mu    sync.Mutex
	asked []string // the sessions it was asked for
}

func (o *onlyTab) grant(k *known, req grantRequest, info *rexInfo) (*credential, time.Duration, error) {
	o.mu.Lock()
	o.asked = append(o.asked, info.SessionID)
	o.mu.Unlock()
	if info.SessionID != o.allow {
		return nil, 0, errDenied{"not this session"}
	}
	return o.fakeTab.grant(k, req, info)
}

func (o *onlyTab) catalog(*rexInfo) ([]catalogEntry, error) { return nil, nil }

type daemonRig struct {
	rexLs atomic.Value // what the fake `rex ls --json` says
	d     *daemon
	tab   *onlyTab
	up    interface{ Certificate() *x509.Certificate }
	port  string
	ctl   *http.Client
}

func newDaemonRig(t *testing.T) *daemonRig {
	r := &daemonRig{}
	old := rexCLI
	rexCLI = func(args ...string) ([]byte, error) {
		if ls, _ := r.rexLs.Load().(string); ls != "" && len(args) > 0 && args[0] == "ls" {
			return []byte(ls), nil
		}
		return nil, errors.New("no Rex in tests")
	}
	t.Cleanup(func() { rexCLI = old })
	up := echoUpstream(t)
	_, port, _ := net.SplitHostPort(up.Listener.Addr().String())
	dir, err := os.MkdirTemp("", "pd")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(dir) })
	tab := &onlyTab{fakeTab: fakeTab{secret: testSecret}, allow: "session:a"}
	d := newDaemon("", tab, filepath.Join(dir, "d.sock"))
	if err := d.setCatalog(githubCatalog(port)); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(d.close)
	dial := func(ctx context.Context, network, addr string) (net.Conn, error) {
		return (&net.Dialer{}).DialContext(ctx, "tcp", up.Listener.Addr().String())
	}
	roots := up.Client().Transport.(*http.Transport).TLSClientConfig.RootCAs
	d.proxy.dial = dial
	d.proxy.upstream = &http.Transport{DialContext: dial, TLSClientConfig: &tls.Config{RootCAs: roots, ServerName: "example.com"}}
	ln, err := d.listen()
	if err != nil {
		t.Fatal(err)
	}
	go (&http.Server{Handler: d.control(), ConnContext: withPeerConn}).Serve(ln)
	r.d, r.tab, r.up, r.port, r.ctl = d, tab, up, port, brokerClient(d.sock)
	return r
}

// client is a program in a session: the proxy with that session's password.
func (r *daemonRig) client(t *testing.T, user, pass string) *http.Client {
	pool := x509.NewCertPool()
	pool.AppendCertsFromPEM(r.d.proxy.caPEMs())
	pool.AddCert(r.up.Certificate())
	pu, _ := url.Parse("http://" + r.d.addr)
	pu.User = url.UserPassword(user, pass)
	return &http.Client{Transport: &http.Transport{Proxy: http.ProxyURL(pu), TLSClientConfig: &tls.Config{RootCAs: pool}}}
}

func (r *daemonRig) get(t *testing.T, c *http.Client, host, auth string) (int, string) {
	t.Helper()
	req, _ := http.NewRequest("GET", "https://"+host+":"+r.port+"/user", nil)
	if auth != "" {
		req.Header.Set("Authorization", auth)
	}
	resp, err := c.Do(req)
	if err != nil {
		return 0, err.Error()
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(resp.Body)
	return resp.StatusCode, string(b)
}

func (r *daemonRig) env(t *testing.T, session string) map[string]string {
	t.Helper()
	resp, err := r.ctl.Get("http://d/v1/env?session=" + url.QueryEscape(session) + "&block=block:01a2")
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	out := map[string]string{}
	sc := bufio.NewScanner(resp.Body)
	for sc.Scan() {
		k, v, _ := strings.Cut(strings.TrimPrefix(sc.Text(), "export "), "=")
		out[k] = strings.Trim(v, "'")
	}
	return out
}

func TestDaemonSessionsDontShareLeases(t *testing.T) {
	r := newDaemonRig(t)
	ea, eb := r.env(t, "session:a"), r.env(t, "session:b")
	ua, _ := url.Parse(ea["HTTPS_PROXY"])
	ub, _ := url.Parse(eb["HTTPS_PROXY"])
	pa, _ := ua.User.Password()
	pb, _ := ub.User.Password()
	if pa == "" || pb == "" || pa == pb {
		t.Fatalf("sessions need their own proxy passwords: %q %q", pa, pb)
	}
	if ea["PRFECT_SESSION"] != "session:a" || ea["PRFECT_BROKER"] != r.d.sock {
		t.Fatalf("env %v", ea)
	}
	// The placeholder is the catalog's, shared; the password isn't.
	if ea["GH_TOKEN"] == "" || ea["GH_TOKEN"] != eb["GH_TOKEN"] {
		t.Fatalf("placeholders %q %q", ea["GH_TOKEN"], eb["GH_TOKEN"])
	}
	auth := "token " + ea["GH_TOKEN"]

	// Session A is approved and lent the secret.
	code, body := r.get(t, r.client(t, "rex-01a2", pa), "api.example.test", auth)
	if code != 200 || !strings.Contains(body, testSecret) {
		t.Fatalf("session a: %d %s", code, body)
	}
	// Session B, with B's password, is asked about separately, even when it
	// claims A's pane, and gets nothing when that's denied.
	code, body = r.get(t, r.client(t, "rex-01a2", pb), "api.example.test", auth)
	if code != 403 || strings.Contains(body, testSecret) {
		t.Fatalf("session b got a's lease: %d %s", code, body)
	}
	r.tab.mu.Lock()
	asked := strings.Join(r.tab.asked, ",")
	r.tab.mu.Unlock()
	if asked != "session:a,session:b" {
		t.Fatalf("the tab was asked for %s", asked)
	}
	// No password, or a wrong one: nothing at all.
	for _, pass := range []string{"", "nope", pa + "x"} {
		if code, body := r.get(t, r.client(t, "rex-01a2", pass), "api.example.test", auth); code == 200 || strings.Contains(body, testSecret) {
			t.Fatalf("password %q: %d %s", pass, code, body)
		}
	}
	// Base URL mode: the path's password picks the session too.
	resp, err := http.Get(eb["PRFECT_RUN_BASE"] + "/api.example.test:" + r.port + "/user?t=" + url.QueryEscape(ea["GH_TOKEN"]))
	if err != nil {
		t.Fatal(err)
	}
	b, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if strings.Contains(string(b), testSecret) {
		t.Fatalf("b's base URL got a's secret: %s", b)
	}
	// A is still lent; revoking B's (nothing) doesn't touch it.
	if n := r.d.session("session:b").b.revoke(nil); n != 0 {
		t.Fatalf("b revoked %d", n)
	}
	if st := r.d.session("session:a").b.status(); len(st.Leases) != 1 {
		t.Fatalf("a's leases %+v", st.Leases)
	}
}

func TestDaemonEndsSessionsAndKeepsTheirPassword(t *testing.T) {
	r := newDaemonRig(t)
	e := r.env(t, "claude:abc")
	r.d.idle = time.Minute
	r.d.session("claude:abc").seen.Store(time.Now().Add(-2 * time.Minute).Unix())
	r.d.reap()
	if r.d.session("claude:abc") != nil {
		t.Fatal("an idle session outside Rex wasn't ended")
	}
	// Its shell still has its variables: a request starts it again, with
	// the same password.
	if e2 := r.env(t, "claude:abc"); e2["HTTPS_PROXY"] != e["HTTPS_PROXY"] {
		t.Fatalf("a restarted session changed its password: %q → %q", e["HTTPS_PROXY"], e2["HTTPS_PROXY"])
	}
	// Rex sessions end when Rex no longer lists them.
	r.env(t, "session:gone")
	r.rexLs.Store(`{"sessions":[{"session_id":"session:a"}]}`)
	r.d.reap()
	if r.d.session("session:gone") != nil {
		t.Fatal("a closed Rex session wasn't ended")
	}
	// A bad session name isn't one.
	if _, err := r.d.register("../../etc"); err == nil {
		t.Fatal("registered a path as a session")
	}
}

func TestDaemonCatalogRefresh(t *testing.T) {
	r := newDaemonRig(t)
	e := r.env(t, "session:a")
	ua, _ := url.Parse(e["HTTPS_PROXY"])
	pa, _ := ua.User.Password()
	auth := "token " + e["GH_TOKEN"]
	if code, _ := r.get(t, r.client(t, "rex-01a2", pa), "api.example.test", auth); code != 200 {
		t.Fatalf("no lease: %d", code)
	}
	oldCA := r.d.proxy.caPEMs()
	// The same GitHub, the Anthropic key's hosts changed, and a new host.
	cat := githubCatalog(r.port)
	cat[1].Hosts = []string{"llm2.example.test:" + r.port}
	cat = append(cat, catalogEntry{ID: 11, Name: "OpenAI", Hosts: []string{"api.openai.test:" + r.port}, Env: "OPENAI_API_KEY"})
	if err := r.d.setCatalog(cat); err != nil {
		t.Fatal(err)
	}
	e2 := r.env(t, "session:a")
	if e2["GH_TOKEN"] != e["GH_TOKEN"] {
		t.Fatal("an unchanged credential's placeholder changed")
	}
	if e2["OPENAI_API_KEY"] == "" {
		t.Fatalf("the new credential isn't in the env: %v", e2)
	}
	if st := r.d.session("session:a").b.status(); len(st.Leases) != 1 {
		t.Fatalf("the unchanged credential's lease ended: %+v", st)
	}
	// New hosts get a new CA; the old one still issues for its hosts.
	pems := r.d.proxy.caPEMs()
	if !strings.HasPrefix(string(pems), string(oldCA)) || len(pems) <= len(oldCA) {
		t.Fatal("the CA files should keep the old CA and add one")
	}
	if !r.d.proxy.caFor("api.openai.test").covers("api.openai.test") || r.d.proxy.caFor("api.example.test") != r.d.proxy.ca {
		t.Fatal("caFor picked the wrong CA")
	}
	// A credential that's gone ends its leases.
	if err := r.d.setCatalog(cat[1:]); err != nil {
		t.Fatal(err)
	}
	if st := r.d.session("session:a").b.status(); len(st.Leases) != 0 {
		t.Fatalf("a removed credential is still lent: %+v", st.Leases)
	}
}

func TestDaemonEventsAndAnswer(t *testing.T) {
	r := newDaemonRig(t)
	r.tab.allow = "session:w"
	r.tab.delay = 500 * time.Millisecond
	e := r.env(t, "session:w")
	ua, _ := url.Parse(e["HTTPS_PROXY"])
	pw, _ := ua.User.Password()
	go r.get(t, r.client(t, "rex-01a2", pw), "api.example.test", "token "+e["GH_TOKEN"])

	resp, err := r.ctl.Get("http://d/v1/events?session=session:w")
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	sc := bufio.NewScanner(resp.Body)
	sc.Buffer(make([]byte, 1<<20), 1<<24)
	var waiting *waitSnap
	deadline := time.Now().Add(5 * time.Second)
	for waiting == nil && time.Now().Before(deadline) && sc.Scan() {
		var st daemonSnapshot
		if err := json.Unmarshal(sc.Bytes(), &st); err != nil {
			t.Fatal(err)
		}
		if !st.Ready || len(st.Sessions) != 1 {
			t.Fatalf("snapshot %+v", st)
		}
		if w := st.Sessions[0].Waiting; len(w) == 1 {
			waiting = &w[0]
		}
	}
	if waiting == nil || waiting.Name != "GitHub" || !strings.Contains(waiting.Command, "GET api.example.test/user") {
		t.Fatalf("waiting %+v", waiting)
	}
	// The mirror the pane draws has it too.
	m := mirrorBroker(r.d.snapshot("session:w", 50), "session:w")
	if len(m.pending) != 1 || m.pending[waiting.Key] == nil || m.pending[waiting.Key].k.Name != "GitHub" {
		t.Fatalf("mirror %+v", m.pending)
	}
	// Without an approver, the socket can deny but not approve.
	out, _ := json.Marshal(map[string]any{"session": "session:w", "key": waiting.Key, "ttl": 3600})
	ar, err := r.ctl.Post("http://d/v1/answer", "application/json", strings.NewReader(string(out)))
	if err != nil {
		t.Fatal(err)
	}
	b, _ := io.ReadAll(ar.Body)
	ar.Body.Close()
	if !strings.Contains(string(b), "needs Touch ID") {
		t.Fatalf("an approval without Touch ID: %s", b)
	}
	// An unknown request or session is refused.
	out, _ = json.Marshal(map[string]any{"session": "session:w", "key": "nope", "ttl": 0})
	if ar, _ := r.ctl.Post("http://d/v1/answer", "application/json", strings.NewReader(string(out))); ar.StatusCode != 404 {
		t.Fatalf("answered an unknown request: %d", ar.StatusCode)
	}
}

func TestDaemonControlNeedsASession(t *testing.T) {
	r := newDaemonRig(t)
	resp, _ := r.ctl.Get("http://d/v1/env")
	if resp.StatusCode != http.StatusServiceUnavailable {
		t.Fatalf("env without a session: %d", resp.StatusCode)
	}
	resp, _ = r.ctl.Post("http://d/v1/want", "application/json", strings.NewReader(`{"query":"github"}`))
	var w wantReply
	json.NewDecoder(resp.Body).Decode(&w)
	if w.OK || !strings.Contains(w.Error, "which session") {
		t.Fatalf("want without a session: %+v", w)
	}
	// A daemon without a catalog has nothing to give out yet.
	d := newDaemon("", &fakeTab{}, filepath.Join(t.TempDir(), "x.sock"))
	if _, err := d.register("session:a"); err == nil || !strings.Contains(err.Error(), "no credential list yet") {
		t.Fatalf("register without a catalog: %v", err)
	}
}

// A prfectd whose file is replaced under it (an upgrade) stops for launchd
// to start the new one, but not while something is lent.
func TestDaemonStopsWhenReplaced(t *testing.T) {
	r := newDaemonRig(t)
	r.env(t, "session:u")
	exe := filepath.Join(t.TempDir(), "prfect")
	os.WriteFile(exe, []byte("old"), 0o755)
	s := r.d.session("session:u")
	s.b.mu.Lock()
	s.b.leases["k"] = &lease{until: time.Now().Add(time.Hour)}
	s.b.mu.Unlock()
	stop := make(chan os.Signal, 1)
	go r.d.watchExecutable(stop, exe, true, 10*time.Millisecond)

	time.Sleep(50 * time.Millisecond)
	os.Remove(exe)
	os.WriteFile(exe, []byte("new"), 0o755)
	select {
	case <-stop:
		t.Fatal("stopped while a lease was lent")
	case <-time.After(100 * time.Millisecond):
	}
	s.b.mu.Lock()
	delete(s.b.leases, "k")
	s.b.mu.Unlock()
	select {
	case sig := <-stop:
		if _, ok := sig.(replacedSignal); !ok {
			t.Fatalf("stopped with %v", sig)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("didn't stop once nothing was lent")
	}
}
