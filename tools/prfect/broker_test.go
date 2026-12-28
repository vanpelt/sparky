package main

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// fakeTab answers like your tab would: with the secret, or a denial.
type fakeTab struct {
	secret string
	deny   bool
	ttl    time.Duration
	delay  time.Duration
	asks   atomic.Int32
	mu     sync.Mutex
	last   grantRequest
	info   *rexInfo
	renew  string
}

func (f *fakeTab) catalog(*rexInfo) ([]catalogEntry, error) { return nil, nil }

func (f *fakeTab) allowApprover(*rexInfo) error { return nil }

func (f *fakeTab) sign(k *known, req grantRequest, info *rexInfo, renew string) (string, time.Duration, string, error) {
	f.asks.Add(1)
	f.mu.Lock()
	f.last, f.info, f.renew = req, info, renew
	f.mu.Unlock()
	if f.deny {
		return "", 0, "", errDenied{"denied in the browser"}
	}
	return "jwt-ok", f.ttl, "lease-1", nil
}

func (f *fakeTab) grant(k *known, req grantRequest, info *rexInfo) (*credential, time.Duration, error) {
	f.asks.Add(1)
	f.mu.Lock()
	f.last, f.info = req, info
	f.mu.Unlock()
	time.Sleep(f.delay)
	if f.deny {
		return nil, 0, errDenied{"denied in the browser"}
	}
	body, _ := json.Marshal(map[string]any{"v": 1, "secret": f.secret, "hosts": k.Hosts, "env": k.Env, "header": k.Header, "sign": k.Sign})
	c, err := parseCredential(k.ID, SealMeta{Kind: credentialKind, Name: k.Name}, body)
	return c, f.ttl, err
}

type brokerRig struct {
	b     *broker
	tab   *fakeTab
	up    *httptest.Server
	port  string
	proxy *httptest.Server
}

func newBrokerRig(t *testing.T, entries func(port string) []catalogEntry) *brokerRig {
	return newBrokerRigWith(t, nil, entries)
}

// newBrokerRigWith: every host resolves to upstream (nil: the echo server).
func newBrokerRigWith(t *testing.T, upstream *httptest.Server, entries func(port string) []catalogEntry) *brokerRig {
	old := rexCLI
	rexCLI = func(...string) ([]byte, error) { return nil, errors.New("no Rex in tests") }
	t.Cleanup(func() { rexCLI = old })
	up := upstream
	if up == nil {
		up = echoUpstream(t)
	}
	_, port, _ := net.SplitHostPort(up.Listener.Addr().String())
	tab := &fakeTab{secret: testSecret}
	b, err := newBroker(rexInfo{Session: "test"}, tab, entries(port))
	if err != nil {
		t.Fatal(err)
	}
	dial := func(ctx context.Context, network, addr string) (net.Conn, error) {
		return (&net.Dialer{}).DialContext(ctx, "tcp", up.Listener.Addr().String())
	}
	roots := up.Client().Transport.(*http.Transport).TLSClientConfig.RootCAs
	b.proxy.dial = dial
	b.proxy.upstream = &http.Transport{DialContext: dial, TLSClientConfig: &tls.Config{RootCAs: roots, ServerName: "example.com"}}
	ps := httptest.NewServer(b)
	t.Cleanup(ps.Close)
	b.addr = ps.Listener.Addr().String()
	return &brokerRig{b: b, tab: tab, up: up, port: port, proxy: ps}
}

func githubCatalog(port string) []catalogEntry {
	return []catalogEntry{
		{ID: 7, Name: "GitHub", Hosts: []string{"api.example.test:" + port}, Env: "GH_TOKEN", Prefix: "ghp_"},
		{ID: 9, Name: "Anthropic", Hosts: []string{"llm.example.test:" + port}, Env: "ANTHROPIC_API_KEY", Header: "X-Api-Key: {secret}"},
	}
}

func (r *brokerRig) client(user string) *http.Client {
	pool := x509.NewCertPool()
	pool.AddCert(r.b.proxy.ca.cert)
	pool.AddCert(r.up.Certificate())
	pu, _ := url.Parse(r.proxy.URL)
	pu.User = url.UserPassword(user, r.b.pass)
	return &http.Client{Transport: &http.Transport{Proxy: http.ProxyURL(pu), TLSClientConfig: &tls.Config{RootCAs: pool}}}
}

func (r *brokerRig) get(t *testing.T, c *http.Client, host, path string, hdr map[string]string) (int, string) {
	t.Helper()
	req, _ := http.NewRequest("GET", "https://"+host+":"+r.port+path, nil)
	for k, v := range hdr {
		req.Header.Set(k, v)
	}
	resp, err := c.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(resp.Body)
	return resp.StatusCode, string(b)
}

func (r *brokerRig) ph(id int64) string {
	for _, k := range r.b.catalog() {
		if k.ID == id {
			return k.placeholder()
		}
	}
	return ""
}

func TestBrokerAsksOnFirstUseThenLends(t *testing.T) {
	r := newBrokerRig(t, githubCatalog)
	if !strings.HasPrefix(r.ph(7), "ghp_prfect_placeholder_") {
		t.Fatalf("placeholder %q should keep the public prefix", r.ph(7))
	}
	c := r.client("rex-01a2")
	code, body := r.get(t, c, "api.example.test", "/user", map[string]string{"Authorization": "token " + r.ph(7)})
	if code != 200 || !strings.Contains(body, "token "+testSecret) {
		t.Fatalf("got %d %s, want the secret added after approval", code, body)
	}
	if r.tab.asks.Load() != 1 || r.tab.last.Requester != "rex-01a2" || !strings.Contains(r.tab.last.Command, "GET api.example.test/user") {
		t.Fatalf("the tab was asked %d times, last %+v", r.tab.asks.Load(), r.tab.last)
	}
	// The lease holds: no second question.
	r.get(t, c, "api.example.test", "/repos", map[string]string{"Authorization": "token " + r.ph(7)})
	if r.tab.asks.Load() != 1 {
		t.Fatalf("asked again during the lease")
	}
	if st := r.b.status(); len(st.Leases) != 1 || st.Leases[0].Requests != 2 || st.Leases[0].Until != "session" {
		t.Fatalf("status %+v", st)
	}
}

func TestBrokerPassesRequestsThatDontNeedTheSecret(t *testing.T) {
	r := newBrokerRig(t, githubCatalog)
	c := r.client("rex-01a2")
	// An agent calling its model API with its own key: the header is already
	// there, and no placeholder: pass it through, ask nothing.
	code, body := r.get(t, c, "llm.example.test", "/v1/messages", map[string]string{"X-Api-Key": "sk-ant-agents-own"})
	if code != 200 || !strings.Contains(body, "sk-ant-agents-own") || r.tab.asks.Load() != 0 {
		t.Fatalf("got %d %s after %d asks", code, body, r.tab.asks.Load())
	}
	// GitHub without the placeholder: an unauthenticated call, not ours to gate.
	if code, _ := r.get(t, c, "api.example.test", "/zen", nil); code != 200 || r.tab.asks.Load() != 0 {
		t.Fatalf("an unauthenticated request was held (code %d, %d asks)", code, r.tab.asks.Load())
	}
}

func TestBrokerDenialIsAnAnswerAgentsCanRead(t *testing.T) {
	r := newBrokerRig(t, githubCatalog)
	r.tab.deny = true
	c := r.client("rex-01a2")
	code, body := r.get(t, c, "api.example.test", "/user", map[string]string{"Authorization": "token " + r.ph(7)})
	if code != 403 || !strings.Contains(body, `did not approve the credential "GitHub"`) || !strings.Contains(body, "Don't retry") || strings.Contains(body, testSecret) {
		t.Fatalf("got %d %q", code, body)
	}
	// Within the cooldown it doesn't ask again.
	r.get(t, c, "api.example.test", "/user", map[string]string{"Authorization": "token " + r.ph(7)})
	if r.tab.asks.Load() != 1 {
		t.Fatalf("asked %d times during the cooldown", r.tab.asks.Load())
	}
}

func TestBrokerCoalescesConcurrentAsks(t *testing.T) {
	r := newBrokerRig(t, githubCatalog)
	r.tab.delay = 200 * time.Millisecond
	c := r.client("rex-01a2")
	var wg sync.WaitGroup
	for i := 0; i < 5; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if code, _ := r.get(t, c, "api.example.test", "/user", map[string]string{"Authorization": "token " + r.ph(7)}); code != 200 {
				t.Errorf("code %d", code)
			}
		}()
	}
	wg.Wait()
	if n := r.tab.asks.Load(); n != 1 {
		t.Fatalf("five requests asked %d times, want one question", n)
	}
}

func TestBrokerLeaseExpiresAndRevokes(t *testing.T) {
	r := newBrokerRig(t, githubCatalog)
	r.tab.ttl = 15 * time.Minute
	now := time.Now()
	r.b.now = func() time.Time { return now }
	c := r.client("rex-01a2")
	hdr := map[string]string{"Authorization": "token " + r.ph(7)}
	r.get(t, c, "api.example.test", "/user", hdr)
	now = now.Add(16 * time.Minute)
	r.get(t, c, "api.example.test", "/user", hdr)
	if r.tab.asks.Load() != 2 {
		t.Fatalf("an expired lease was used (%d asks)", r.tab.asks.Load())
	}
	k, _ := r.b.find("github")
	if r.b.revoke(k) != 1 {
		t.Fatal("revoke found no lease")
	}
	if st := r.b.status(); len(st.Leases) != 0 {
		t.Fatalf("still live after revoke: %+v", st.Leases)
	}
}

func TestBrokerHeaderCredentialAndBaseURL(t *testing.T) {
	r := newBrokerRig(t, githubCatalog)
	// Base URL mode: http://addr/<nonce>/<host>/path, the header is added.
	resp, err := http.Get("http://" + r.b.addr + "/" + r.b.pass + "/llm.example.test:" + r.port + "/v1/models")
	if err != nil {
		t.Fatal(err)
	}
	b, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.StatusCode != 200 || !strings.Contains(string(b), testSecret) {
		t.Fatalf("got %d %s", resp.StatusCode, b)
	}
}

func TestBrokerFind(t *testing.T) {
	r := newBrokerRig(t, githubCatalog)
	for q, want := range map[string]int64{"github": 7, "GitHub": 7, "#9": 9, "9": 9, "anth": 9, "https://api.example.test:" + r.port + "/x": 7} {
		k, err := r.b.find(q)
		if err != nil || k.ID != want {
			t.Errorf("find(%q) = %v, %v; want #%d", q, k, err, want)
		}
	}
	if _, err := r.b.find("cloudflare"); err == nil || !strings.Contains(err.Error(), "GitHub") {
		t.Errorf("an unknown name should list what exists: %v", err)
	}
}

func TestBrokerEnvLeavesTheAgentsOwnAPIAlone(t *testing.T) {
	r := newBrokerRig(t, githubCatalog)
	r.b.sock, r.b.bundle, r.b.caFile = "/s", "/b", "/c"
	env := strings.Join(r.b.env("block:01a2", false), "\n")
	if !strings.Contains(env, "GH_TOKEN="+r.ph(7)) || strings.Contains(env, "ANTHROPIC_API_KEY") {
		t.Fatalf("env:\n%s", env)
	}
	if !strings.Contains(env, "HTTPS_PROXY=http://rex-01a2:"+r.b.pass+"@") {
		t.Fatalf("the proxy user should name the pane:\n%s", env)
	}
	if !strings.Contains(strings.Join(r.b.env("block:01a2", true), "\n"), "ANTHROPIC_API_KEY="+r.ph(9)) {
		t.Fatal("--all should include ANTHROPIC_*")
	}
}

func TestBrokerRejectsABadCatalog(t *testing.T) {
	for _, e := range []catalogEntry{
		{ID: 1, Name: "x", Hosts: []string{"https://evil.test/path"}, Env: "X"},
		{ID: 1, Name: "x", Hosts: []string{"10.0.0.1"}, Env: "X"},
		{ID: 1, Name: "x", Hosts: []string{"a.test"}, Header: "Host: {secret}"},
	} {
		if _, err := newBroker(rexInfo{}, &fakeTab{}, []catalogEntry{e}); err == nil {
			t.Errorf("accepted %+v", e)
		}
	}
	// An unknown prefix isn't copied into the placeholder.
	ks, _ := validCatalog([]catalogEntry{{ID: 1, Name: "x", Hosts: []string{"a.test"}, Env: "X", Prefix: "secretpart"}})
	if !strings.HasPrefix(ks[0].placeholder(), "prfect_placeholder_") {
		t.Fatalf("placeholder %q", ks[0].placeholder())
	}
}

func TestBrokerControlSocketWant(t *testing.T) {
	r := newBrokerRig(t, githubCatalog)
	sock := filepath.Join(t.TempDir(), "b.sock")
	ln, err := net.Listen("unix", sock)
	if err != nil {
		t.Fatal(err)
	}
	go http.Serve(ln, r.b.control())
	t.Cleanup(func() { ln.Close() })
	resp, err := brokerClient(sock).Post("http://broker/v1/want", "application/json", strings.NewReader(`{"query":"github","why":"open the PR","for":3600}`))
	if err != nil {
		t.Fatal(err)
	}
	var w wantReply
	json.NewDecoder(resp.Body).Decode(&w)
	if !w.OK || w.Name != "GitHub" || w.Env != "GH_TOKEN" {
		t.Fatalf("%+v", w)
	}
	if r.tab.last.Why != "open the PR" || r.tab.last.TTL != time.Hour {
		t.Fatalf("the tab should see the reason and the time asked for: %+v", r.tab.last)
	}
}

func TestStatusSeq(t *testing.T) {
	got := statusSeq("prfect", "blocked", "auth", "prfect", "Approve GitHub")
	want := "\x1b]7501;state=blocked:id=prfect:kind=auth:app=prfect:title=cHJmZWN0:msg=QXBwcm92ZSBHaXRIdWI=\x07"
	if got != want {
		t.Fatalf("%q\n%q", got, want)
	}
	if statusSeq("prfect", "clear", "", "x", "y") != "\x1b]7501;state=clear:id=prfect\x07" {
		t.Fatal("clear carries only the id")
	}
	// Revision 0.4: no control characters (C0 or C1) in title or msg, a
	// kind only when blocked, and a bad id or state drops the report.
	if s := statusSeq("prfect", "blocked", "auth", "a\u0085b", "line\none"); strings.Contains(s, "\n") || !strings.Contains(s, "kind=auth") {
		t.Fatalf("control characters reached the report: %q", s)
	}
	if strings.Contains(statusSeq("", "working", "auth", "", "x"), "kind=") {
		t.Fatal("a kind on a state that isn't blocked")
	}
	if statusSeq("bad id!", "blocked", "", "", "") != "" || statusSeq("", "sleeping", "", "", "") != "" {
		t.Fatal("an invalid id or state should drop the report")
	}
}

// TestRexLive checks the Rex plumbing in a real Rex pane:
//
//	PRFECT_REX_TEST=1 go test -run RexLive -v
func TestRexLive(t *testing.T) {
	if os.Getenv("PRFECT_REX_TEST") == "" || !inRex() {
		t.Skip("set PRFECT_REX_TEST=1 and run in a Rex pane")
	}
	w, err := rexWho()
	if err != nil {
		t.Fatal(err)
	}
	p := rexPane(w.BlockID)
	t.Logf("session %s (%q) pane %+v", w.SessionID, rexSessionLabel(w.SessionID), p)
	if p.TTY == "" {
		t.Fatal("no tty for the pane")
	}
	flagPane(p, "7", "blocked", "auth", "prfect: test", "Approve GitHub in prfect: GET api.github.com/user")
	out, _ := rexCLI("api", "call", "-s", w.BlockID, "com.superlogical.terminal.program_status", `{"block_id":"`+w.BlockID+`","args":{}}`)
	flagPane(p, "7", "clear", "", "", "")
	if !strings.Contains(string(out), `"id":"prfect/7"`) || !strings.Contains(string(out), `"kind":"auth"`) {
		t.Fatalf("Rex didn't record the status: %s", out)
	}
	// clear removed it, and left the program's own record alone.
	after, _ := rexCLI("api", "call", "-s", w.BlockID, "com.superlogical.terminal.program_status", `{"block_id":"`+w.BlockID+`","args":{}}`)
	if strings.Contains(string(after), "prfect/7") {
		t.Fatalf("clear didn't remove the record: %s", after)
	}
}

func TestBrokerStrictRefusesTokensItDidntLend(t *testing.T) {
	r := newBrokerRig(t, githubCatalog)
	r.b.strict = true
	c := r.client("rex-01a2")
	// gh's keychain login, or any other token: refused, with words for the agent.
	code, body := r.get(t, c, "api.example.test", "/user", map[string]string{"Authorization": "token gho_realBroadToken"})
	if code != 403 || !strings.Contains(body, "didn't lend") || !strings.Contains(body, "$GH_TOKEN") || strings.Contains(body, "gho_realBroadToken") || r.tab.asks.Load() != 0 {
		t.Fatalf("a foreign token got %d %q after %d asks", code, body, r.tab.asks.Load())
	}
	// In Basic auth too (git over HTTPS).
	if code, _ := r.get(t, c, "api.example.test", "/repo.git/info/refs", map[string]string{"Authorization": "Basic " + base64.StdEncoding.EncodeToString([]byte("x-access-token:gho_realBroadToken"))}); code != 403 {
		t.Fatalf("a foreign Basic token got %d", code)
	}
	// The placeholder, in a header or in Basic auth: lent as usual.
	if code, body := r.get(t, c, "api.example.test", "/user", map[string]string{"Authorization": "token " + r.ph(7)}); code != 200 || !strings.Contains(body, testSecret) {
		t.Fatalf("the placeholder got %d %s", code, body)
	}
	if code, _ := r.get(t, c, "api.example.test", "/r.git/info/refs", map[string]string{"Authorization": "Basic " + base64.StdEncoding.EncodeToString([]byte("x-access-token:"+r.ph(7)))}); code != 200 {
		t.Fatalf("the placeholder in Basic auth got %d", code)
	}
	// No credential at all: still not ours to gate.
	if code, _ := r.get(t, c, "api.example.test", "/zen", nil); code != 200 {
		t.Fatalf("an unauthenticated request got %d", code)
	}
	// The agent's own model API key: its own business, strict or not.
	if code, body := r.get(t, c, "llm.example.test", "/v1/messages", map[string]string{"X-Api-Key": "sk-ant-agents-own"}); code != 200 || !strings.Contains(body, "sk-ant-agents-own") {
		t.Fatalf("the agent's own key got %d %s", code, body)
	}
}

func TestApprovalMessageMatchesTheTab(t *testing.T) {
	// web/app.js approvalMsg builds the same bytes to check the signature.
	got := string(approvalMsg("PAIR", "NONCE", 7, "o/r", -1))
	if got != "prfect rex approval v1\npair PAIR\nnonce NONCE\nitem 7\nrepo o/r\nttl -1" {
		t.Fatalf("approval message %q", got)
	}
	js, _ := os.ReadFile("web/app.js")
	if !strings.Contains(string(js), "`prfect rex approval v1\\npair ${pairID}\\nnonce ${nonce}\\nitem ${item}\\nrepo ${repo}\\nttl ${ttl}`") {
		t.Fatal("web/app.js builds the approval message differently")
	}
}

func TestStatusRecord(t *testing.T) {
	for in, want := range map[string]string{"7": "prfect/7", "12:vanpelt/sparky": "prfect/12.vanpelt.sparky", "": "prfect"} {
		if got := statusRecord(in); got != want {
			t.Errorf("statusRecord(%q) = %q, want %q", in, got, want)
		}
	}
	if got := statusRecord("99:" + strings.Repeat("a", 60)); len(got) != len("prfect/")+32 || statusSeq(got, "blocked", "auth", "", "") == "" {
		t.Fatalf("a long key makes an id the protocol refuses: %q", got)
	}
}

// TestBrokerPinsGitHubTokenToRepo: your own GitHub token (gh's login) is
// lent one repository at a time. A request whose path names another
// repository asks again; GraphQL rides the lease, counted as not pinned.
func TestBrokerPinsGitHubTokenToRepo(t *testing.T) {
	r := newBrokerRig(t, func(port string) []catalogEntry {
		return []catalogEntry{{ID: 7, Name: "GitHub", Hosts: []string{"api.github.com:" + port, "github.com:" + port}, Env: "GH_TOKEN", Prefix: "gho_"}}
	})
	c := r.client("rex-01a2")
	auth := map[string]string{"Authorization": "token " + r.ph(7)}
	if code, body := r.get(t, c, "api.github.com", "/repos/vanpelt/sparky/pulls", auth); code != 200 || !strings.Contains(body, testSecret) {
		t.Fatalf("first request: %d %s", code, body)
	}
	if got := r.tab.last.Repo; got != "vanpelt/sparky" {
		t.Fatalf("the tab was asked for %q, not the repository in the path", got)
	}
	// Same repository, REST or git: no new question.
	r.get(t, c, "api.github.com", "/repos/vanpelt/sparky/issues", auth)
	r.get(t, c, "github.com", "/vanpelt/sparky.git/info/refs", auth)
	if n := r.tab.asks.Load(); n != 1 {
		t.Fatalf("asked %d times for one repository", n)
	}
	// GraphQL names no repository: it rides the lease, and counts.
	r.get(t, c, "api.github.com", "/graphql", auth)
	if n := r.tab.asks.Load(); n != 1 {
		t.Fatal("GraphQL asked again instead of riding the repository's lease")
	}
	r.b.mu.Lock()
	l := r.b.leases["7:vanpelt/sparky"]
	r.b.mu.Unlock()
	if l == nil || l.unpinned != 1 {
		t.Fatalf("the lease didn't count GraphQL as not pinned: %+v", l)
	}
	// Another repository is another approval.
	r.get(t, c, "api.github.com", "/repos/someone/else", auth)
	if n := r.tab.asks.Load(); n != 2 || r.tab.last.Repo != "someone/else" {
		t.Fatalf("another repository didn't ask again (asks %d, last %q)", n, r.tab.last.Repo)
	}
}

func TestInstallClaudeHookStartUpdatesInPlace(t *testing.T) {
	t.Setenv("CLAUDE_CONFIG_DIR", "")
	installClaudeHook := func(self, server string) error { _, err := manageHook("claude", self, server, "install"); return err }
	home := t.TempDir()
	t.Setenv("HOME", home)
	settings := filepath.Join(home, ".claude", "settings.json")
	os.MkdirAll(filepath.Dir(settings), 0o700)
	os.WriteFile(settings, []byte(`{"model":"opus","hooks":{"SessionStart":[{"hooks":[{"type":"command","command":"other-tool"}]}]}}`), 0o600)
	read := func() string { b, _ := os.ReadFile(settings); return string(b) }

	if err := installClaudeHook("/bin/prfect", ""); err != nil {
		t.Fatal(err)
	}
	if err := installClaudeHook("/bin/prfect", "http://localhost:8787"); err != nil {
		t.Fatal(err)
	}
	s := read()
	if strings.Count(s, "rex hook claude --session-start") != 1 || !strings.Contains(s, "--start --server") || !strings.Contains(s, "other-tool") || !strings.Contains(s, `"model": "opus"`) {
		t.Fatalf("--start didn't update prfect's hook in place, keeping the rest:\n%s", s)
	}
	installClaudeHook("/bin/prfect", "")
	if s := read(); strings.Contains(s, "--start") || strings.Count(s, "--session-start") != 1 {
		t.Fatalf("installing without --start didn't switch it back:\n%s", s)
	}
}

func baseURLCatalog(port string) []catalogEntry {
	return []catalogEntry{{ID: 5, Name: "OpenAI", Hosts: []string{"llm.example.test:" + port}, Env: "OPENAI_API_KEY",
		Header: "Authorization: Bearer {secret}", BaseURL: "https://llm.example.test:" + port + "/v1", BaseURLEnv: "OPENAI_BASE_URL"}}
}

// A pane's base URL names the pane, so what it asks for says which one, as
// its HTTPS_PROXY user does.
func TestBrokerBaseURLNamesThePane(t *testing.T) {
	r := newBrokerRig(t, baseURLCatalog)
	r.b.sock, r.b.bundle, r.b.caFile = "/s", "/b", "/c"
	var base string
	for _, kv := range r.b.env("block:01a2", false) {
		if v, ok := strings.CutPrefix(kv, "OPENAI_BASE_URL="); ok {
			base = v
		}
	}
	if want := "http://" + r.b.addr + "/" + r.b.pass + "/@rex-01a2/llm.example.test:" + r.port + "/v1"; base != want {
		t.Fatalf("OPENAI_BASE_URL=%q, want %q", base, want)
	}
	resp, err := http.Get(base + "/models")
	if err != nil {
		t.Fatal(err)
	}
	b, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.StatusCode != 200 || !strings.Contains(string(b), "Bearer "+testSecret) {
		t.Fatalf("got %d %s", resp.StatusCode, b)
	}
	if r.tab.last.Requester != "rex-01a2" {
		t.Fatalf("the tab was asked for %q, want the pane", r.tab.last.Requester)
	}
	resp, err = http.Get("http://" + r.b.addr + "/" + r.b.pass + "/@evil/llm.example.test:" + r.port + "/v1/models")
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusNotFound {
		t.Fatalf("a made-up pane user: %d", resp.StatusCode)
	}
}

// Through HTTPS_PROXY, a credential lent by base URL is tunneled: no CA
// covers it, and no secret is asked for.
func TestBrokerTunnelsABaseURLCredentialsHost(t *testing.T) {
	r := newBrokerRig(t, baseURLCatalog)
	if r.b.proxy.ca.covers("llm.example.test") {
		t.Fatal("the CA covers a base-URL credential's host")
	}
	c := r.client("rex-01a2")
	c.Transport.(*http.Transport).TLSClientConfig.ServerName = "example.com" // only a tunnel gets past it
	code, body := r.get(t, c, "llm.example.test", "/v1/models", nil)
	if code != 200 || strings.Contains(body, testSecret) || r.tab.asks.Load() != 0 {
		t.Fatalf("got %d %s, asked %d times", code, body, r.tab.asks.Load())
	}
}
