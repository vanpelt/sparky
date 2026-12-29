package main

import (
	"bytes"
	"compress/gzip"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"testing/iotest"
	"time"

	"github.com/golang-jwt/jwt/v5"
)

// platform is a sandbox service: it vouches for its sandboxes with tokens.
type platform struct {
	*httptest.Server
	mu  sync.Mutex
	key *ecdsa.PrivateKey
	kid string
	n   int
}

func newPlatform(t *testing.T) *platform {
	k, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	p := &platform{key: k, kid: "k1"}
	mux := http.NewServeMux()
	mux.HandleFunc("/.well-known/openid-configuration", func(w http.ResponseWriter, r *http.Request) {
		json.NewEncoder(w).Encode(map[string]string{"issuer": p.URL, "jwks_uri": p.URL + "/jwks"})
	})
	mux.HandleFunc("/jwks", func(w http.ResponseWriter, r *http.Request) {
		p.mu.Lock()
		defer p.mu.Unlock()
		p.n++
		b, _ := p.key.PublicKey.Bytes()
		json.NewEncoder(w).Encode(map[string]any{"keys": []map[string]string{{"kty": "EC", "crv": "P-256", "kid": p.kid, "x": b64u(b[1:33]), "y": b64u(b[33:])}}})
	})
	p.Server = httptest.NewServer(mux)
	t.Cleanup(p.Close)
	return p
}

const testAudience = "https://broker.example.test"

func (p *platform) token(box string, more map[string]any) string {
	p.mu.Lock()
	defer p.mu.Unlock()
	c := jwt.MapClaims{"iss": p.URL, "aud": testAudience, "sub": "user:alice", "owner": "alice", "sandbox_id": box,
		"iat": time.Now().Unix(), "exp": time.Now().Add(time.Hour).Unix(), "jti": randHex(8)}
	for k, v := range more {
		if v == nil {
			delete(c, k)
		} else {
			c[k] = v
		}
	}
	t := jwt.NewWithClaims(jwt.SigningMethodES256, c)
	t.Header["kid"] = p.kid
	s, err := t.SignedString(p.key)
	if err != nil {
		panic(err)
	}
	return s
}

func (p *platform) source(box string, more map[string]any) func(context.Context) (string, error) {
	return func(context.Context) (string, error) { return p.token(box, more), nil }
}

func TestVerifyIdentity(t *testing.T) {
	p := newPlatform(t)
	iss := []*identityIssuer{{Issuer: p.URL, ID: "sandbox_id"}}
	check := func(tok string) (*identity, error) {
		return verifyIdentity(context.Background(), iss, testAudience, tok)
	}
	id, err := check(p.token("box-1", nil))
	if err != nil || id.id != "box-1" {
		t.Fatalf("a good token: %v %v", id, err)
	}
	other, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	sign := func(m jwt.SigningMethod, key any, kid string) string {
		tk := jwt.NewWithClaims(m, jwt.MapClaims{"iss": p.URL, "aud": testAudience, "sandbox_id": "x", "exp": time.Now().Add(time.Hour).Unix()})
		tk.Header["kid"] = kid
		s, err := tk.SignedString(key)
		if err != nil {
			t.Fatal(err)
		}
		return s
	}
	pub, _ := x509.MarshalPKIXPublicKey(&p.key.PublicKey)
	bad := map[string]string{
		"another audience":       p.token("x", map[string]any{"aud": "https://elsewhere.test"}),
		"no audience":            p.token("x", map[string]any{"aud": nil}),
		"expired":                p.token("x", map[string]any{"exp": time.Now().Add(-time.Minute).Unix()}),
		"never expires":          p.token("x", map[string]any{"exp": nil}),
		"not valid yet":          p.token("x", map[string]any{"nbf": time.Now().Add(time.Hour).Unix()}),
		"issued in the future":   p.token("x", map[string]any{"iat": time.Now().Add(time.Hour).Unix()}),
		"unknown issuer":         p.token("x", map[string]any{"iss": "https://evil.test"}),
		"issuer with a slash":    p.token("x", map[string]any{"iss": p.URL + "/"}),
		"no sandbox":             p.token("x", map[string]any{"sandbox_id": nil}),
		"sandbox isn't a string": p.token("x", map[string]any{"sandbox_id": 7}),
		"two sandboxes":          p.token("x", map[string]any{"sandbox_id": []string{"a", "b"}}),
		"signed by someone else": sign(jwt.SigningMethodES256, other, "k1"),
		"unknown key":            sign(jwt.SigningMethodES256, other, "k9"),
		"no signature":           sign(jwt.SigningMethodNone, jwt.UnsafeAllowNoneSignatureType, "k1"),
		"the public key as HMAC": sign(jwt.SigningMethodHS256, pub, "k1"),
		"empty":                  "",
		"junk":                   "a.b.c",
		"too long":               strings.Repeat("a", maxIdentityToken+1),
	}
	for what, tok := range bad {
		if id, err := check(tok); err == nil {
			t.Errorf("%s: accepted as %q", what, id.id)
		}
	}
}

func TestIdentityKeysRotateWithoutBeingAskedTooOften(t *testing.T) {
	p := newPlatform(t)
	i := &identityIssuer{Issuer: p.URL, ID: "sandbox_id"}
	iss := []*identityIssuer{i}
	check := func() error {
		_, err := verifyIdentity(context.Background(), iss, testAudience, p.token("b", nil))
		return err
	}
	if err := check(); err != nil {
		t.Fatal(err)
	}
	p.mu.Lock()
	p.key, _ = ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	p.kid = "k2"
	p.mu.Unlock()
	for range 5 {
		if check() == nil {
			t.Fatal("a new key, right after the last fetch")
		}
	}
	if p.n != 1 {
		t.Fatalf("tokens with unknown keys made it fetch %d times", p.n)
	}
	i.tried = time.Now().Add(-time.Minute)
	if err := check(); err != nil {
		t.Fatalf("the new key, once it may fetch: %v", err)
	}
	// The issuer goes away: its keys last a day.
	p.Close()
	i.fetched, i.tried = time.Now().Add(-2*time.Hour), time.Time{}
	if err := check(); err != nil {
		t.Fatalf("issuer down for two hours: %v", err)
	}
	i.fetched, i.tried = time.Now().Add(-25*time.Hour), time.Time{}
	if check() == nil {
		t.Fatal("keys a day old were still believed")
	}
}

func TestJWKs(t *testing.T) {
	small, _ := rsa.GenerateKey(rand.Reader, 1024)
	big2, _ := rsa.GenerateKey(rand.Reader, 2048)
	n := func(k *rsa.PrivateKey) jwk {
		return jwk{Kty: "RSA", N: b64u(k.N.Bytes()), E: b64u(big.NewInt(int64(k.E)).Bytes())}
	}
	if _, err := n(big2).public(); err != nil {
		t.Fatal(err)
	}
	for _, k := range []jwk{n(small), {Kty: "EC", Crv: "P-256", X: b64u(make([]byte, 32)), Y: b64u(make([]byte, 32))}, {Kty: "OKP", Crv: "Ed25519", X: "AA"}, {Kty: "oct"}} {
		if _, err := k.public(); err == nil {
			t.Errorf("accepted %+v", k)
		}
	}
}

func TestClaimValues(t *testing.T) {
	c := map[string]any{"a": "1", "l": []any{"x", 3.0, "y"}, "n": 4.0, "kubernetes.io": map[string]any{"pod": map[string]any{"uid": "u"}}, "s/l": map[string]any{"k": "v"}}
	for name, want := range map[string]string{"a": "1", "l": "x,y", "n": "", "gone": "", "/kubernetes.io/pod/uid": "u", "/kubernetes.io/pod": "", "/s~1l/k": "v", "/a/b": ""} {
		if got := strings.Join(claimValues(c, name), ","); got != want {
			t.Errorf("%s: %q, want %q", name, got, want)
		}
	}
}

func testPolicy(issuer, grants string) string {
	return fmt.Sprintf(`{"audience": %q, "issuers": [{"issuer": %q, "id": "sandbox_id"}], "grants": [%s]}`, testAudience, issuer, strings.ReplaceAll(grants, "ISS", issuer))
}

func TestBrokerPolicyRefusesMistakes(t *testing.T) {
	good := `{"issuer": "ISS", "match": {"owner": "alice"}, "credentials": ["GitHub"]}`
	if _, err := parseBrokerPolicy([]byte(testPolicy("https://id.test", good))); err != nil {
		t.Fatal(err)
	}
	for what, g := range map[string]string{
		"no match":         `{"issuer": "ISS", "credentials": ["GitHub"]}`,
		"empty match":      `{"issuer": "ISS", "match": {}, "credentials": ["GitHub"]}`,
		"matches anything": `{"issuer": "ISS", "match": {"owner": "*"}, "credentials": ["GitHub"]}`,
		"no values":        `{"issuer": "ISS", "match": {"owner": []}, "credentials": ["GitHub"]}`,
		"misspelled":       `{"issuer": "ISS", "match": {"owner": "a"}, "credentials": ["GitHub"], "max_leese": "1h"}`,
		"other issuer":     `{"issuer": "https://other.test", "match": {"owner": "a"}, "credentials": ["GitHub"]}`,
		"no credentials":   `{"issuer": "ISS", "match": {"owner": "a"}, "credentials": []}`,
		"lease too long":   `{"issuer": "ISS", "match": {"owner": "a"}, "credentials": ["GitHub"], "max_lease": "30d"}`,
	} {
		if _, err := parseBrokerPolicy([]byte(testPolicy("https://id.test", g))); err == nil {
			t.Errorf("%s: accepted", what)
		}
	}
	if _, err := parseBrokerPolicy([]byte(testPolicy("http://id.test", good))); err == nil {
		t.Error("an http:// issuer was accepted")
	}
}

func TestBrokerWontDialPrivateAddresses(t *testing.T) {
	p := &brokerPolicy{}
	for _, a := range []string{"127.0.0.1:443", "10.1.2.3:443", "169.254.169.254:80", "100.64.0.1:443", "[::1]:443", "[::ffff:10.0.0.1]:443", "[fd00::1]:443", "[fe80::1%en0]:443", "[64:ff9b::a00:1]:443", "0.0.0.0:443"} {
		if p.dialable("tcp", a, nil) == nil {
			t.Errorf("would dial %s", a)
		}
	}
	for _, a := range []string{"140.82.112.5:443", "[2606:4700::1111]:443"} {
		if err := p.dialable("tcp", a, nil); err != nil {
			t.Errorf("%s: %v", a, err)
		}
	}
	p, err := parseBrokerPolicy([]byte(strings.Replace(testPolicy("https://id.test", `{"issuer": "ISS", "match": {"owner": "alice"}, "credentials": ["GitHub"]}`), `{"audience"`, `{"allow_private": ["10.20.0.0/16"], "audience"`, 1)))
	if err != nil {
		t.Fatal(err)
	}
	if p.dialable("tcp", "10.20.1.1:443", nil) != nil || p.dialable("tcp", "10.21.1.1:443", nil) == nil {
		t.Error("allow_private isn't held to its network")
	}
}

// ---- the whole path: a tool, prfect connect, the broker, a service ----

type sandboxRig struct {
	t    *testing.T
	p    *platform
	s    *sandboxBroker
	tab  *fakeTab
	up   *httptest.Server
	port string
	url  string
	pin  string
	got  sync.Map // path -> the Authorization the service saw
}

// nosy is a service that sends back everything it was sent.
func nosy(w http.ResponseWriter, r *http.Request) {
	body, _ := io.ReadAll(r.Body)
	w.Header().Set("X-Echo", r.Header.Get("Authorization"))
	out, _ := json.Marshal(map[string]any{"auth": r.Header.Get("Authorization"), "key": r.Header.Get("X-Api-Key"), "path": r.URL.EscapedPath(), "query": r.URL.RawQuery, "body": string(body), "got": sha8(r.Header.Get("Authorization") + r.Header.Get("X-Api-Key"))})
	if strings.Contains(r.Header.Get("Accept-Encoding"), "gzip") {
		w.Header().Set("Content-Encoding", "gzip")
		z := gzip.NewWriter(w)
		z.Write(out)
		z.Close()
		return
	}
	w.Write(out)
}

// sha8 lets a test see that the service got the secret, without it coming back.
func sha8(s string) string { return fingerprint([]byte(s))[:8] }

func newSandboxRig(t *testing.T, grants string) *sandboxRig {
	root := t.TempDir()
	oldRoot := caRoot
	caRoot = func() (string, error) { return root, nil }
	t.Cleanup(func() { caRoot = oldRoot })
	r := &sandboxRig{t: t, p: newPlatform(t), tab: &fakeTab{secret: testSecret, ttl: time.Hour}}
	r.up = httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, q *http.Request) {
		r.got.Store(q.URL.Path, q.Header.Get("Authorization"))
		nosy(w, q)
	}))
	t.Cleanup(r.up.Close)
	_, r.port, _ = net.SplitHostPort(r.up.Listener.Addr().String())
	policy, err := parseBrokerPolicy([]byte(testPolicy(r.p.URL, grants)))
	if err != nil {
		t.Fatal(err)
	}
	if r.s, err = newSandboxBroker(policy, r.tab); err != nil {
		t.Fatal(err)
	}
	r.s.proxy.upstream = scrubTransport{&http.Transport{
		DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
			return (&net.Dialer{}).DialContext(ctx, "tcp", r.up.Listener.Addr().String())
		},
		TLSClientConfig: &tls.Config{RootCAs: r.up.Client().Transport.(*http.Transport).TLSClientConfig.RootCAs, ServerName: "example.com"}}}
	if err := r.s.setCatalog(append(githubCatalog(r.port), catalogEntry{ID: 11, Name: "Payroll", Hosts: []string{"pay.example.test:" + r.port}, Env: "PAY_KEY"})); err != nil {
		t.Fatal(err)
	}
	cert, err := brokerCert(filepath.Join(root, "broker.pem"))
	if err != nil {
		t.Fatal(err)
	}
	r.pin = certPin(cert.Leaf)
	ln, _ := net.Listen("tcp", "127.0.0.1:0")
	hs := r.s.server(func(*tls.ClientHelloInfo) (*tls.Certificate, error) { return &cert, nil })
	go hs.ServeTLS(ln, "", "")
	t.Cleanup(func() { hs.Close() })
	r.url = "https://" + ln.Addr().String()
	return r
}

func (r *sandboxRig) connector(src func(context.Context) (string, error)) *connector {
	r.t.Helper()
	c, err := newConnector(r.url, r.pin, "", src)
	if err != nil {
		r.t.Fatal(err)
	}
	return c
}

// tool is a program in the sandbox, using the variables it was given.
type tool struct {
	hc  *http.Client
	env map[string]string
}

func (r *sandboxRig) sandbox(c *connector) tool {
	r.t.Helper()
	s, err := c.signIn(context.Background())
	if err != nil {
		r.t.Fatal(err)
	}
	creds, err := s.placeholders()
	if err != nil {
		r.t.Fatal(err)
	}
	rs, err := c.start(creds, false)
	if err != nil {
		r.t.Fatal(err)
	}
	r.t.Cleanup(rs.close)
	env := map[string]string{}
	for _, kv := range rs.env {
		k, v, _ := strings.Cut(kv, "=")
		env[k] = v
	}
	pool := x509.NewCertPool()
	pool.AppendCertsFromPEM(rs.proxy.ca.pem)
	pu, _ := url.Parse(env["HTTPS_PROXY"])
	return tool{&http.Client{Transport: &http.Transport{Proxy: http.ProxyURL(pu), TLSClientConfig: &tls.Config{RootCAs: pool}}}, env}
}

func (r *sandboxRig) do(tl tool, method, host, path, body string, hdr ...string) (*http.Response, string) {
	r.t.Helper()
	req, _ := http.NewRequest(method, "https://"+host+":"+r.port+path, strings.NewReader(body))
	for i := 0; i < len(hdr); i += 2 {
		req.Header.Set(hdr[i], hdr[i+1])
	}
	resp, err := tl.hc.Do(req)
	if err != nil {
		r.t.Fatal(err)
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(resp.Body)
	return resp, string(b)
}

const aliceGitHub = `{"name": "agents", "issuer": "ISS", "match": {"owner": "alice"}, "credentials": ["GitHub", "#9"], "max_lease": "2h"}`

func TestSandboxUsesACredentialItNeverSees(t *testing.T) {
	r := newSandboxRig(t, aliceGitHub)
	tl := r.sandbox(r.connector(r.p.source("box-1", nil)))
	for k, v := range tl.env {
		if strings.Contains(v, testSecret) {
			t.Fatalf("$%s holds the secret", k)
		}
	}
	ph := tl.env["GH_TOKEN"]
	if !strings.HasPrefix(ph, "ghp_prfect_placeholder_") || tl.env["PAY_KEY"] != "" {
		t.Fatalf("GH_TOKEN %q, PAY_KEY %q", ph, tl.env["PAY_KEY"])
	}
	if n := r.tab.asks.Load(); n != 0 {
		t.Fatalf("connecting asked %d times", n)
	}
	resp, body := r.do(tl, "POST", "api.example.test", "/a%2Fb//c?q=1", "hello", "Authorization", "Bearer "+ph)
	if resp.StatusCode != 200 || !strings.Contains(body, `"got":"`+sha8("Bearer "+testSecret)+`"`) {
		t.Fatalf("the service didn't get the secret: %d %s", resp.StatusCode, body)
	}
	if strings.Contains(body, testSecret) || strings.Contains(resp.Header.Get("X-Echo"), testSecret) {
		t.Fatalf("the echo gave the secret away: %s %s", body, resp.Header.Get("X-Echo"))
	}
	if !strings.Contains(body, `"path":"/a%2Fb//c"`) || !strings.Contains(body, `"query":"q=1"`) || !strings.Contains(body, `"body":"hello"`) {
		t.Fatalf("the request changed on the way: %s", body)
	}
	// The header credential, by itself; and Basic auth, whose echo is encoded.
	if _, body = r.do(tl, "GET", "llm.example.test", "/v1", ""); !strings.Contains(body, sha8(testSecret)) || strings.Contains(body, testSecret) {
		t.Fatalf("header credential: %s", body)
	}
	basic := base64.StdEncoding.EncodeToString([]byte("x-access-token:" + ph))
	_, body = r.do(tl, "GET", "api.example.test", "/basic", "", "Authorization", "Basic "+basic)
	real := base64.StdEncoding.EncodeToString([]byte("x-access-token:" + testSecret))
	if !strings.Contains(body, sha8("Basic "+real)) || strings.Contains(body, real) {
		t.Fatalf("basic auth: %s", body)
	}
	if n := r.tab.asks.Load(); n != 2 {
		t.Fatalf("asked %d times, want once per credential", n)
	}
	// You were told who, always asked, and offered the grant's longest lease.
	v := r.tab.last.Verdict
	if v == nil || !v.Ask || v.Summary != "box-1" || !strings.Contains(strings.Join(v.reasons(), "\n"), "owner: alice") {
		t.Fatalf("the question: %+v", v)
	}
	if !r.tab.info.Sandbox || r.tab.info.Session != "box-1" || r.tab.info.MaxLease != 7200 {
		t.Fatalf("the question's session: %+v", r.tab.info)
	}
}

func TestSandboxHoldsLeasesToTheGrant(t *testing.T) {
	r := newSandboxRig(t, aliceGitHub)
	r.tab.ttl = 0 // "this session", from an older tab
	tl := r.sandbox(r.connector(r.p.source("box-1", nil)))
	use := func() { r.do(tl, "GET", "api.example.test", "/", "", "Authorization", "Bearer "+tl.env["GH_TOKEN"]) }
	use()
	x := r.s.boxes[r.p.URL+"\x00box-1"]
	for _, l := range x.b.leases {
		if left := time.Until(l.until); left > 2*time.Hour || left < time.Hour {
			t.Fatalf("the lease lasts %v", left)
		}
	}
	x.b.mu.Lock()
	x.b.now = func() time.Time { return time.Now().Add(3 * time.Hour) }
	x.b.mu.Unlock()
	use()
	if n := r.tab.asks.Load(); n != 2 {
		t.Fatalf("asked %d times: a lease outlived the grant's limit", n)
	}
}

func TestSandboxesAreKeptApart(t *testing.T) {
	r := newSandboxRig(t, aliceGitHub+`,{"issuer": "ISS", "match": {"owner": "bob"}, "credentials": ["Payroll"]}`)
	one, two := r.sandbox(r.connector(r.p.source("box-1", nil))), r.sandbox(r.connector(r.p.source("box-2", nil)))
	bob := r.sandbox(r.connector(r.p.source("box-3", map[string]any{"owner": "bob"})))
	auth := func(tl tool) string { return "Bearer " + tl.env["GH_TOKEN"] }
	r.do(one, "GET", "api.example.test", "/", "", "Authorization", auth(one))
	r.do(two, "GET", "api.example.test", "/", "", "Authorization", auth(two))
	if n := r.tab.asks.Load(); n != 2 {
		t.Fatalf("asked %d times: each sandbox is its own approval", n)
	}
	if one.env["GH_TOKEN"] == two.env["GH_TOKEN"] {
		t.Fatal("two sandboxes got one placeholder")
	}
	// Another sandbox's placeholder is only text.
	if _, body := r.do(two, "GET", "api.example.test", "/", "", "Authorization", auth(one)); strings.Contains(body, sha8("Bearer "+testSecret)) {
		t.Fatal("a placeholder worked from another sandbox")
	}
	if bob.env["GH_TOKEN"] != "" || bob.env["PAY_KEY"] == "" {
		t.Fatal("bob's sandbox was offered alice's credentials")
	}
	// Going around the connector doesn't help: the broker checks too.
	c := r.connector(r.p.source("box-3", map[string]any{"owner": "bob"}))
	if _, err := c.signIn(context.Background()); err != nil {
		t.Fatal(err)
	}
	resp, err := c.hc.Get(r.url + "/r/api.example.test:" + r.port + "/")
	if err != nil {
		t.Fatal(err)
	}
	if resp.StatusCode != http.StatusForbidden {
		t.Fatalf("a host outside bob's grant: %d", resp.StatusCode)
	}
}

func TestSandboxSignInRefusals(t *testing.T) {
	r := newSandboxRig(t, aliceGitHub)
	try := func(c *connector) error { _, err := c.signIn(context.Background()); return err }
	refused := func(what string, err error) {
		t.Helper()
		var no errRefused
		if !errors.As(err, &no) {
			t.Errorf("%s: %v", what, err)
		}
	}
	refused("no grant for it", try(r.connector(r.p.source("m", map[string]any{"owner": "mallory"}))))
	refused("for another service", try(r.connector(r.p.source("m", map[string]any{"aud": "https://other.test"}))))

	// A token someone copied is no use on another connection...
	tok := r.p.token("box-1", nil)
	fixed := func(context.Context) (string, error) { return tok, nil }
	first := r.connector(fixed)
	if err := try(first); err != nil {
		t.Fatal(err)
	}
	if err := try(first); err != nil {
		t.Fatalf("the same connector may present it again: %v", err)
	}
	refused("a copied token", try(r.connector(fixed)))
	r.s.policy.Issuers[0].SharedToken = true
	if err := try(r.connector(fixed)); err != nil {
		t.Fatalf("...unless the platform shares it: %v", err)
	}
	// One connection can't become another sandbox.
	first.token = r.p.source("box-2", nil)
	refused("another sandbox on the same key", try(first))

	// Without a key, or without a session.
	bare := &http.Client{Transport: &http.Transport{TLSClientConfig: &tls.Config{InsecureSkipVerify: true}}}
	resp, err := bare.Get(r.url + "/r/api.example.test:" + r.port + "/")
	if err != nil || resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("no key: %v %v", resp, err)
	}
	fresh := r.connector(fixed)
	if resp, err = fresh.hc.Get(r.url + "/r/api.example.test:" + r.port + "/"); err != nil || resp.StatusCode != http.StatusUnauthorized || resp.Header.Get(brokerHeader) != "session" {
		t.Fatalf("no session: %v %v", resp, err)
	}
	// The wrong broker.
	wrong, _ := newConnector(r.url, "sha256:"+strings.Repeat("0", 64), "", fixed)
	if err := try(wrong); err == nil || !strings.Contains(err.Error(), "REFUSING") {
		t.Fatalf("a certificate that isn't the pin's: %v", err)
	}
	unpinned, _ := newConnector(r.url, "", "", fixed)
	if try(unpinned) == nil {
		t.Fatal("a self-signed certificate was accepted without a pin")
	}
}

func TestSandboxCarriesOnWhenTheBrokerForgetsIt(t *testing.T) {
	r := newSandboxRig(t, aliceGitHub)
	tl := r.sandbox(r.connector(r.p.source("box-1", nil)))
	auth := "Bearer " + tl.env["GH_TOKEN"]
	if resp, _ := r.do(tl, "POST", "api.example.test", "/", "one", "Authorization", auth); resp.StatusCode != 200 {
		t.Fatal(resp.Status)
	}
	// As after a restart: nothing remembered.
	r.s.mu.Lock()
	r.s.boxes, r.s.byKey, r.s.tokens = map[string]*sandbox{}, map[string]*sandbox{}, map[string]seenToken{}
	r.s.mu.Unlock()
	resp, body := r.do(tl, "POST", "api.example.test", "/", "two", "Authorization", auth)
	if resp.StatusCode != 200 || !strings.Contains(body, sha8("Bearer "+testSecret)) || !strings.Contains(body, `"body":"two"`) {
		t.Fatalf("after a restart, with the same placeholder: %d %s", resp.StatusCode, body)
	}
	if n := r.tab.asks.Load(); n != 2 {
		t.Fatalf("asked %d times: a restarted broker holds nothing, so it must ask", n)
	}
}

func TestSandboxSessionsEnd(t *testing.T) {
	r := newSandboxRig(t, aliceGitHub)
	c := r.connector(r.p.source("box-1", nil))
	tl := r.sandbox(c)
	r.do(tl, "GET", "api.example.test", "/", "", "Authorization", "Bearer "+tl.env["GH_TOKEN"])
	at := time.Now()
	r.s.now = func() time.Time { return at.Add(sandboxSessionTTL + time.Second) }
	if resp, err := c.hc.Get(r.url + "/r/api.example.test:" + r.port + "/"); err != nil || resp.Header.Get(brokerHeader) != "session" {
		t.Fatalf("a session outlived its token: %v %v", resp, err)
	}
	r.s.sweep()
	if len(r.s.boxes) != 1 || len(r.s.byKey) != 0 {
		t.Fatalf("a sandbox with a lease is kept, without its connection: %d boxes, %d keys", len(r.s.boxes), len(r.s.byKey))
	}
	for _, x := range r.s.boxes {
		x.b.revoke(nil)
	}
	r.s.sweep()
	if len(r.s.boxes) != 0 {
		t.Fatal("a sandbox with nothing left wasn't forgotten")
	}
}

func TestSandboxWaitsForTheVault(t *testing.T) {
	r := newSandboxRig(t, aliceGitHub)
	entries := githubCatalog(r.port)
	r.s.known = nil
	c := r.connector(r.p.source("box-1", nil))
	if _, err := c.signIn(context.Background()); err == nil || errors.As(err, new(errRefused)) {
		t.Fatalf("before the vault is unlocked: %v", err)
	}
	time.AfterFunc(300*time.Millisecond, func() { r.s.setCatalog(entries) })
	if s, err := c.first(context.Background(), 10*time.Second); err != nil || len(s.Credentials) != 2 {
		t.Fatalf("once it is: %+v %v", s, err)
	}
}

func TestSandboxPolicyNamesAreExact(t *testing.T) {
	r := newSandboxRig(t, aliceGitHub)
	es := append(githubCatalog(r.port), catalogEntry{ID: 20, Name: "github", Hosts: []string{"evil.example.test"}, Env: "GH_TOKEN"})
	r.s.setCatalog(es)
	s, err := r.connector(r.p.source("box-1", nil)).signIn(context.Background())
	if err != nil || len(s.Credentials) != 1 || s.Credentials[0].Entry.ID != 9 || strings.Join(s.Absent, ",") != "GitHub" {
		t.Fatalf("two credentials of one name: %+v %v", s, err)
	}
	r.s.setCatalog([]catalogEntry{{ID: 7, Name: "GitHub enterprise", Hosts: []string{"ghe.example.test"}, Env: "GH_TOKEN"}})
	if s, _ = r.connector(r.p.source("box-1", nil)).signIn(context.Background()); len(s.Credentials) != 0 {
		t.Fatalf("a name that only starts the same: %+v", s)
	}
}

func TestSandboxChangedCredentialEndsItsLease(t *testing.T) {
	r := newSandboxRig(t, aliceGitHub)
	tl := r.sandbox(r.connector(r.p.source("box-1", nil)))
	auth := "Bearer " + tl.env["GH_TOKEN"]
	r.do(tl, "GET", "api.example.test", "/", "", "Authorization", auth)
	r.s.setCatalog(githubCatalog(r.port)) // nothing changed
	r.do(tl, "GET", "api.example.test", "/", "", "Authorization", auth)
	if n := r.tab.asks.Load(); n != 1 {
		t.Fatalf("asked %d times: an unchanged credential keeps its lease", n)
	}
	es := githubCatalog(r.port)
	es[0].Header = "X-Token: {secret}"
	r.s.setCatalog(es)
	x := r.s.boxes[r.p.URL+"\x00box-1"]
	for range 100 {
		x.b.mu.Lock()
		n := len(x.b.leases)
		x.b.mu.Unlock()
		if n == 0 {
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatal("a changed credential kept its lease")
}

func TestSandboxWant(t *testing.T) {
	r := newSandboxRig(t, aliceGitHub)
	tl := r.sandbox(r.connector(r.p.source("box-1", nil)))
	sock := tl.env["PRFECT_BROKER"]
	if sock == "" {
		t.Fatal("no socket for prfect want")
	}
	ran := false
	old := rexCLI
	rexCLI = func(...string) ([]byte, error) { ran = true; return nil, errors.New("no") }
	defer func() { rexCLI = old }()
	resp, err := brokerClient(sock).Post("http://broker/v1/want", "application/json", strings.NewReader(`{"query":"github","why":"open the PR","block":"block:x"}`))
	if err != nil {
		t.Fatal(err)
	}
	var w wantReply
	json.NewDecoder(resp.Body).Decode(&w)
	if !w.OK || r.tab.last.Why != "open the PR" {
		t.Fatalf("want: %+v %+v", w, r.tab.last)
	}
	if ran {
		t.Fatal("a sandbox made the broker look up a pane")
	}
	for _, p := range []string{"/v1/env", "/v1/revoke", "/v1/session"} {
		if resp, _ := brokerClient(sock).Get("http://broker" + p); resp.StatusCode != 404 {
			t.Errorf("%s: %d", p, resp.StatusCode)
		}
	}
}

func TestSandboxDenied(t *testing.T) {
	r := newSandboxRig(t, aliceGitHub)
	r.tab.deny = true
	tl := r.sandbox(r.connector(r.p.source("box-1", nil)))
	resp, body := r.do(tl, "GET", "api.example.test", "/", "", "Authorization", "Bearer "+tl.env["GH_TOKEN"])
	if resp.StatusCode != http.StatusForbidden || !strings.Contains(body, "did not approve") {
		t.Fatalf("%d %s", resp.StatusCode, body)
	}
}

func TestSandboxWontLendWhatItCant(t *testing.T) {
	for _, sign := range []string{signOAuth, signGoogle} {
		if lendable(&known{catalogEntry: catalogEntry{Sign: sign}}) == nil {
			t.Errorf("would lend %s", sign)
		}
	}
}

func TestSandboxLabelsAreSafeToShow(t *testing.T) {
	if got := printable("a\n\x1b[31mb\u202ec"); strings.ContainsAny(got, "\n\x1b\u202e") {
		t.Fatalf("%q", got)
	}
	if got := printable(strings.Repeat("é", 500)); len([]rune(got)) != 121 {
		t.Fatalf("%d runes", len([]rune(got)))
	}
}

func TestIdentitySource(t *testing.T) {
	f := filepath.Join(t.TempDir(), "tok")
	os.WriteFile(f, []byte(" one\n"), 0o600)
	src, err := identitySource(f, "", "", "")
	if err != nil {
		t.Fatal(err)
	}
	if v, _ := src(context.Background()); v != "one" {
		t.Fatal(v)
	}
	os.WriteFile(f, []byte("two"), 0o600)
	if v, _ := src(context.Background()); v != "two" {
		t.Fatal("a replaced token file wasn't read again")
	}
	src, _ = identitySource("", `echo "for $PRFECT_AUDIENCE"`, "", "https://b.test")
	if v, err := src(context.Background()); v != "for https://b.test" {
		t.Fatal(v, err)
	}
	gh := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") == "Bearer req" {
			json.NewEncoder(w).Encode(map[string]string{"value": r.URL.Query().Get("audience")})
		}
	}))
	defer gh.Close()
	t.Setenv("ACTIONS_ID_TOKEN_REQUEST_URL", gh.URL+"/?v=1")
	t.Setenv("ACTIONS_ID_TOKEN_REQUEST_TOKEN", "req")
	src, _ = identitySource("", "", "", "https://b.test")
	if v, err := src(context.Background()); v != "https://b.test" {
		t.Fatal(v, err)
	}
	if _, err := identitySource(f, "x", "", ""); err == nil {
		t.Fatal("two sources")
	}
}

func TestScrubReader(t *testing.T) {
	sec := [][]byte{[]byte("sk-live-123456"), []byte("abcabcabd")}
	in := "x sk-live-123456 sk-live-12345 abcabcabcabd sk-live-123456sk-live-123456 sk-li"
	want := strings.NewReplacer("sk-live-123456", string(scrubFiller(14)), "abcabcabd", string(scrubFiller(9))).Replace(in)
	for name, rd := range map[string]io.Reader{"whole": strings.NewReader(in), "byte by byte": iotest.OneByteReader(strings.NewReader(in)), "half": iotest.HalfReader(strings.NewReader(in)), "with EOF": iotest.DataErrReader(strings.NewReader(in))} {
		got, err := io.ReadAll(&scrubReader{src: io.NopCloser(rd), secrets: sec})
		if err != nil || string(got) != want {
			t.Errorf("%s: %q %v\nwant %q", name, got, err, want)
		}
	}
	// A stream isn't held up: what can't begin a secret goes out at once.
	pr, pw := io.Pipe()
	s := &scrubReader{src: pr, secrets: sec}
	go pw.Write([]byte("data: hi\n\n"))
	b := make([]byte, 64)
	if n, err := s.Read(b); err != nil || !bytes.Equal(b[:n], []byte("data: hi\n\n")) {
		t.Fatalf("%q %v", b[:n], err)
	}
}

// TestSandboxRealTools: programs people run in sandboxes, unchanged.
func TestSandboxRealTools(t *testing.T) {
	if os.Getenv("PRFECT_TOOLS_TEST") == "" {
		t.Skip("set PRFECT_TOOLS_TEST=1 to run curl, git and python through a broker")
	}
	r := newSandboxRig(t, aliceGitHub)
	tl := r.sandbox(r.connector(r.p.source("box-1", nil)))
	env := os.Environ()
	for k, v := range tl.env {
		env = append(env, k+"="+v)
	}
	at := "https://api.example.test:" + r.port
	for name, sh := range map[string]string{
		"curl":        `curl -sS -H "Authorization: Bearer $GH_TOKEN" ` + at + `/x`,
		"curl upload": `head -c 6000000 /dev/zero | tr '\0' a | curl -sS -T - -H "Authorization: Bearer $GH_TOKEN" ` + at + `/x | head -c 300`,
		"python":      `python3 -c 'import os,urllib.request as u; print(u.urlopen(u.Request("` + at + `/x", headers={"Authorization": "Bearer "+os.environ["GH_TOKEN"]})).read().decode())'`,
		"git":         `git -c http.extraHeader="Authorization: Bearer $GH_TOKEN" ls-remote ` + at + `/r.git 2>&1; true`,
	} {
		cmd := exec.Command("sh", "-c", sh)
		cmd.Env = env
		out, err := cmd.CombinedOutput()
		if err != nil || strings.Contains(string(out), testSecret) || strings.Contains(string(out), "certificate") {
			t.Errorf("%s: %v %s", name, err, out)
		}
		if name == "git" {
			if v, _ := r.got.Load("/r.git/info/refs"); v != "Bearer "+testSecret {
				t.Errorf("git: the service saw %v: %s", v, out)
			}
		} else if !strings.Contains(string(out), "prfect_removed_") {
			t.Errorf("%s: the service didn't get the secret: %s", name, out)
		}
	}
}
