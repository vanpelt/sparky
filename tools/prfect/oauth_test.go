package main

import (
	"context"
	"crypto/sha256"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// fakeOAuth is an MCP server (mcp.example.test) with its authorization
// server (as.example.test) and a prfect vault serving its client ID
// metadata document (vault.example.test), all on one TLS server.
type fakeOAuth struct {
	srv *httptest.Server

	cimd, rotate, issParam bool

	mu        sync.Mutex
	codes     map[string]url.Values // code -> the authorization request
	refresh   string                // the refresh token that works now
	access    map[string]bool
	n         int
	registers atomic.Int32
	refreshes atomic.Int32
	lastToken url.Values
}

func newFakeOAuth(t *testing.T) *fakeOAuth {
	f := &fakeOAuth{codes: map[string]url.Values{}, access: map[string]bool{}, issParam: true}
	const res = "https://mcp.example.test/mcp"
	f.srv = httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		host, _, _ := strings.Cut(r.Host, ":")
		js := func(v any) { w.Header().Set("Content-Type", "application/json"); json.NewEncoder(w).Encode(v) }
		oerr := func(code string) { w.WriteHeader(400); js(map[string]string{"error": code}) }
		switch host + r.URL.Path {
		case "mcp.example.test/.well-known/oauth-protected-resource/mcp":
			js(map[string]any{"resource": res, "authorization_servers": []string{"https://as.example.test"}, "scopes_supported": []string{"mcp:read"}, "resource_name": "Example MCP"})
		case "mcp.example.test/mcp":
			tok, _ := strings.CutPrefix(r.Header.Get("Authorization"), "Bearer ")
			f.mu.Lock()
			ok := f.access[tok]
			f.mu.Unlock()
			if !ok {
				w.Header().Set("WWW-Authenticate", `Bearer resource_metadata="https://mcp.example.test/.well-known/oauth-protected-resource/mcp", scope="mcp:read"`)
				w.WriteHeader(401)
				return
			}
			js(map[string]string{"ok": tok})
		case "as.example.test/.well-known/oauth-authorization-server":
			js(map[string]any{"issuer": "https://as.example.test", "authorization_endpoint": "https://as.example.test/authorize",
				"token_endpoint": "https://as.example.test/token", "registration_endpoint": "https://as.example.test/register",
				"revocation_endpoint":              "https://as.example.test/revoke",
				"code_challenge_methods_supported": []string{"S256"}, "scopes_supported": []string{"mcp:read", "offline_access"},
				"client_id_metadata_document_supported": f.cimd, "authorization_response_iss_parameter_supported": f.issParam})
		case "as.example.test/register":
			f.registers.Add(1)
			var reg map[string]any
			json.NewDecoder(r.Body).Decode(&reg)
			if reg["token_endpoint_auth_method"] != "none" || len(reg["redirect_uris"].([]any)) != 1 {
				oerr("invalid_client_metadata")
				return
			}
			w.WriteHeader(201)
			js(map[string]any{"client_id": "dyn-1", "token_endpoint_auth_method": "none"})
		case "as.example.test/authorize":
			q := r.URL.Query()
			if q.Get("code_challenge_method") != "S256" || q.Get("resource") != res || q.Get("client_id") == "" {
				http.Error(w, "bad request", 400)
				return
			}
			if f.cimd && strings.HasPrefix(q.Get("client_id"), "https://") {
				// Fetch the document, as a real server would, and check the redirect.
				var doc struct {
					ClientID     string   `json:"client_id"`
					RedirectURIs []string `json:"redirect_uris"`
				}
				if err := getJSON(r.Context(), &http.Client{Transport: f.transport()}, q.Get("client_id"), &doc); err != nil || doc.ClientID != q.Get("client_id") || !contains(doc.RedirectURIs, q.Get("redirect_uri")) {
					http.Error(w, "unknown client", 400)
					return
				}
			}
			code := randHex(8)
			f.mu.Lock()
			f.codes[code] = q
			f.mu.Unlock()
			back := url.Values{"code": {code}, "state": {q.Get("state")}}
			if f.issParam {
				back.Set("iss", "https://as.example.test")
			}
			http.Redirect(w, r, q.Get("redirect_uri")+"?"+back.Encode(), http.StatusFound)
		case "as.example.test/token":
			r.ParseForm()
			f.mu.Lock()
			defer f.mu.Unlock()
			f.lastToken = r.PostForm
			if r.PostForm.Get("resource") != res {
				oerr("invalid_target")
				return
			}
			f.n++
			at, rt := fmt.Sprintf("at-%d", f.n), fmt.Sprintf("rt-%d", f.n)
			switch r.PostForm.Get("grant_type") {
			case "authorization_code":
				q, ok := f.codes[r.PostForm.Get("code")]
				delete(f.codes, r.PostForm.Get("code"))
				sum := sha256.Sum256([]byte(r.PostForm.Get("code_verifier")))
				if !ok || b64u(sum[:]) != q.Get("code_challenge") || q.Get("redirect_uri") != r.PostForm.Get("redirect_uri") || q.Get("client_id") != r.PostForm.Get("client_id") {
					oerr("invalid_grant")
					return
				}
			case "refresh_token":
				f.refreshes.Add(1)
				if r.PostForm.Get("refresh_token") != f.refresh {
					oerr("invalid_grant")
					return
				}
				if !f.rotate {
					rt = f.refresh
				}
			default:
				oerr("unsupported_grant_type")
				return
			}
			f.refresh, f.access[at] = rt, true
			js(map[string]any{"access_token": at, "refresh_token": rt, "expires_in": 3600, "token_type": "Bearer", "scope": "mcp:read offline_access"})
		case "vault.example.test" + oauthCIMDPath:
			serveCIMD(w, r)
		default:
			http.NotFound(w, r)
		}
	}))
	t.Cleanup(f.srv.Close)
	old := oauthHTTP
	oauthHTTP = &http.Client{Transport: f.transport(), Timeout: 10 * time.Second}
	t.Cleanup(func() { oauthHTTP = old })
	return f
}

func contains(s []string, v string) bool {
	for _, x := range s {
		if x == v {
			return true
		}
	}
	return false
}

// transport reaches every *.example.test name at the fake server.
func (f *fakeOAuth) transport() http.RoundTripper {
	dial := func(ctx context.Context, network, addr string) (net.Conn, error) {
		return (&net.Dialer{}).DialContext(ctx, "tcp", f.srv.Listener.Addr().String())
	}
	roots := f.srv.Client().Transport.(*http.Transport).TLSClientConfig.RootCAs
	return &http.Transport{DialContext: dial, TLSClientConfig: &tls.Config{RootCAs: roots, ServerName: "example.com"}}
}

// browser plays you: it follows the authorization URL to the server, and
// the server's redirect back to prfect's loopback listener.
func (f *fakeOAuth) browser(t *testing.T) func(string) error {
	return func(u string) error {
		c := &http.Client{Transport: f.transport(), CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
		resp, err := c.Get(u)
		if err != nil {
			return err
		}
		resp.Body.Close()
		if resp.StatusCode != http.StatusFound {
			return fmt.Errorf("authorize: %s", resp.Status)
		}
		go func() { // the loopback redirect, as the browser would
			if r, err := http.Get(resp.Header.Get("Location")); err == nil {
				r.Body.Close()
			}
		}()
		return nil
	}
}

func signIn(t *testing.T, f *fakeOAuth) (map[string]any, string) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	cred, title, err := oauthCredential(ctx, "https://vault.example.test", "https://mcp.example.test/mcp", "", "", false, "", f.browser(t))
	if err != nil {
		t.Fatal(err)
	}
	return cred, title
}

// sealable runs the checks sealing does.
func sealable(t *testing.T, cred map[string]any, title string) *credential {
	t.Helper()
	b, _ := json.Marshal(cred)
	c, err := parseCredential(9, SealMeta{Kind: credentialKind, Name: title}, b)
	if err != nil {
		t.Fatal(err)
	}
	return c
}

func TestOAuthDynamicRegistrationSignIn(t *testing.T) {
	f := newFakeOAuth(t)
	cred, title := signIn(t, f)
	spec := cred["oauth"].(*oauthSpec)
	switch {
	case title != "Example MCP":
		t.Errorf("title %q", title)
	case cred["secret"] != "rt-1":
		t.Errorf("secret %v", cred["secret"])
	case spec.ClientID != "dyn-1" || spec.Registration != "dynamic" || f.registers.Load() != 1:
		t.Errorf("client %+v (%d registrations)", spec, f.registers.Load())
	case spec.Resource != "https://mcp.example.test/mcp" || spec.Issuer != "https://as.example.test" || spec.TokenEndpoint != "https://as.example.test/token":
		t.Errorf("spec %+v", spec)
	case !strings.Contains(spec.Scope, "offline_access"):
		t.Errorf("scope %q: no offline_access", spec.Scope)
	}
	if c := sealable(t, cred, title); c.Hosts[0] != "mcp.example.test" || !c.intercepted() {
		t.Fatalf("credential %+v", c)
	}
}

func TestOAuthClientIDMetadataDocument(t *testing.T) {
	f := newFakeOAuth(t)
	f.cimd = true
	if ln, err := net.Listen("tcp", fmt.Sprintf("127.0.0.1:%d", oauthPort)); err != nil {
		t.Skipf("port %d is taken here: prfect would register dynamically", oauthPort)
	} else {
		ln.Close()
	}
	cred, _ := signIn(t, f)
	spec := cred["oauth"].(*oauthSpec)
	if spec.ClientID != "https://vault.example.test"+oauthCIMDPath || spec.Registration != "cimd" || f.registers.Load() != 0 {
		t.Fatalf("client %q (%s), %d registrations", spec.ClientID, spec.Registration, f.registers.Load())
	}
}

// A sign-in answer from another server (RFC 9207's iss) is refused.
func TestOAuthLoginChecksIssuer(t *testing.T) {
	f := newFakeOAuth(t)
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	d, err := discoverOAuth(ctx, oauthHTTP, "https://mcp.example.test/mcp")
	if err != nil {
		t.Fatal(err)
	}
	ln, redirect, _, _ := oauthListen()
	defer ln.Close()
	_, err = oauthLogin(ctx, oauthHTTP, d, oauthClient{ID: "dyn-1", AuthMethod: "none"}, ln, redirect, func(u string) error {
		q, _ := url.Parse(u)
		go http.Get(redirect + "?" + url.Values{"code": {"x"}, "state": {q.Query().Get("state")}, "iss": {"https://evil.example.test"}}.Encode())
		return nil
	})
	if err == nil || !strings.Contains(err.Error(), "RFC 9207") {
		t.Fatalf("accepted another issuer's answer: %v", err)
	}
	_ = f
}

func TestOAuthDiscoveryRefuses(t *testing.T) {
	f := newFakeOAuth(t)
	ctx := context.Background()
	if _, err := discoverOAuth(ctx, oauthHTTP, "http://mcp.example.test/mcp"); err == nil {
		t.Error("took http://")
	}
	// Metadata that names another server's resource.
	inner := f.srv.Config.Handler
	f.srv.Config.Handler = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.HasPrefix(r.URL.Path, "/.well-known/oauth-protected-resource") {
			json.NewEncoder(w).Encode(map[string]any{"resource": "https://other.example.test/mcp", "authorization_servers": []string{"https://as.example.test"}})
			return
		}
		inner.ServeHTTP(w, r)
	})
	if _, err := discoverOAuth(ctx, oauthHTTP, "https://mcp.example.test/mcp"); err == nil || !strings.Contains(err.Error(), "another resource") {
		t.Errorf("took another resource's metadata: %v", err)
	}
}

func oauthCredFor(t *testing.T, f *fakeOAuth) (*credProxy, *credential) {
	t.Helper()
	cred, title := signIn(t, f)
	c := sealable(t, cred, title)
	p, err := newCredProxy([]*credential{c}, time.Time{})
	if err != nil {
		t.Fatal(err)
	}
	p.upstream = f.transport()
	return p, c
}

// Many requests at once refresh once; a rotated refresh token is used from
// then on, and handed over to be sealed.
func TestOAuthRefreshRotates(t *testing.T) {
	f := newFakeOAuth(t)
	f.rotate = true
	p, c := oauthCredFor(t, f)
	var rotated []string
	var mu sync.Mutex
	done := make(chan struct{}, 4)
	p.onRotate = func(_ *credential, rt string) {
		mu.Lock()
		rotated = append(rotated, rt)
		mu.Unlock()
		done <- struct{}{}
	}

	var wg sync.WaitGroup
	toks := make([]string, 10)
	for i := range toks {
		wg.Add(1)
		go func() {
			defer wg.Done()
			toks[i], _ = p.oauthToken(context.Background(), c)
		}()
	}
	wg.Wait()
	for _, tok := range toks {
		if tok != "at-2" {
			t.Fatalf("tokens %v: want one refresh (at-2) for all", toks)
		}
	}
	<-done
	if f.refreshes.Load() != 1 || len(rotated) != 1 || rotated[0] != "rt-2" {
		t.Fatalf("%d refreshes, rotated %v", f.refreshes.Load(), rotated)
	}
	if got := f.lastToken.Get("resource"); got != "https://mcp.example.test/mcp" {
		t.Errorf("refresh without resource: %q", got)
	}

	// The tab still lends the sealed rt-1: prfect uses rt-2, which works.
	p.forgetOAuth(c)
	if tok, err := p.oauthToken(context.Background(), c); err != nil || tok != "at-3" {
		t.Fatalf("after rotation: %q %v", tok, err)
	}
	<-done
}

// Rotation makes a new vault item with a new refresh token. A lease of it
// uses the access token the login already has, and never refreshes at the
// same time as a lease of the old one.
func TestOAuthRotatedLeasesShareToken(t *testing.T) {
	f := newFakeOAuth(t)
	f.rotate = true
	p, c := oauthCredFor(t, f)
	var mu sync.Mutex
	p.onRotate = func(_ *credential, rt string) {}
	get := func(c *credential) string {
		t.Helper()
		tok, err := p.oauthToken(context.Background(), c)
		if err != nil {
			t.Fatal(err)
		}
		return tok
	}
	// The item oauth-reseal would seal now, as the tab lends it.
	resealed := func(id int64) *credential {
		f.mu.Lock()
		newest := f.refresh
		f.mu.Unlock()
		b, _ := json.Marshal(c.OAuth)
		n := *c
		n.id, n.Secret, n.OAuth = id, newest, new(oauthSpec)
		if err := json.Unmarshal(b, n.OAuth); err != nil {
			t.Fatal(err)
		}
		return &n
	}

	first := get(c)
	second := resealed(c.id + 1)
	if tok := get(second); tok != first || f.refreshes.Load() != 1 {
		t.Fatalf("a lease of the resealed item got %q after %d refreshes, want %q after 1", tok, f.refreshes.Load(), first)
	}

	// Once the token is gone, leases of both items refresh once between them.
	p.forgetOAuth(second)
	got := map[string]int{}
	var wg sync.WaitGroup
	for i := range 20 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			tok, err := p.oauthToken(context.Background(), []*credential{c, second}[i%2])
			if err != nil {
				t.Error(err)
			}
			mu.Lock()
			got[tok]++
			mu.Unlock()
		}()
	}
	wg.Wait()
	if len(got) != 1 || f.refreshes.Load() != 2 {
		t.Fatalf("both leases at once: tokens %v, %d refreshes, want one token, 2", got, f.refreshes.Load())
	}

	// The same through a third item; and the first still follows along.
	third := resealed(c.id + 2)
	if a, b := get(third), get(c); a != b || f.refreshes.Load() != 2 {
		t.Fatalf("third item %q, first %q, %d refreshes", a, b, f.refreshes.Load())
	}

	// Another resource's token is its own.
	other := resealed(c.id + 3)
	other.OAuth.Resource = "https://other.example.test/mcp"
	if tok, err := p.oauthToken(context.Background(), other); err == nil {
		t.Fatalf("lent %q, made for another resource", tok)
	}
}

// A 401 drops the access token it refused, not one newer than it.
func TestOAuthLate401(t *testing.T) {
	f := newFakeOAuth(t)
	p, c := oauthCredFor(t, f)
	sent := func(tok string) *http.Request {
		r := httptest.NewRequest("GET", "https://mcp.example.test/mcp", nil)
		r.Header.Set("Authorization", "Bearer "+tok)
		return r
	}
	old, err := p.oauthToken(context.Background(), c)
	if err != nil {
		t.Fatal(err)
	}
	p.refusedOAuth(c, sent(old))
	now, err := p.oauthToken(context.Background(), c)
	if err != nil || now == old {
		t.Fatalf("after a 401: %q %v", now, err)
	}
	p.refusedOAuth(c, sent(old))
	if tok, err := p.oauthToken(context.Background(), c); err != nil || tok != now {
		t.Fatalf("a late 401 for %q dropped %q: %q %v", old, now, tok, err)
	}
}

// A refresh token the server stopped taking is a login to sign in again.
func TestOAuthExpiredLogin(t *testing.T) {
	f := newFakeOAuth(t)
	p, c := oauthCredFor(t, f)
	f.mu.Lock()
	f.refresh = "revoked"
	f.mu.Unlock()
	var heard error
	p.onResult = func(_ *credential, err error) { heard = err }
	if _, err := p.oauthToken(context.Background(), c); err == nil {
		t.Fatal("refreshed with a revoked token")
	}
	var oe *oauthError
	if !errors.As(heard, &oe) || oe.Code != "invalid_grant" {
		t.Fatalf("health heard %v", heard)
	}
	if h := diagnose(c, heard); h.Fix != "relogin" {
		t.Fatalf("diagnose: %+v", h)
	}
}

// Through the proxy, a request to the server gets a fresh access token in
// its Authorization header, and the command never sees the refresh token.
func TestOAuthInject(t *testing.T) {
	f := newFakeOAuth(t)
	p, c := oauthCredFor(t, f)
	r, _ := http.NewRequest("POST", "https://mcp.example.test/mcp", nil)
	p.inject(r, []*credential{c})
	if err, _ := r.Context().Value(failKey{}).(error); err != nil {
		t.Fatal(err)
	}
	if got := r.Header.Get("Authorization"); got != "Bearer at-2" {
		t.Fatalf("Authorization %q", got)
	}
	// A client that brought its own login keeps it.
	r, _ = http.NewRequest("POST", "https://mcp.example.test/mcp", nil)
	r.Header.Set("Authorization", "Bearer its-own")
	p.inject(r, []*credential{c})
	if got := r.Header.Get("Authorization"); got != "Bearer its-own" {
		t.Fatalf("replaced the client's own token: %q", got)
	}
}

func TestBearerParams(t *testing.T) {
	got := bearerParams([]string{`Basic realm="x"`, `Bearer error="invalid_token", resource_metadata="https://a.test/.well-known/oauth-protected-resource", scope="a b"`})
	if got["resource_metadata"] != "https://a.test/.well-known/oauth-protected-resource" || got["scope"] != "a b" || got["error"] != "invalid_token" {
		t.Fatalf("%v", got)
	}
	if got := bearerParams([]string{`Bearer realm=x,scope=y`}); got["realm"] != "x" || got["scope"] != "y" {
		t.Fatalf("unquoted: %v", got)
	}
}

func TestOAuthCredentialChecks(t *testing.T) {
	base := func() map[string]any {
		return map[string]any{"v": 1, "sign": signOAuth, "secret": "rt", "hosts": []string{"mcp.example.test"}, "header": "Authorization: Bearer {secret}",
			"oauth": map[string]any{"issuer": "https://as.example.test", "token_endpoint": "https://as.example.test/token", "client_id": "c", "resource": "https://mcp.example.test/mcp"}}
	}
	for name, mod := range map[string]func(m map[string]any){
		"http token endpoint": func(m map[string]any) { m["oauth"].(map[string]any)["token_endpoint"] = "http://as.example.test/token" },
		"resource elsewhere":  func(m map[string]any) { m["oauth"].(map[string]any)["resource"] = "https://other.example.test/" },
		"no client":           func(m map[string]any) { delete(m["oauth"].(map[string]any), "client_id") },
		"secret-less basic":   func(m map[string]any) { m["oauth"].(map[string]any)["auth_method"] = "client_secret_basic" },
		"sign without a spec": func(m map[string]any) { delete(m, "oauth") },
		"a spec without sign": func(m map[string]any) { delete(m, "sign") },
	} {
		m := base()
		mod(m)
		b, _ := json.Marshal(m)
		if _, err := parseCredential(1, SealMeta{Kind: credentialKind, Name: "x"}, b); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	b, _ := json.Marshal(base())
	if _, err := parseCredential(1, SealMeta{Kind: credentialKind, Name: "x"}, b); err != nil {
		t.Fatal(err)
	}
}

func TestServeCIMD(t *testing.T) {
	r := httptest.NewRequest("GET", "https://prfect.example"+oauthCIMDPath, nil)
	r.Host = "prfect.example"
	w := httptest.NewRecorder()
	serveCIMD(w, r)
	var doc map[string]any
	json.Unmarshal(w.Body.Bytes(), &doc)
	if doc["client_id"] != "https://prfect.example"+oauthCIMDPath || doc["token_endpoint_auth_method"] != "none" {
		t.Fatalf("%v", doc)
	}
	if cimdURL("http://localhost:8080") != "" || cimdURL("https://prfect.cvp.sh/") != "https://prfect.cvp.sh"+oauthCIMDPath {
		t.Fatal("cimdURL")
	}
}

func TestAuditMCP(t *testing.T) {
	home := t.TempDir()
	os.WriteFile(filepath.Join(home, ".claude.json"), []byte(`{"mcpServers":{
		"linear":{"type":"http","url":"https://mcp.linear.app/mcp"},
		"keyed":{"type":"http","url":"https://api.example.test/mcp","headers":{"Authorization":"Bearer sk-secret"}},
		"local":{"type":"http","url":"http://localhost:3000/mcp"},
		"stdio":{"type":"stdio","command":"x"}},
		"projects":{"/p":{"mcpServers":{"sentry":{"type":"sse","url":"https://mcp.sentry.dev/sse"}}}}}`), 0o600)
	os.MkdirAll(filepath.Join(home, ".codex"), 0o700)
	os.WriteFile(filepath.Join(home, ".codex", "config.toml"), []byte("[mcp_servers.notion]\nurl = \"https://mcp.notion.com/mcp\"\n[mcp_servers.notion.env]\nurl = \"no\"\n[other]\nurl = \"https://x.test\"\n"), 0o600)
	got := map[string]auditFinding{}
	for _, f := range auditMCP(home) {
		got[f.What] = f
		if strings.Contains(f.What+f.Note+f.Move, "sk-secret") {
			t.Fatalf("the key leaked: %+v", f)
		}
	}
	if len(got) != 4 {
		t.Fatalf("%d findings: %+v", len(got), got)
	}
	if f := got[`the MCP server "linear" (https://mcp.linear.app/mcp)`]; f.Move != "prfect add oauth https://mcp.linear.app/mcp" || !f.Lends {
		t.Errorf("linear: %+v", f)
	}
	if f := got[`the MCP server "keyed" (https://api.example.test/mcp), with a key in its Authorization header`]; f.Lends || f.Move != "" {
		t.Errorf("keyed: %+v", f)
	}
	if _, ok := got[`the MCP server "notion" (https://mcp.notion.com/mcp)`]; !ok {
		t.Errorf("codex's server missing: %+v", got)
	}
}

// prfectd's credential list: the tab sends where an OAuth credential signs
// in (no tokens); an older tab sends nothing of it, and that's fine too.
func TestOAuthCatalogEntry(t *testing.T) {
	spec := &oauthSpec{Issuer: "https://as.example.test", TokenEndpoint: "https://as.example.test/token", ClientID: "c", Resource: "https://mcp.example.test/mcp"}
	for name, e := range map[string]catalogEntry{
		"with its spec": {ID: 4, Name: "MCP", Hosts: []string{"mcp.example.test"}, Header: "Authorization: Bearer {secret}", Sign: signOAuth, OAuth: spec},
		"an older tab":  {ID: 4, Name: "MCP", Hosts: []string{"mcp.example.test"}, Header: "Authorization: Bearer {secret}", Sign: signOAuth},
	} {
		ks, err := validCatalog([]catalogEntry{e})
		if err != nil || len(ks) != 1 || !ks[0].shape.intercepted() {
			t.Errorf("%s: %v %+v", name, err, ks)
		}
	}
}

func TestOAuthRotationChain(t *testing.T) {
	var parents []int64
	ids := []int64{5, 0, 6, 7, 8}
	rotate := chainOAuthRotations(func(c *credential, _ string) int64 {
		parents = append(parents, c.id)
		return ids[len(parents)-1]
	})
	for _, id := range []int64{4, 4, 4, 5, 4} {
		rotate(&credential{id: id}, "new")
	}
	if !slices.Equal(parents, []int64{4, 5, 5, 6, 7}) {
		t.Fatal(parents)
	}
}

func TestOAuthCatalogReplacements(t *testing.T) {
	if _, err := exec.LookPath("node"); err != nil {
		t.Skip("node not installed")
	}
	js, err := os.ReadFile("web/app.js")
	if err != nil {
		t.Fatal(err)
	}
	_, body, ok := strings.Cut(string(js), "function replacedCredentialIDs(list) {")
	if !ok {
		t.Fatal("missing catalog filter")
	}
	body, _, _ = strings.Cut(body, "\n}")
	script := "function replacedCredentialIDs(list) {" + body + "\n}\n" + `
 const login={name:"Cloudflare",oauth:{issuer:"cf",client_id:"wrangler"}};
 const rotation={...login,rotated:true,replaces:4};
 const entries=[{...login,id:4},{...rotation,id:6},{...rotation,id:5},
  {...login,id:7},{...rotation,id:8,from:"team"},{...rotation,id:9,replaces:6}];
 for (const list of [entries,entries.slice().reverse()]) {
   const hidden=replacedCredentialIDs(list);
   if([...hidden].sort().join()!=="4,5,6")throw Error([...hidden]);
 }
 const fork=[{...login,id:4},{...rotation,id:5},{...rotation,id:6,replaces:5},
   {...rotation,id:7},{...login,id:8},{...rotation,id:9,replaces:7,from:"team"},
   {...rotation,id:10,replaces:8,oauth:{issuer:"different"}}];
 for(const list of [fork,fork.slice().reverse()]){
   if([...replacedCredentialIDs(list)].sort().join()!=="4,5,6")throw Error("branched history");
 }
 if([...replacedCredentialIDs(entries.slice(1,3))].join()!=="5")throw Error("missing parent");
 `
	if out, err := exec.Command("node", "-e", script).CombinedOutput(); err != nil {
		t.Fatalf("%v: %s", err, out)
	}
}
