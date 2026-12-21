package main

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"runtime"
	"slices"
	"strings"
	"testing"
	"time"
)

const testSecret = "ghp_REALsecretVALUE123"

// echo is the "real" API: it reports what it received, and echoes the
// Authorization header back the way some APIs do.
func echoUpstream(t *testing.T) *httptest.Server {
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("X-Echo", r.Header.Get("Authorization"))
		json.NewEncoder(w).Encode(map[string]string{
			"auth": r.Header.Get("Authorization"), "key": r.Header.Get("X-Api-Key"),
			"query": r.URL.RawQuery, "path": r.URL.Path, "host": r.Host,
		})
	}))
	t.Cleanup(srv.Close)
	return srv
}

type rig struct {
	p        *credProxy
	proxy    *httptest.Server
	cred     *credential
	upstream *httptest.Server
	port     string
}

// newRig: credential hosts *.example.test resolve to the echo server.
func newRig(t *testing.T, mod func(*credential)) *rig {
	up := echoUpstream(t)
	_, port, _ := net.SplitHostPort(up.Listener.Addr().String())
	content := map[string]any{"v": 1, "secret": testSecret, "hosts": []string{"api.example.test:" + port}, "env": "GH_TOKEN"}
	b, _ := json.Marshal(content)
	cred, err := parseCredential(7, SealMeta{Name: "github", Kind: credentialKind}, b)
	if err != nil {
		t.Fatal(err)
	}
	if mod != nil {
		mod(cred)
	}
	p, err := newCredProxy([]*credential{cred}, time.Time{})
	if err != nil {
		t.Fatal(err)
	}
	dial := func(ctx context.Context, network, addr string) (net.Conn, error) {
		return (&net.Dialer{}).DialContext(ctx, "tcp", up.Listener.Addr().String())
	}
	upRoots := up.Client().Transport.(*http.Transport).TLSClientConfig.RootCAs
	p.dial = dial
	p.upstream = expiredTransport{&http.Transport{DialContext: dial, TLSClientConfig: &tls.Config{RootCAs: upRoots, ServerName: "example.com"}}}
	ps := httptest.NewServer(p)
	t.Cleanup(ps.Close)
	return &rig{p: p, proxy: ps, cred: cred, upstream: up, port: port}
}

// client is the command run under the proxy: it trusts the run's CA (and,
// for tunnelled hosts, the echo server's own certificate).
func (r *rig) client(password string) *http.Client {
	pool := x509.NewCertPool()
	pool.AddCert(r.p.ca.cert)
	pool.AddCert(r.upstream.Certificate())
	pu, _ := url.Parse(r.proxy.URL)
	if password != "" {
		pu.User = url.UserPassword("prfect", password)
	}
	return &http.Client{Transport: &http.Transport{Proxy: http.ProxyURL(pu), TLSClientConfig: &tls.Config{RootCAs: pool}}}
}

func (r *rig) get(t *testing.T, c *http.Client, rawURL string, hdr map[string]string) (int, map[string]string, http.Header) {
	t.Helper()
	req, _ := http.NewRequest("GET", rawURL, nil)
	for k, v := range hdr {
		req.Header.Set(k, v)
	}
	resp, err := c.Do(req)
	if err != nil {
		t.Fatalf("GET %s: %v", rawURL, err)
	}
	defer resp.Body.Close()
	var out map[string]string
	b, _ := io.ReadAll(resp.Body)
	json.Unmarshal(b, &out)
	if out == nil {
		out = map[string]string{"body": string(b)}
	}
	return resp.StatusCode, out, resp.Header
}

func TestRunSwapsPlaceholderOnCredentialHost(t *testing.T) {
	r := newRig(t, nil)
	c := r.client(r.p.nonce)
	_, got, hdr := r.get(t, c, "https://api.example.test:"+r.port+"/user?key="+r.cred.placeholder,
		map[string]string{"Authorization": "token " + r.cred.placeholder})
	if got["auth"] != "token "+testSecret {
		t.Fatalf("upstream got Authorization %q, want the real secret", got["auth"])
	}
	if got["query"] != "key="+testSecret {
		t.Fatalf("upstream got query %q", got["query"])
	}
	if e := hdr.Get("X-Echo"); strings.Contains(e, testSecret) || !strings.Contains(e, r.cred.placeholder) {
		t.Fatalf("an echoed secret reached the command: X-Echo %q", e)
	}
	if r.p.used["github → api.example.test:"+r.port] != 1 {
		t.Fatalf("usage not counted: %v", r.p.used)
	}
}

func TestRunSwapsInsideBasicAuth(t *testing.T) { // git over https
	r := newRig(t, nil)
	req, _ := http.NewRequest("GET", "https://api.example.test:"+r.port+"/repo.git/info/refs", nil)
	req.SetBasicAuth("x-access-token", r.cred.placeholder)
	resp, err := r.client(r.p.nonce).Do(req)
	if err != nil {
		t.Fatal(err)
	}
	var got map[string]string
	json.NewDecoder(resp.Body).Decode(&got)
	u, pw, _ := parseBasic(got["auth"])
	if u != "x-access-token" || pw != testSecret {
		t.Fatalf("upstream got basic %q:%q", u, pw)
	}
}

func TestRunAddsHeader(t *testing.T) {
	r := newRig(t, func(c *credential) { c.Header = "X-Api-Key: {secret}" })
	_, got, _ := r.get(t, r.client(r.p.nonce), "https://api.example.test:"+r.port+"/", nil)
	if got["key"] != testSecret {
		t.Fatalf("header not added: %v", got)
	}
}

// A tool's own config holds the stand-in (prfect add netrc): the credential's
// header replaces the Basic auth the tool built from it.
func TestRunReplacesTheStandIn(t *testing.T) {
	basic := base64.StdEncoding.EncodeToString([]byte("alice:hunter2"))
	r := newRig(t, func(c *credential) { c.Secret, c.Header = basic, "Authorization: Basic {secret}" })
	req, _ := http.NewRequest("GET", "https://api.example.test:"+r.port+"/", nil)
	req.SetBasicAuth("alice", standIn)
	resp, err := r.client(r.p.nonce).Do(req)
	if err != nil {
		t.Fatal(err)
	}
	var got map[string]string
	json.NewDecoder(resp.Body).Decode(&got)
	if u, pw, _ := parseBasic(got["auth"]); u != "alice" || pw != "hunter2" {
		t.Fatalf("upstream got basic %q:%q", u, pw)
	}
	// Someone else's Basic auth is left alone (and isn't a stand-in).
	if holdsStandIn("Basic "+base64.StdEncoding.EncodeToString([]byte("bob:pw"))) || holdsStandIn("token prfect_placeholder_ab12") {
		t.Fatal("not a stand-in")
	}
	if !holdsStandIn("Bearer prfect_placeholder") {
		t.Fatal("a stand-in as is")
	}
}

func TestRunOtherHostsGetNothing(t *testing.T) {
	r := newRig(t, nil)
	// Not a credential host: tunnelled, so the client talks TLS to the echo
	// server itself, and the placeholder arrives unchanged.
	_, got, _ := r.get(t, r.client(r.p.nonce), "https://example.com:"+r.port+"/",
		map[string]string{"Authorization": "token " + r.cred.placeholder})
	if got["auth"] != "token "+r.cred.placeholder {
		t.Fatalf("a non-credential host got %q", got["auth"])
	}
	// Right host, wrong port: also not the credential's.
	if r.cred.matches("api.example.test:1") || r.cred.matches("api.example.test") {
		t.Fatal("matched a different port")
	}
}

func TestRunProxyNeedsPassword(t *testing.T) {
	r := newRig(t, nil)
	for _, pw := range []string{"", "wrong"} {
		_, err := r.client(pw).Get("https://api.example.test:" + r.port + "/")
		if err == nil || !strings.Contains(err.Error(), "Proxy Authentication Required") {
			t.Fatalf("password %q: want 407, got %v", pw, err)
		}
	}
}

func TestRunBaseURLMode(t *testing.T) {
	r := newRig(t, nil)
	plain := &http.Client{}
	base := r.proxy.URL + "/" + r.p.nonce + "/"
	_, got, _ := r.get(t, plain, base+"api.example.test:"+r.port+"/v1/models", map[string]string{"Authorization": "Bearer " + r.cred.placeholder})
	if got["auth"] != "Bearer "+testSecret || got["path"] != "/v1/models" {
		t.Fatalf("base URL mode: %v", got)
	}
	if code, _, _ := r.get(t, plain, base+"evil.test/steal", nil); code != http.StatusForbidden {
		t.Fatalf("base URL mode forwarded to a non-credential host: %d", code)
	}
	if code, _, _ := r.get(t, plain, r.proxy.URL+"/wrongnonce/api.example.test:"+r.port+"/", nil); code != http.StatusNotFound {
		t.Fatalf("wrong nonce: %d", code)
	}
}

func TestRunExpires(t *testing.T) {
	r := newRig(t, nil)
	r.p.expires = time.Now().Add(-time.Second)
	code, got, _ := r.get(t, r.client(r.p.nonce), "https://api.example.test:"+r.port+"/",
		map[string]string{"Authorization": "token " + r.cred.placeholder})
	if code != http.StatusForbidden || strings.Contains(got["auth"], testSecret) {
		t.Fatalf("after expiry: %d %v", code, got)
	}
}

func TestRunCAIsNameConstrained(t *testing.T) {
	r := newRig(t, nil)
	pool := x509.NewCertPool()
	pool.AddCert(r.p.ca.cert)
	for host, ok := range map[string]bool{"api.example.test": true, "github.com": false, "example.test.evil.com": false} {
		leaf, err := r.p.ca.leaf(host)
		if err != nil {
			t.Fatal(err)
		}
		cert, _ := x509.ParseCertificate(leaf.Certificate[0])
		_, err = cert.Verify(x509.VerifyOptions{Roots: pool, DNSName: host})
		if (err == nil) != ok {
			t.Errorf("%s: verify err = %v, want ok=%v", host, err, ok)
		}
	}
}

func TestParseCredential(t *testing.T) {
	meta := SealMeta{Name: "x", Kind: credentialKind}
	good := `{"v":1,"secret":"sk-ant-abc","hosts":["API.anthropic.com"],"env":"ANTHROPIC_API_KEY"}`
	c, err := parseCredential(1, meta, []byte(good))
	if err != nil {
		t.Fatal(err)
	}
	if c.Hosts[0] != "api.anthropic.com" || !strings.HasPrefix(c.placeholder, "sk-ant-prfect_placeholder_") {
		t.Fatalf("parsed %+v", c)
	}
	if p := newPlaceholder("abcdef-123"); strings.HasPrefix(p, "abcdef") {
		t.Fatalf("placeholder copied part of an unknown secret: %s", p)
	}
	for name, bad := range map[string]string{
		"not a credential":   "",
		"no hosts":           `{"v":1,"secret":"s","env":"K"}`,
		"scheme in host":     `{"v":1,"secret":"s","hosts":["https://x.com"],"env":"K"}`,
		"path in host":       `{"v":1,"secret":"s","hosts":["x.com/a"],"env":"K"}`,
		"ip host":            `{"v":1,"secret":"s","hosts":["10.0.0.1"],"env":"K"}`,
		"newline":            `{"v":1,"secret":"s\r\nX: y","hosts":["x.com"],"env":"K"}`,
		"bad env":            `{"v":1,"secret":"s","hosts":["x.com"],"env":"A B"}`,
		"no env or header":   `{"v":1,"secret":"s","hosts":["x.com"]}`,
		"header no secret":   `{"v":1,"secret":"s","hosts":["x.com"],"header":"Authorization: Bearer"}`,
		"host header":        `{"v":1,"secret":"s","hosts":["x.com"],"header":"Host: {secret}"}`,
		"base url elsewhere": `{"v":1,"secret":"s","hosts":["x.com"],"env":"K","base_url":"https://y.com/v1","base_url_env":"B"}`,
		"base url http":      `{"v":1,"secret":"s","hosts":["x.com"],"env":"K","base_url":"http://x.com/v1","base_url_env":"B"}`,
	} {
		m := meta
		if name == "not a credential" {
			m.Kind = "file"
			bad = good
		}
		if _, err := parseCredential(1, m, []byte(bad)); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	w := &credential{Hosts: []string{"*.github.com"}}
	if !w.matches("uploads.github.com") || w.matches("github.com") || w.matches("evilgithub.com") {
		t.Error("wildcard matching is wrong")
	}
}

func TestWithDockerArgs(t *testing.T) {
	d := &dockerSetup{envFile: "/tmp/r/docker.env", bundle: "/tmp/r/bundle.pem"}
	add := []string{"--env-file", "/tmp/r/docker.env", "-v", "/tmp/r/bundle.pem:" + containerBundle + ":ro"}
	for _, tc := range []struct {
		in   []string
		want []string
		ok   bool
	}{
		{[]string{"docker", "run", "--rm", "img"}, append(append([]string{"docker", "run"}, add...), "--rm", "img"), true},
		{[]string{"/usr/local/bin/docker", "container", "run", "img"}, append(append([]string{"/usr/local/bin/docker", "container", "run"}, add...), "img"), true},
		{[]string{"podman", "create", "img"}, append(append([]string{"podman", "create"}, add...), "img"), true},
		{[]string{"docker", "compose", "up"}, []string{"docker", "compose", "up"}, false},
		{[]string{"curl", "run"}, []string{"curl", "run"}, false},
	} {
		got, ok := withDockerArgs(tc.in, d)
		if ok != tc.ok || strings.Join(got, " ") != strings.Join(tc.want, " ") {
			t.Errorf("withDockerArgs(%q) = %q, %v", tc.in, got, ok)
		}
	}
}

func TestDockerEnvFileHasNoSecret(t *testing.T) {
	if runtime.GOOS == "linux" {
		if _, err := net.InterfaceByName("docker0"); err != nil {
			t.Skip("no docker0")
		}
	}
	c, err := parseCredential(1, SealMeta{Name: "gh", Kind: credentialKind}, []byte(`{"v":1,"secret":"`+testSecret+`","hosts":["api.github.com"],"env":"GH_TOKEN"}`))
	if err != nil {
		t.Fatal(err)
	}
	s, err := startRunSession([]*credential{c}, time.Now().Add(time.Minute), false, true)
	if err != nil {
		t.Fatal(err)
	}
	defer s.close()
	b, _ := os.ReadFile(s.docker.envFile)
	env := string(b)
	if strings.Contains(env, testSecret) || !strings.Contains(env, "GH_TOKEN="+c.placeholder) {
		t.Fatalf("env file:\n%s", env)
	}
	if !strings.Contains(env, "SSL_CERT_FILE="+containerBundle) || !strings.Contains(env, "@"+map[bool]string{true: "172.", false: "host.docker.internal:"}[runtime.GOOS == "linux"]) {
		t.Fatalf("env file doesn't point the container at the proxy and bundle:\n%s", env)
	}
	if fi, _ := os.Stat(s.docker.envFile); fi.Mode().Perm() != 0o600 {
		t.Fatalf("env file mode %v: it holds the proxy password", fi.Mode().Perm())
	}
	s.close()
	if _, err := os.Stat(s.docker.envFile); !os.IsNotExist(err) {
		t.Fatal("env file left behind")
	}
}

func TestParseCredentialSet(t *testing.T) {
	if ids, err := parseCredentialSet(9, []byte(`{"v":1,"members":[4,7]}`)); err != nil || len(ids) != 2 || ids[1] != 7 {
		t.Fatalf("got %v, %v", ids, err)
	}
	for _, bad := range []string{`{"v":1,"members":[]}`, `{"v":2,"members":[1]}`, `nope`} {
		if _, err := parseCredentialSet(9, []byte(bad)); err == nil {
			t.Errorf("accepted %s", bad)
		}
	}
}

func TestShortDur(t *testing.T) {
	for d, want := range map[time.Duration]string{15 * time.Minute: "15m", time.Hour: "1h", 12 * time.Hour: "12h", 90 * time.Minute: "1h30m", 45 * time.Second: "45s"} {
		if got := shortDur(d); got != want {
			t.Errorf("shortDur(%v) = %q, want %q", d, got, want)
		}
	}
}

func TestParseFor(t *testing.T) {
	for in, want := range map[string]time.Duration{"": 0, "6h": 6 * time.Hour, "90m": 90 * time.Minute, "1h30m": 90 * time.Minute, "2d": 48 * time.Hour, "45s": 45 * time.Second} {
		if got, err := parseFor(in); err != nil || got != want {
			t.Errorf("parseFor(%q) = %v, %v; want %v", in, got, err, want)
		}
	}
	for _, bad := range []string{"6", "soon", "-1h", "0", "0d", "1.5d"} {
		if _, err := parseFor(bad); err == nil {
			t.Errorf("parseFor(%q) accepted", bad)
		}
	}
}

func TestDetachedDocker(t *testing.T) {
	for in, want := range map[string]bool{
		"docker run -d img":                         true,
		"docker run --detach img":                   true,
		"docker run -dit img sh":                    true,
		"docker run -itd --name x img":              true,
		"docker container run -d img":               true,
		"podman run --rm -d img":                    true,
		"docker run -e FOO=1 -v a:b -d img":         true,
		"docker run img":                            false,
		"docker run --rm -it img sh":                false,
		"docker run img ls -d /":                    false, // the container's -d, not docker's
		"docker run --name -d img":                  false, // -d is the container's name
		"docker run --env-file x img sh -c 'cd -d'": false,
		"docker compose up -d":                      false,
		"curl -d x https://a":                       false,
	} {
		if got := detachedDocker(strings.Fields(in)); got != want {
			t.Errorf("detachedDocker(%q) = %v, want %v", in, got, want)
		}
	}
}

func TestPreferOwnReplacesTeamCredentials(t *testing.T) {
	cred := func(name, from, env, header string, hosts ...string) *credential {
		return &credential{name: name, from: from, Env: env, Header: header, Hosts: hosts}
	}
	teamGH := cred("GitHub (team)", "team “infra”", "GH_TOKEN", "", "api.github.com")
	teamAPI := cred("Anthropic (team)", "team “infra”", "", "x-api-key: {secret}", "api.anthropic.com")
	teamOther := cred("Deploy (team)", "team “infra”", "DEPLOY_KEY", "", "deploy.example.com")
	sharedHdr := cred("Wild (shared)", "shared by bob", "", "Authorization: Bearer {secret}", "*.example.com")
	myGH := cred("GitHub (mine)", "", "GH_TOKEN", "", "api.github.com")
	myAPI := cred("Anthropic (mine)", "", "", "X-Api-Key: {secret}", "api.anthropic.com")
	myAuth := cred("Example (mine)", "", "", "authorization: token {secret}", "api.example.com")

	kept, dropped := preferOwn([]*credential{teamGH, teamAPI, teamOther, sharedHdr, myGH, myAPI, myAuth})
	names := func(cs []*credential) (out []string) {
		for _, c := range cs {
			out = append(out, c.name)
		}
		return
	}
	want := []string{"Deploy (team)", "GitHub (mine)", "Anthropic (mine)", "Example (mine)"}
	if got := names(kept); strings.Join(got, "|") != strings.Join(want, "|") {
		t.Fatalf("kept %v, want %v", got, want)
	}
	if len(dropped) != 3 || dropped[0][1] != myGH || dropped[1][1] != myAPI || dropped[2][1] != myAuth {
		t.Fatalf("dropped %v", dropped)
	}
	// Two team credentials, or two of your own, are both kept: only yours outrank a team's.
	if kept, _ := preferOwn([]*credential{teamGH, cred("GitHub 2 (team)", "team “ops”", "GH_TOKEN", "", "api.github.com")}); len(kept) != 2 {
		t.Fatalf("team vs team: kept %d", len(kept))
	}
	if kept, _ := preferOwn([]*credential{myGH, cred("GitHub 2 (mine)", "", "GH_TOKEN", "", "api.github.com")}); len(kept) != 2 {
		t.Fatalf("mine vs mine: kept %d", len(kept))
	}
}

// A credential with a base URL is lent there, not through HTTPS_PROXY: the
// CA can't vouch for its host, and a tool that ignores the base URL is
// tunneled to the real host with its placeholder, and noted.
func TestRunBaseURLCredentialIsNotIntercepted(t *testing.T) {
	r := newRig(t, func(c *credential) { c.BaseURL, c.BaseURLEnv = "https://"+c.Hosts[0]+"/v1", "EXAMPLE_BASE_URL" })
	if r.p.ca.covers("api.example.test") || !slices.Equal(r.p.ca.cert.PermittedDNSDomains, []string{"invalid"}) {
		t.Fatalf("the CA covers %v, want nothing real", r.p.ca.cert.PermittedDNSDomains)
	}
	c := r.client(r.p.nonce)
	// The echo server's own name: only a tunnel gets past it, not a leaf
	// from the run's CA.
	c.Transport.(*http.Transport).TLSClientConfig.ServerName = "example.com"
	_, got, _ := r.get(t, c, "https://api.example.test:"+r.port+"/", map[string]string{"Authorization": "token " + r.cred.placeholder})
	if got["auth"] != "token "+r.cred.placeholder {
		t.Fatalf("through HTTPS_PROXY, upstream got %q: want the placeholder, tunneled", got["auth"])
	}
	if !r.p.warn["bypass:api.example.test:"+r.port] {
		t.Fatal("a tool that ignored $EXAMPLE_BASE_URL wasn't noted")
	}
	base := r.proxy.URL + "/" + r.p.nonce + "/"
	_, got, _ = r.get(t, &http.Client{}, base+"api.example.test:"+r.port+"/v1/models", map[string]string{"Authorization": "token " + r.cred.placeholder})
	if got["auth"] != "token "+testSecret {
		t.Fatalf("by base URL, upstream got %q", got["auth"])
	}
}

func TestRunInterceptKeepsHTTPSProxyForABaseURLCredential(t *testing.T) {
	yes := true
	r := newRig(t, func(c *credential) {
		c.BaseURL, c.BaseURLEnv, c.Intercept = "https://"+c.Hosts[0]+"/v1", "EXAMPLE_BASE_URL", &yes
	})
	_, got, _ := r.get(t, r.client(r.p.nonce), "https://api.example.test:"+r.port+"/", map[string]string{"Authorization": "token " + r.cred.placeholder})
	if got["auth"] != "token "+testSecret {
		t.Fatalf("intercept: true, through HTTPS_PROXY upstream got %q", got["auth"])
	}
}

// With every credential lent by base URL, a run sets up no certificate.
func TestRunSessionWithoutInterceptionHasNoCA(t *testing.T) {
	c, err := parseCredential(1, SealMeta{Name: "openai", Kind: credentialKind}, []byte(`{"v":1,"secret":"sk-x","hosts":["api.openai.com"],"env":"OPENAI_API_KEY","base_url":"https://api.openai.com/v1","base_url_env":"OPENAI_BASE_URL"}`))
	if err != nil {
		t.Fatal(err)
	}
	s, err := startRunSession([]*credential{c}, time.Now().Add(time.Minute), false, false)
	if err != nil {
		t.Fatal(err)
	}
	defer s.close()
	env := strings.Join(s.env, "\n")
	for _, v := range []string{"SSL_CERT_FILE=", "NODE_EXTRA_CA_CERTS=", "REQUESTS_CA_BUNDLE=", "PRFECT_RUN_CA="} {
		if strings.Contains(env, v) {
			t.Errorf("env has %s with nothing intercepted", v)
		}
	}
	if !strings.Contains(env, "OPENAI_BASE_URL=http://127.0.0.1:") || !strings.Contains(env, "/api.openai.com/v1") {
		t.Fatalf("no base URL in env:\n%s", env)
	}
	if _, err := os.Stat(s.dir + "/ca.pem"); !os.IsNotExist(err) {
		t.Fatal("wrote a CA file anyway")
	}
	if got := (&dockerSetup{envFile: "e"}).args(); slices.Contains(got, "-v") {
		t.Fatalf("docker args mount a bundle: %q", got)
	}

	// "intercept": false on a credential with no base URL is allowed too:
	// it's reached only at $PRFECT_RUN_BASE/<host>/….
	if c, err := parseCredential(2, SealMeta{Name: "x", Kind: credentialKind}, []byte(`{"v":1,"secret":"s","hosts":["x.test"],"header":"X: {secret}","intercept":false}`)); err != nil || c.intercepted() {
		t.Fatalf("intercept false: %v, %v", c, err)
	}
}
