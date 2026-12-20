package main

import (
	"context"
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"os/exec"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

// fakeGoogle is oauth2.googleapis.com: it checks a service account's
// assertion against the key's public half, or a user's refresh token.
type fakeGoogle struct {
	srv   *httptest.Server
	key   *rsa.PrivateKey
	calls atomic.Int32
	last  url.Values
}

func newFakeGoogle(t *testing.T) *fakeGoogle {
	key, _ := rsa.GenerateKey(rand.Reader, 2048)
	g := &fakeGoogle{key: key}
	g.srv = httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		g.calls.Add(1)
		r.ParseForm()
		g.last = r.PostForm
		switch r.PostForm.Get("grant_type") {
		case "urn:ietf:params:oauth:grant-type:jwt-bearer":
			parts := strings.Split(r.PostForm.Get("assertion"), ".")
			sig, _ := base64.RawURLEncoding.DecodeString(parts[2])
			sum := sha256.Sum256([]byte(parts[0] + "." + parts[1]))
			if rsa.VerifyPKCS1v15(&key.PublicKey, crypto.SHA256, sum[:], sig) != nil {
				http.Error(w, `{"error":"invalid_grant"}`, 400)
				return
			}
			var claims map[string]any
			b, _ := base64.RawURLEncoding.DecodeString(parts[1])
			json.Unmarshal(b, &claims)
			if claims["iss"] != "deployer@proj.iam.gserviceaccount.com" || claims["aud"] != googleTokenURI {
				http.Error(w, `{"error":"invalid_grant"}`, 400)
				return
			}
			if aud, _ := claims["target_audience"].(string); aud != "" {
				json.NewEncoder(w).Encode(map[string]any{"id_token": "eyJ.id-for-" + aud})
				return
			}
			json.NewEncoder(w).Encode(map[string]any{"access_token": "ya29.sa-" + claims["scope"].(string), "expires_in": 3599, "token_type": "Bearer"})
		case "refresh_token":
			if r.PostForm.Get("refresh_token") != "1//real-refresh" || r.PostForm.Get("client_secret") != "real-client-secret" {
				http.Error(w, `{"error":"invalid_grant"}`, 400)
				return
			}
			json.NewEncoder(w).Encode(map[string]any{"access_token": "ya29.user", "expires_in": 3599})
		}
	}))
	t.Cleanup(g.srv.Close)
	return g
}

func (g *fakeGoogle) transport() http.RoundTripper {
	dial := func(ctx context.Context, network, addr string) (net.Conn, error) {
		return (&net.Dialer{}).DialContext(ctx, "tcp", g.srv.Listener.Addr().String())
	}
	roots := g.srv.Client().Transport.(*http.Transport).TLSClientConfig.RootCAs
	return &http.Transport{DialContext: dial, TLSClientConfig: &tls.Config{RootCAs: roots, ServerName: "example.com"}}
}

func (g *fakeGoogle) saJSON() string {
	der, _ := x509.MarshalPKCS8PrivateKey(g.key)
	key := string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der}))
	b, _ := json.Marshal(map[string]string{"type": "service_account", "project_id": "proj", "private_key_id": "k1", "private_key": key,
		"client_email": "deployer@proj.iam.gserviceaccount.com", "token_uri": googleTokenURI})
	return string(b)
}

const userADC = `{"type":"authorized_user","client_id":"764086051850.apps.googleusercontent.com","client_secret":"real-client-secret","refresh_token":"1//real-refresh","quota_project_id":"qp"}`

func googleCred(t *testing.T, secret string) *credential {
	t.Helper()
	body, _ := json.Marshal(map[string]any{"v": 1, "sign": "google", "secret": secret, "hosts": []string{"oauth2.googleapis.com"}})
	c, err := parseCredential(4, SealMeta{Name: "google", Kind: credentialKind}, body)
	if err != nil {
		t.Fatal(err)
	}
	return c
}

func gceGet(t *testing.T, base, host, path string, flavor bool) (int, string) {
	t.Helper()
	req, _ := http.NewRequest("GET", base+path, nil)
	req.Host = host
	if flavor {
		req.Header.Set("Metadata-Flavor", "Google")
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(resp.Body)
	return resp.StatusCode, string(b)
}

func TestGCEMetadataServiceAccount(t *testing.T) {
	g := newFakeGoogle(t)
	c := googleCred(t, g.saJSON())
	p, _ := newCredProxy([]*credential{c}, time.Time{})
	p.upstream = g.transport()
	ps := httptest.NewServer(p)
	defer ps.Close()
	_, port, _ := net.SplitHostPort(ps.Listener.Addr().String())
	host := p.nonce + ".gce.localhost:" + port
	tokenPath := "/computeMetadata/v1/instance/service-accounts/default/token?scopes=s1,s2"

	if code, body := gceGet(t, ps.URL, host, tokenPath, true); code != 200 || !strings.Contains(body, `"access_token":"ya29.sa-s1 s2"`) {
		t.Fatalf("token: %d %s", code, body)
	}
	gceGet(t, ps.URL, host, tokenPath, true)
	if g.calls.Load() != 1 {
		t.Fatalf("Google was asked %d times: the token should be kept", g.calls.Load())
	}
	// The path form, for containers.
	if code, body := gceGet(t, ps.URL+"/"+p.nonce+"/gce", ps.Listener.Addr().String(), "/computeMetadata/v1/project/project-id", true); code != 200 || body != "proj" {
		t.Fatalf("project by path: %d %s", code, body)
	}
	if code, body := gceGet(t, ps.URL, host, "/computeMetadata/v1/instance/service-accounts/default/identity?audience=https://run.example", true); code != 200 || body != "eyJ.id-for-https://run.example" {
		t.Fatalf("identity: %d %s", code, body)
	}
	if code, body := gceGet(t, ps.URL, host, "/computeMetadata/v1/instance/service-accounts/default/?recursive=true", true); code != 200 || !strings.Contains(body, "deployer@proj") {
		t.Fatalf("account: %d %s", code, body)
	}
	if code, _ := gceGet(t, ps.URL, host, tokenPath, false); code != http.StatusForbidden {
		t.Fatalf("without Metadata-Flavor: %d", code)
	}
	if code, _ := gceGet(t, ps.URL, "wrongpass.gce.localhost:"+port, tokenPath, true); code != http.StatusNotFound {
		t.Fatalf("wrong password: %d", code)
	}
	if code, _ := gceGet(t, ps.URL, host, "/", false); code != 200 {
		t.Fatalf("ping: %d", code)
	}
}

func TestGCEMetadataUserLogin(t *testing.T) {
	g := newFakeGoogle(t)
	c := googleCred(t, userADC)
	if c.project() != "qp" {
		t.Fatalf("project %q, want the quota project", c.project())
	}
	p, _ := newCredProxy([]*credential{c}, time.Time{})
	p.upstream = g.transport()
	ps := httptest.NewServer(p)
	defer ps.Close()
	_, port, _ := net.SplitHostPort(ps.Listener.Addr().String())
	if code, body := gceGet(t, ps.URL, p.nonce+".gce.localhost:"+port, "/computeMetadata/v1/instance/service-accounts/default/token", true); code != 200 || !strings.Contains(body, "ya29.user") {
		t.Fatalf("token: %d %s", code, body)
	}
	if code, _ := gceGet(t, ps.URL, p.nonce+".gce.localhost:"+port, "/computeMetadata/v1/instance/service-accounts/default/identity?audience=x", true); code != http.StatusBadGateway {
		t.Fatalf("a user login can't make ID tokens for an audience: %d", code)
	}
}

func TestGoogleCredentialChecks(t *testing.T) {
	for name, secret := range map[string]string{
		"not JSON":      "ya29.x",
		"unknown type":  `{"type":"external_account"}`,
		"no key":        `{"type":"service_account","client_email":"a@b"}`,
	} {
		body, _ := json.Marshal(map[string]any{"v": 1, "sign": "google", "secret": secret, "hosts": []string{"oauth2.googleapis.com"}})
		if _, err := parseCredential(1, SealMeta{Name: "g", Kind: credentialKind}, body); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	g := newFakeGoogle(t)
	body, _ := json.Marshal(map[string]any{"v": 1, "sign": "google", "secret": strings.Replace(g.saJSON(), googleTokenURI, "https://evil.test/token", 1), "hosts": []string{"oauth2.googleapis.com"}})
	if _, err := parseCredential(1, SealMeta{Name: "g", Kind: credentialKind}, body); err == nil {
		t.Error("a service account whose token_uri is off the credential's hosts was accepted")
	}
}

func TestBrokerGCEAsksForThePane(t *testing.T) {
	g := newFakeGoogle(t)
	r := newBrokerRig(t, func(port string) []catalogEntry {
		return []catalogEntry{{ID: 4, Name: "Google", Hosts: []string{"oauth2.googleapis.com"}, Sign: "google", Project: "proj"}}
	})
	r.tab.secret = userADC
	r.b.proxy.upstream = g.transport()
	r.b.sock, r.b.bundle, r.b.caFile = "/s", "/b", t.TempDir()+"/ca.pem"
	env := strings.Join(r.b.env("block:01a2", false), "\n")
	_, port, _ := net.SplitHostPort(r.b.addr)
	host := r.b.pass + ".rex-01a2.gce.localhost:" + port
	if !strings.Contains(env, "GCE_METADATA_HOST="+host) || !strings.Contains(env, "GOOGLE_CLOUD_PROJECT=proj") {
		t.Fatalf("env:\n%s", env)
	}
	if code, body := gceGet(t, "http://"+r.b.addr, host, "/computeMetadata/v1/project/project-id", true); code != 200 || body != "proj" || r.tab.asks.Load() != 0 {
		t.Fatalf("the project shouldn't need a lease: %d %s, asked %d", code, body, r.tab.asks.Load())
	}
	if code, body := gceGet(t, "http://"+r.b.addr, host, "/computeMetadata/v1/instance/service-accounts/default/token", true); code != 200 || !strings.Contains(body, "ya29.user") {
		t.Fatalf("token: %d %s", code, body)
	}
	if r.tab.last.Requester != "rex-01a2" {
		t.Fatalf("asked for %q, want the pane", r.tab.last.Requester)
	}
}

// TestGCEWithGoogleAuth: Python's google-auth finds prfect as its metadata
// server and gets the token, with no key file anywhere.
func TestGCEWithGoogleAuth(t *testing.T) {
	if os.Getenv("PRFECT_TOOLS_TEST") == "" {
		t.Skip("set PRFECT_TOOLS_TEST=1 (fetches google-auth with uv)")
	}
	g := newFakeGoogle(t)
	c := googleCred(t, g.saJSON())
	s, err := startRunSession([]*credential{c}, time.Time{}, false, false)
	if err != nil {
		t.Fatal(err)
	}
	defer s.close()
	s.proxy.upstream = g.transport()
	py := `
import google.auth, google.auth.transport.requests as tr
creds, project = google.auth.default(scopes=["https://www.googleapis.com/auth/devstorage.read_only"])
creds.refresh(tr.Request())
print(type(creds).__module__, project, creds.token, creds.service_account_email)
`
	cmd := exec.Command("uv", "run", "-q", "--no-project", "--with", "google-auth", "--with", "requests", "python", "-c", py)
	cmd.Env = mergeEnv(os.Environ(), s.env)
	out, err := cmd.CombinedOutput()
	t.Logf("%s", out)
	if err != nil || !strings.Contains(string(out), "google.auth.compute_engine.credentials proj ya29.sa-https://www.googleapis.com/auth/devstorage.read_only deployer@proj") {
		t.Fatalf("google-auth: %v", err)
	}

	// Node's google-auth-library drops a path in GCE_METADATA_HOST, which
	// is why the password goes in a *.localhost name.
	if _, err := exec.LookPath("npm"); err != nil {
		t.Log("npm: not installed, Node skipped")
		return
	}
	dir := t.TempDir()
	if out, err := exec.Command("npm", "install", "--prefix", dir, "--silent", "google-auth-library").CombinedOutput(); err != nil {
		t.Fatalf("npm: %v\n%s", err, out)
	}
	js := `const {GoogleAuth} = require("google-auth-library");
const a = new GoogleAuth({scopes: ["https://www.googleapis.com/auth/cloud-platform"]});
(async () => { const c = await a.getClient(); const t = await c.getAccessToken(); console.log(c.constructor.name, await a.getProjectId(), t.token); })().catch(e => { console.error(e); process.exit(1) });`
	node := exec.Command("node", "-e", js)
	node.Dir = dir
	node.Env = mergeEnv(os.Environ(), append(s.env, "NODE_PATH="+dir+"/node_modules"))
	out, err = node.CombinedOutput()
	t.Logf("node: %s", out)
	if err != nil || !strings.Contains(string(out), "Compute proj ya29.sa-https://www.googleapis.com/auth/cloud-platform") {
		t.Fatalf("google-auth-library: %v", err)
	}
}
