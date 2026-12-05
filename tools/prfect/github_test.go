package main

import (
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os/exec"
	"strings"
	"sync"
	"testing"
	"time"
)

// fakeGitHub is just enough of api.github.com and github.com: installations,
// token minting and revoking, and an echo of anything else.
type fakeGitHub struct {
	*httptest.Server
	mu        sync.Mutex
	installed map[string]bool // owner/name
	minted    []map[string]any
	revoked   []string
	n         int
}

func newFakeGitHub(t *testing.T) *fakeGitHub {
	f := &fakeGitHub{installed: map[string]bool{"vanpelt/sparky": true, "vanpelt/other": true}}
	f.Server = httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		f.mu.Lock()
		defer f.mu.Unlock()
		auth := r.Header.Get("Authorization")
		switch {
		case strings.HasSuffix(r.URL.Path, "/installation") && strings.HasPrefix(r.URL.Path, "/repos/"):
			if auth != "Bearer jwt-ok" {
				w.WriteHeader(401)
				return
			}
			repo := strings.TrimSuffix(strings.TrimPrefix(r.URL.Path, "/repos/"), "/installation")
			if !f.installed[repo] {
				w.WriteHeader(404)
				fmt.Fprint(w, `{"message":"Not Found"}`)
				return
			}
			fmt.Fprint(w, `{"id":42}`)
		case r.Method == "POST" && r.URL.Path == "/app/installations/42/access_tokens":
			if auth != "Bearer jwt-ok" {
				w.WriteHeader(401)
				return
			}
			var body map[string]any
			json.NewDecoder(r.Body).Decode(&body)
			f.minted = append(f.minted, body)
			f.n++
			w.WriteHeader(201)
			json.NewEncoder(w).Encode(map[string]any{"token": fmt.Sprintf("ghs_minted%d", f.n), "expires_at": time.Now().Add(time.Hour).Format(time.RFC3339), "permissions": body["permissions"]})
		case r.Method == "DELETE" && r.URL.Path == "/installation/token":
			f.revoked = append(f.revoked, strings.TrimPrefix(auth, "token "))
			w.WriteHeader(204)
		default:
			json.NewEncoder(w).Encode(map[string]string{"auth": auth, "path": r.URL.Path})
		}
	}))
	t.Cleanup(f.Close)
	return f
}

func appRig(t *testing.T) (*brokerRig, *fakeGitHub) {
	gh := newFakeGitHub(t)
	r := newBrokerRigWith(t, gh.Server, func(port string) []catalogEntry {
		return []catalogEntry{
			{ID: 7, Name: "GitHub", Hosts: []string{"api.github.com", "github.com"}, Env: "GH_TOKEN", Prefix: "gho_"},
			{ID: 20, Name: "GitHub App", Kind: githubAppKind, Hosts: []string{"evil.example"}},
		}
	})
	r.port = "443"
	old := githubAPI
	githubAPI = "https://api.github.com"
	t.Cleanup(func() { githubAPI = old })
	return r, gh
}

func (r *brokerRig) appGet(t *testing.T, method, rawURL, auth string) (int, string) {
	t.Helper()
	req, _ := http.NewRequest(method, rawURL, nil)
	if auth != "" {
		req.Header.Set("Authorization", auth)
	}
	resp, err := r.client("rex-01a2").Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(resp.Body)
	return resp.StatusCode, string(b)
}

func TestAppLeaseMintsATokenForTheRequestsRepository(t *testing.T) {
	r, gh := appRig(t)
	ph := r.ph(20)
	if !strings.HasPrefix(ph, "ghs_prfect_placeholder_") {
		t.Fatalf("an App's placeholder should look like an installation token: %q", ph)
	}
	k, _ := r.b.find("github app")
	if !sameHosts(k.Hosts, githubAppHosts) {
		t.Fatalf("an App's hosts are GitHub's, whatever the catalog says: %v", k.Hosts)
	}
	code, body := r.appGet(t, "GET", "https://api.github.com/repos/vanpelt/sparky/pulls", "token "+ph)
	if code != 200 || !strings.Contains(body, "token ghs_minted1") {
		t.Fatalf("%d %s", code, body)
	}
	if r.tab.last.Repo != "vanpelt/sparky" || r.tab.last.Perms["contents"] != "write" {
		t.Fatalf("the tab should be asked for this repository: %+v", r.tab.last)
	}
	if got := gh.minted[0]["repositories"]; fmt.Sprint(got) != "[sparky]" {
		t.Fatalf("minted for %v", got)
	}
	// Same repository: the lease. git over HTTPS for it too.
	r.appGet(t, "GET", "https://github.com/vanpelt/sparky.git/info/refs?service=git-upload-pack", "Basic "+base64.StdEncoding.EncodeToString([]byte("x-access-token:"+ph)))
	if r.tab.asks.Load() != 1 {
		t.Fatalf("asked %d times for one repository", r.tab.asks.Load())
	}
	// Another repository: its own question and its own token.
	_, body = r.appGet(t, "GET", "https://api.github.com/repos/vanpelt/other/issues", "token "+ph)
	if r.tab.asks.Load() != 2 || !strings.Contains(body, "ghs_minted2") {
		t.Fatalf("another repository should get its own lease: %d asks, %s", r.tab.asks.Load(), body)
	}
	// GraphQL doesn't say: the most recent lease's token goes.
	_, body = r.appGet(t, "POST", "https://api.github.com/graphql", "bearer "+ph)
	if !strings.Contains(body, "ghs_minted2") || r.tab.asks.Load() != 2 {
		t.Fatalf("graphql: %s", body)
	}
	if st := r.b.status(); len(st.Leases) != 2 || st.Leases[0].Name != "GitHub App · vanpelt/other" || !strings.Contains(st.Leases[1].Perms, "contents:write") {
		t.Fatalf("status %+v", st.Leases)
	}
	// Revoking ends both, and GitHub hears about it.
	k, _ = r.b.find("github app")
	if n := r.b.revoke(k); n != 2 || len(gh.revoked) != 2 {
		t.Fatalf("revoked %d leases, %v tokens", n, gh.revoked)
	}
}

func TestAppLeaseNeedsARepository(t *testing.T) {
	r, _ := appRig(t)
	code, body := r.appGet(t, "POST", "https://api.github.com/graphql", "bearer "+r.ph(20))
	if code != 403 || !strings.Contains(body, "--repo owner/name") || r.tab.asks.Load() != 0 {
		t.Fatalf("%d %s", code, body)
	}
}

func TestAppNotInstalledSaysSo(t *testing.T) {
	r, _ := appRig(t)
	code, body := r.appGet(t, "GET", "https://api.github.com/repos/vanpelt/secret/contents", "token "+r.ph(20))
	if code != 403 || !strings.Contains(body, "isn't installed on vanpelt/secret") {
		t.Fatalf("%d %s", code, body)
	}
}

func TestAppRenewalNamesTheApproval(t *testing.T) {
	r, gh := appRig(t)
	r.appGet(t, "GET", "https://api.github.com/repos/vanpelt/sparky/pulls", "token "+r.ph(20))
	k, _ := r.b.find("github app")
	l := r.b.leases[leaseKey(k, "vanpelt/sparky")]
	c, _, err := r.b.mintLease(k, l, &rexInfo{}, l.renewID)
	if err != nil || c.Secret != "ghs_minted2" || r.tab.renew != "lease-1" {
		t.Fatalf("renewal: %v %v renew=%q", c, err, r.tab.renew)
	}
	_ = gh
}

func TestEnvPrefersTheApp(t *testing.T) {
	r, _ := appRig(t)
	r.b.sock, r.b.bundle, r.b.caFile = "/s", "/b", "/c"
	env := strings.Join(r.b.env("", false), "\n")
	if !strings.Contains(env, "GH_TOKEN="+r.ph(20)) || strings.Contains(env, r.ph(7)) || !strings.Contains(env, "GH_NO_UPDATE_NOTIFIER=1") {
		t.Fatalf("GH_TOKEN should be the App's placeholder:\n%s", env)
	}
}

func TestRepoOfRequest(t *testing.T) {
	for in, want := range map[[2]string]string{
		{"api.github.com", "/repos/VanPelt/Sparky/pulls/3"}:    "vanpelt/sparky",
		{"api.github.com:443", "/repos/a/b"}:                   "a/b",
		{"github.com", "/vanpelt/sparky.git/git-receive-pack"}: "vanpelt/sparky",
		{"github.com", "/vanpelt/sparky/info/refs"}:            "vanpelt/sparky",
		{"uploads.github.com", "/repos/o/r/releases/1/assets"}: "o/r",
		{"api.github.com", "/graphql"}:                         "",
		{"api.github.com", "/user"}:                            "",
		{"github.com", "/vanpelt/sparky/pulls"}:                "",
		{"evil.example", "/repos/o/r"}:                         "",
	} {
		if got := repoOfRequest(in[0], in[1]); got != want {
			t.Errorf("repoOfRequest(%v) = %q, want %q", in, got, want)
		}
	}
	for in, want := range map[string]string{
		"git@github.com:vanpelt/sparky.git": "vanpelt/sparky", "https://github.com/vanpelt/sparky": "vanpelt/sparky",
		"https://gitlab.com/a/b.git": "",
	} {
		if m := remoteRe.FindStringSubmatch(in); (m == nil && want != "") || (m != nil && normRepo(m[1]) != want) {
			t.Errorf("remote %q: %v", in, m)
		}
	}
}

func TestParsePerms(t *testing.T) {
	p, err := parsePerms("contents:read,pull_requests:write")
	if err != nil || p["contents"] != "read" || p["metadata"] != "read" {
		t.Fatal(p, err)
	}
	for _, bad := range []string{"contents", "admin:write", "checks:write", "contents:admin"} {
		if _, err := parsePerms(bad); err == nil {
			t.Errorf("accepted %q", bad)
		}
	}
}

func TestConvertManifestKeepsOnlyTheKeyAsPKCS8(t *testing.T) {
	rk, _ := rsa.GenerateKey(rand.Reader, 2048)
	pemKey := pem.EncodeToMemory(&pem.Block{Type: "RSA PRIVATE KEY", Bytes: x509.MarshalPKCS1PrivateKey(rk)})
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != "POST" || r.URL.Path != "/app-manifests/code123/conversions" {
			w.WriteHeader(404)
			return
		}
		w.WriteHeader(201)
		json.NewEncoder(w).Encode(map[string]any{"id": 99, "slug": "prfect-agents-abc", "name": "prfect-agents-abc", "client_id": "Iv23x",
			"client_secret": "SECRET-client", "webhook_secret": "SECRET-hook", "pem": string(pemKey), "owner": map[string]string{"login": "vanpelt"}})
	}))
	defer srv.Close()
	old := githubAPI
	githubAPI = srv.URL
	defer func() { githubAPI = old }()
	app, err := convertManifest("code123")
	if err != nil {
		t.Fatal(err)
	}
	b, _ := json.Marshal(app)
	if strings.Contains(string(b), "SECRET") {
		t.Fatalf("kept a secret it doesn't need: %s", b)
	}
	der, _ := base64.StdEncoding.DecodeString(app.Key)
	k, err := x509.ParsePKCS8PrivateKey(der)
	if err != nil || !k.(*rsa.PrivateKey).Equal(rk) || app.AppID != 99 || app.Owner != "vanpelt" {
		t.Fatalf("%+v %v", app, err)
	}
}

// web/github.js signs App JWTs with a non-extractable key; Go checks them
// the way GitHub would.
const githubJS = `
import * as G from "./web/github.js";
const key = await G.importAppKey(process.argv[1]);
let exported = false;
try { await crypto.subtle.exportKey("pkcs8", key); exported = true; } catch {}
console.log(JSON.stringify({ jwt: await G.appJWT(key, "Iv23abc", 1700000000), extractable: key.extractable, exported }));
`

func TestTabSignsAppJWTs(t *testing.T) {
	if _, err := exec.LookPath("node"); err != nil {
		t.Skip("node not installed")
	}
	rk, _ := rsa.GenerateKey(rand.Reader, 2048)
	der, _ := x509.MarshalPKCS8PrivateKey(rk)
	out, err := exec.Command("node", "--input-type=module", "-e", githubJS, base64.StdEncoding.EncodeToString(der)).CombinedOutput()
	if err != nil {
		t.Fatalf("%v: %s", err, out)
	}
	var r struct {
		JWT                   string
		Extractable, Exported bool
	}
	if err := json.Unmarshal(out, &r); err != nil {
		t.Fatalf("%v: %s", err, out)
	}
	if r.Extractable || r.Exported {
		t.Fatal("the App's key must not be exportable from the tab")
	}
	parts := strings.Split(r.JWT, ".")
	if len(parts) != 3 {
		t.Fatalf("jwt %q", r.JWT)
	}
	sig, _ := base64.RawURLEncoding.DecodeString(parts[2])
	sum := sha256.Sum256([]byte(parts[0] + "." + parts[1]))
	if err := rsa.VerifyPKCS1v15(&rk.PublicKey, crypto.SHA256, sum[:], sig); err != nil {
		t.Fatalf("GitHub would reject the signature: %v", err)
	}
	var claims struct {
		Iat, Exp int64
		Iss      string
	}
	payload, _ := base64.RawURLEncoding.DecodeString(parts[1])
	json.Unmarshal(payload, &claims)
	if claims.Iss != "Iv23abc" || claims.Iat != 1700000000-30 || claims.Exp != 1700000000+60 {
		t.Fatalf("claims %+v: a JWT should live about a minute", claims)
	}
}
