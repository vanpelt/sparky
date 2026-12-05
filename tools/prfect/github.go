package main

// GitHub Apps: tokens scoped to one repository, minted per lease.
//
// A user token (gh auth's gho_…, a classic PAT) can't be narrowed: GitHub has
// no API to mint a smaller token from it. A GitHub App can: with its private
// key, POST /app/installations/{id}/access_tokens returns a ghs_… token for
// the repositories and permissions you name, which expires within an hour.
//
//	prfect github-app create      makes the App from a manifest (one click on
//	                              GitHub), and seals its private key into the
//	                              vault from here, without keeping it
//
// In a Rex session the App is one more catalog entry (broker.go). A lease is
// for one repository, which the broker reads from the request's path
// (/repos/owner/name/…, owner/name.git) or from the pane's git remote. The
// tab holds the private key as a non-extractable WebCrypto key and signs a
// 60-second App JWT for each lease it approves; the broker trades it for the
// scoped token and drops it. The key never leaves the tab, and the tab's
// CSP still lets it talk to nothing but the prfect server.

import (
	"bytes"
	"context"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"html/template"
	"io"
	"log"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"regexp"
	"sort"
	"strings"
	"time"

	"github.com/spf13/cobra"
)

const (
	githubAppKind = "github-app"
	githubAppType = "application/vnd.prfect.github-app+json"
)

var (
	githubAPI = "https://api.github.com" // tests point these elsewhere
	githubWeb = "https://github.com"
)

func init() {
	// A pane that once used a broker (prfect rex env) and outlived it keeps
	// SSL_CERT_FILE pointing at the broker's deleted CA bundle, and Go would
	// then trust nothing. A bundle that's gone can only hurt: drop it.
	for _, v := range []string{"SSL_CERT_FILE", "SSL_CERT_DIR"} {
		if f := os.Getenv(v); f != "" {
			if _, err := os.Stat(f); err != nil {
				os.Unsetenv(v)
			}
		}
	}
	// The end-to-end test's stand-in for GitHub (e2e.mjs). Only a test sets it.
	if v := os.Getenv("PRFECT_TEST_GITHUB_API"); v != "" {
		githubAPI = v
	}
}

// githubApp is the sealed content of a github-app item.
type githubApp struct {
	V        int    `json:"v"`
	AppID    int64  `json:"app_id"`
	ClientID string `json:"client_id"`
	Slug     string `json:"slug"`
	Name     string `json:"name"`
	Owner    string `json:"owner"`
	HTMLURL  string `json:"html_url"`
	Key      string `json:"key"` // PKCS #8 DER, base64: what WebCrypto imports
}

// The App's permissions: what any lease can ask for, at most. A lease asks
// for leasePerms unless the agent names others.
var (
	appPerms = map[string]string{
		"contents": "write", "pull_requests": "write", "issues": "write", "workflows": "write",
		"actions": "read", "checks": "read", "statuses": "read", "metadata": "read",
	}
	leasePerms = map[string]string{"contents": "write", "pull_requests": "write", "issues": "write", "metadata": "read"}
)

// githubAppHosts are where an App's token goes: the API, git over HTTPS,
// and release uploads.
var githubAppHosts = []string{"api.github.com", "github.com", "uploads.github.com"}

// ---- prfect github-app create: the manifest flow ----

var manifestPage = template.Must(template.New("m").Parse(`<!doctype html>
<meta charset="utf-8"><title>prfect: create a GitHub App</title>
<style>body{font:15px system-ui;margin:12vh auto;max-width:34em;color:#161b22}code{background:#eef1f5;padding:1px 4px;border-radius:4px}button{font:inherit;padding:8px 16px;border-radius:8px;border:0;background:#2d5bd7;color:#fff}</style>
<h2>Create “{{.Name}}” on GitHub</h2>
<p>GitHub will show you the App's permissions and ask you to confirm. Its private key comes straight back to <code>prfect</code> in your terminal, which seals it into your vault and keeps no copy.</p>
<form method="post" action="{{.Action}}"><input type="hidden" name="manifest" value="{{.Manifest}}"><button>Continue to GitHub</button></form>
`))

var donePage = template.Must(template.New("d").Parse(`<!doctype html>
<meta charset="utf-8"><title>prfect: GitHub App created</title>
<style>body{font:15px system-ui;margin:12vh auto;max-width:34em;color:#161b22}a{color:#2d5bd7}</style>
<h2>{{if .Err}}Something went wrong{{else}}Sealed “{{.Name}}” as #{{.ID}}{{end}}</h2>
{{if .Err}}<p>{{.Err}}</p>{{if .Code}}<p>GitHub made the App already. To finish it within the hour, run:<br><code>prfect github-app create --code {{.Code}}</code></p>{{end}}{{else}}<p>The private key is in your vault, sealed; this machine kept no copy. Last step: <a href="{{.Install}}">install the App</a> on the repositories agents may work on.</p>{{end}}
`))

func githubAppCommand() *cobra.Command {
	c := &cobra.Command{
		Use:     "github-app",
		Short:   "GitHub Apps: tokens scoped to one repository, for agents",
		GroupID: "vault",
	}
	c.AddCommand(githubAppCreateCommand(), githubAppImportCommand())
	return c
}

func githubAppImportCommand() *cobra.Command {
	c := &cobra.Command{
		Use:   "import --app-id <id> --key <file.pem>",
		Short: "Seal an existing GitHub App's private key into your vault",
		Long: `Seal a GitHub App you already have into your vault: its id, and the private
key file GitHub let you download. Delete the file afterwards; the vault's
copy is the one prfect uses.`,
		Args: cobra.NoArgs,
	}
	server := serverFlag(c)
	appID := c.Flags().Int64("app-id", 0, "the App's id (its settings page shows it)")
	keyFile := c.Flags().String("key", "", "the App's private key (.pem)")
	clientID := c.Flags().String("client-id", "", "the App's client id (optional)")
	name := c.Flags().String("name", "", "the App's name (default: app <id>)")
	slug := c.Flags().String("slug", "", "the App's slug, from github.com/apps/<slug> (for the install link)")
	owner := c.Flags().String("owner", "", "the account or organization that owns it")
	c.Run = func(*cobra.Command, []string) {
		if *appID == 0 || *keyFile == "" {
			log.Fatal("give --app-id and --key")
		}
		p, err := os.ReadFile(*keyFile)
		if err != nil {
			log.Fatal(err)
		}
		key, err := pkcs8FromPEM(string(p))
		clear(p)
		if err != nil {
			log.Fatal(err)
		}
		if *name == "" {
			*name = fmt.Sprintf("app %d", *appID)
		}
		app := &githubApp{V: 1, AppID: *appID, ClientID: *clientID, Slug: *slug, Name: *name, Owner: *owner, Key: base64.StdEncoding.EncodeToString(key)}
		clear(key)
		content, _ := json.Marshal(app)
		defer clear(content)
		sl := newSealer(strings.TrimRight(*server, "/"), "", "", "")
		id, _, err := sl.put(SealMeta{Name: app.Name, Type: githubAppType, Kind: githubAppKind, Size: len(content), Source: "import"},
			ItemLabel{Title: "GitHub App · " + app.Name, Kind: githubAppKind}, content)
		if err != nil {
			log.Fatal(err)
		}
		okf("sealed the GitHub App %s as #%d; you can delete %s now", boldStyle.Render(app.Name), id, *keyFile)
	}
	return c
}

func githubAppCreateCommand() *cobra.Command {
	c := &cobra.Command{
		Use:   "create",
		Short: "Create a private GitHub App and seal its key into your vault",
		Long: `Create a private GitHub App from a manifest, in one click on GitHub, and
seal its private key straight into your vault.

GitHub hands the new App's key to this command (over a redirect to
127.0.0.1). It's sealed to your account's public key, uploaded, and dropped:
this machine can't read it back, and the client secret and webhook secret
are never kept at all.

Then install the App on the repositories agents may use. In a Rex session
(prfect rex up), the App shows up as a credential: each lease gets a token
for one repository, with the permissions you approve, that GitHub expires
within an hour (the broker renews it while the lease lasts).`,
		Args: cobra.NoArgs,
	}
	server := serverFlag(c)
	name := c.Flags().String("name", "", "the App's name, unique on GitHub (default: prfect-agents-<random>)")
	org := c.Flags().String("org", "", "create it for this organization instead of your account")
	browser := c.Flags().Bool("browser", true, "open the browser")
	code := c.Flags().String("code", "", "finish an App GitHub already created: the code from its redirect (valid for an hour)")
	c.Run = func(*cobra.Command, []string) {
		sl := newSealer(strings.TrimRight(*server, "/"), "", "", "")
		if *name == "" {
			*name = "prfect-agents-" + randHex(3)
		}
		seal := func(a *githubApp) (int64, error) {
			content, _ := json.Marshal(a)
			defer clear(content)
			id, _, err := sl.put(
				SealMeta{Name: a.Name, Type: githubAppType, Kind: githubAppKind, Size: len(content), Source: "github.com"},
				ItemLabel{Title: "GitHub App · " + a.Name, Kind: githubAppKind}, content)
			return id, err
		}
		if *code != "" {
			app, err := convertManifest(*code)
			if err == nil {
				_, err = seal(app)
				app.Key = ""
			}
			if err != nil {
				log.Fatal(err)
			}
			okf("sealed the GitHub App %s (app id %d, owner %s) into your vault; this machine kept no copy of its key", boldStyle.Render(app.Name), app.AppID, app.Owner)
			notef("  Next: install it on the repositories agents may use: %s", cmdStyle.Render(githubWeb+"/apps/"+app.Slug+"/installations/new"))
			return
		}
		app, err := createGithubApp(*name, *org, *browser, seal)
		if err != nil {
			log.Fatal(err)
		}
		okf("sealed the GitHub App %s (app id %d, owner %s) into your vault; this machine kept no copy of its key", boldStyle.Render(app.Name), app.AppID, app.Owner)
		notef("  Next: install it on the repositories agents may use: %s", cmdStyle.Render(githubWeb+"/apps/"+app.Slug+"/installations/new"))
	}
	return c
}

// createGithubApp runs the manifest flow: a local page posts the manifest
// to GitHub, GitHub redirects back with a code, and the code converts into
// the App and its key, which seal gets (with the key) and nothing keeps.
func createGithubApp(name, org string, openBrowser bool, seal func(*githubApp) (int64, error)) (*githubApp, error) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return nil, err
	}
	defer ln.Close()
	base := "http://" + ln.Addr().String()
	state := randHex(16)
	manifest, _ := json.Marshal(map[string]any{
		"name": name, "url": "https://prfect.cvp.sh", "public": false,
		"description":         "Short-lived, single-repository tokens for coding agents, minted by prfect. The private key lives sealed in a prfect vault.",
		"redirect_url":        base + "/callback",
		"hook_attributes":     map[string]any{"url": "https://prfect.cvp.sh/no-webhooks", "active": false},
		"default_permissions": appPerms,
		"default_events":      []string{},
	})
	action := githubWeb + "/settings/apps/new?state=" + state
	if org != "" {
		action = githubWeb + "/organizations/" + url.PathEscape(org) + "/settings/apps/new?state=" + state
	}

	type result struct {
		app *githubApp
		err error
	}
	done := make(chan result, 1)
	mux := http.NewServeMux()
	mux.HandleFunc("GET /{$}", func(w http.ResponseWriter, r *http.Request) {
		manifestPage.Execute(w, map[string]string{"Name": name, "Action": action, "Manifest": string(manifest)})
	})
	mux.HandleFunc("GET /callback", func(w http.ResponseWriter, r *http.Request) {
		q := r.URL.Query()
		page := map[string]any{"Name": name}
		if q.Get("state") != state || q.Get("code") == "" {
			page["Err"] = "This answer didn't come from the request prfect made (the state doesn't match)."
			donePage.Execute(w, page)
			return
		}
		app, err := convertManifest(q.Get("code"))
		var id int64
		if err == nil {
			id, err = seal(app)
			app.Key = "" // the only copy this process had
		}
		if err != nil {
			page["Err"], page["Code"] = err.Error(), q.Get("code")
		} else {
			page["ID"], page["Install"] = id, githubWeb+"/apps/"+app.Slug+"/installations/new"
		}
		donePage.Execute(w, page)
		done <- result{app, err}
	})
	srv := &http.Server{Handler: mux, ReadHeaderTimeout: 10 * time.Second}
	go srv.Serve(ln)
	defer srv.Shutdown(context.Background())

	notef("Open %s to create the App on GitHub (one click there).", cmdStyle.Render(base+"/"))
	if openBrowser {
		launchBrowser(base + "/")
	}
	select {
	case r := <-done:
		return r.app, r.err
	case <-time.After(15 * time.Minute):
		return nil, errors.New("no answer from GitHub within 15 minutes")
	}
}

// convertManifest trades the manifest flow's code for the App. GitHub
// returns its private key once, here; the client and webhook secrets in the
// same answer are dropped.
func convertManifest(code string) (*githubApp, error) {
	req, _ := http.NewRequest("POST", githubAPI+"/app-manifests/"+url.PathEscape(code)+"/conversions", nil)
	req.Header.Set("Accept", "application/vnd.github+json")
	resp, err := directClient.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	defer clear(body)
	if resp.StatusCode != http.StatusCreated && resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("GitHub didn't convert the manifest (%s): %s", resp.Status, githubMessage(body))
	}
	var got struct {
		ID       int64  `json:"id"`
		Slug     string `json:"slug"`
		Name     string `json:"name"`
		ClientID string `json:"client_id"`
		HTMLURL  string `json:"html_url"`
		PEM      string `json:"pem"`
		Owner    struct {
			Login string `json:"login"`
		} `json:"owner"`
	}
	if err := json.Unmarshal(body, &got); err != nil {
		return nil, err
	}
	key, err := pkcs8FromPEM(got.PEM)
	if err != nil {
		return nil, err
	}
	return &githubApp{V: 1, AppID: got.ID, ClientID: got.ClientID, Slug: got.Slug, Name: got.Name, Owner: got.Owner.Login, HTMLURL: got.HTMLURL,
		Key: base64.StdEncoding.EncodeToString(key)}, nil
}

// directClient ignores $HTTPS_PROXY: the answer carries the App's private
// key, which no proxy should see. A proxy that decrypts HTTPS, a prfect
// broker included, would.
var directClient = &http.Client{Timeout: 30 * time.Second, Transport: &http.Transport{Proxy: nil, ForceAttemptHTTP2: true, TLSHandshakeTimeout: 15 * time.Second}}

// pkcs8FromPEM reads GitHub's PKCS #1 RSA key into PKCS #8, the form
// WebCrypto imports.
func pkcs8FromPEM(p string) ([]byte, error) {
	block, _ := pem.Decode([]byte(p))
	if block == nil {
		return nil, errors.New("GitHub's answer had no private key")
	}
	defer clear(block.Bytes)
	if block.Type == "PRIVATE KEY" {
		return bytes.Clone(block.Bytes), nil
	}
	k, err := x509.ParsePKCS1PrivateKey(block.Bytes)
	if err != nil {
		return nil, err
	}
	return x509.MarshalPKCS8PrivateKey(k)
}

func githubMessage(body []byte) string {
	var e struct{ Message string }
	if json.Unmarshal(body, &e) == nil && e.Message != "" {
		return e.Message
	}
	return strings.TrimSpace(string(body))
}

// ---- minting and revoking ----

// appToken is a scoped installation token.
type appToken struct {
	Token   string            `json:"token"`
	Expires time.Time         `json:"expires_at"`
	Perms   map[string]string `json:"permissions"`
}

// mintAppToken trades a short App JWT (signed by your tab) for a token for
// one repository with perms. client: the broker's upstream transport.
func mintAppToken(ctx context.Context, client *http.Client, jwt, repo string, perms map[string]string) (*appToken, error) {
	owner, name, ok := strings.Cut(repo, "/")
	if !ok {
		return nil, fmt.Errorf("%q isn't owner/name", repo)
	}
	call := func(method, path string, body any, out any) error {
		var rd io.Reader
		if body != nil {
			b, _ := json.Marshal(body)
			rd = bytes.NewReader(b)
		}
		req, _ := http.NewRequestWithContext(ctx, method, githubAPI+path, rd)
		req.Header.Set("Authorization", "Bearer "+jwt)
		req.Header.Set("Accept", "application/vnd.github+json")
		req.Header.Set("X-GitHub-Api-Version", "2022-11-28")
		resp, err := client.Do(req)
		if err != nil {
			return err
		}
		defer resp.Body.Close()
		b, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
		if resp.StatusCode/100 != 2 {
			return &githubError{resp.StatusCode, githubMessage(b)}
		}
		return json.Unmarshal(b, out)
	}
	var inst struct {
		ID int64 `json:"id"`
	}
	if err := call("GET", "/repos/"+url.PathEscape(owner)+"/"+url.PathEscape(name)+"/installation", nil, &inst); err != nil {
		var ge *githubError
		if errors.As(err, &ge) && ge.status == 404 {
			return nil, fmt.Errorf("the GitHub App isn't installed on %s: install it there, then ask again", repo)
		}
		return nil, err
	}
	var t appToken
	if err := call("POST", fmt.Sprintf("/app/installations/%d/access_tokens", inst.ID), map[string]any{"repositories": []string{name}, "permissions": perms}, &t); err != nil {
		return nil, err
	}
	if !strings.HasPrefix(t.Token, "ghs_") {
		return nil, errors.New("GitHub returned something that isn't an installation token")
	}
	return &t, nil
}

type githubError struct {
	status int
	msg    string
}

func (e *githubError) Error() string { return fmt.Sprintf("GitHub: %d %s", e.status, e.msg) }

// revokeAppToken ends a token before GitHub would.
func revokeAppToken(client *http.Client, token string) {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	req, _ := http.NewRequestWithContext(ctx, "DELETE", githubAPI+"/installation/token", nil)
	req.Header.Set("Authorization", "token "+token)
	req.Header.Set("Accept", "application/vnd.github+json")
	if resp, err := client.Do(req); err == nil {
		resp.Body.Close()
	}
}

// ---- which repository ----

var (
	repoPart = `[A-Za-z0-9-]{1,39}/[A-Za-z0-9._-]{1,100}`
	repoRe   = regexp.MustCompile(`^` + repoPart + `$`)
	apiRepo  = regexp.MustCompile(`^/repos/(` + repoPart + `)(?:/|$)`)
	gitRepo  = regexp.MustCompile(`^/(` + repoPart + `?)(?:\.git)?/(?:info/refs|git-upload-pack|git-receive-pack)$`)
	remoteRe = regexp.MustCompile(`github\.com[:/](` + repoPart + `?)(?:\.git)?/?$`)
)

// repoOfRequest reads the repository a GitHub request is about from its
// path, if it says ("" for GraphQL, /user and the like).
func repoOfRequest(host, path string) string {
	host, _ = splitHostPort(host)
	var m []string
	switch host {
	case "api.github.com", "uploads.github.com":
		m = apiRepo.FindStringSubmatch(path)
	case "github.com":
		m = gitRepo.FindStringSubmatch(path)
	}
	if m == nil {
		return ""
	}
	return normRepo(m[1])
}

func normRepo(r string) string { return strings.ToLower(strings.TrimSuffix(r, ".git")) }

// repoOfDir is the GitHub repository a folder's git remote points at.
func repoOfDir(dir string) string {
	if dir == "" {
		return ""
	}
	out, err := exec.Command("git", "-C", dir, "remote", "get-url", "origin").Output()
	if err != nil {
		return ""
	}
	if m := remoteRe.FindStringSubmatch(strings.TrimSpace(string(out))); m != nil {
		return normRepo(m[1])
	}
	return ""
}

// parsePerms reads "contents:read,pull_requests:write".
func parsePerms(s string) (map[string]string, error) {
	if s == "" {
		return nil, nil
	}
	out := map[string]string{}
	for _, p := range strings.Split(s, ",") {
		k, v, ok := strings.Cut(strings.TrimSpace(p), ":")
		if !ok || (v != "read" && v != "write") {
			return nil, fmt.Errorf("%q: permissions look like contents:read,pull_requests:write", p)
		}
		if _, known := appPerms[k]; !known {
			return nil, fmt.Errorf("the App doesn't have the %q permission", k)
		}
		if appPerms[k] == "read" && v == "write" {
			return nil, fmt.Errorf("the App can only read %s", k)
		}
		out[k] = v
	}
	out["metadata"] = "read"
	return out, nil
}

func permsText(p map[string]string) string {
	keys := make([]string, 0, len(p))
	for k := range p {
		if k != "metadata" {
			keys = append(keys, k)
		}
	}
	sort.Strings(keys)
	for i, k := range keys {
		keys[i] = k + ":" + p[k]
	}
	return strings.Join(keys, ", ")
}
