package main

// Google credentials (sign: "google"): a service account key or a gcloud
// user login (application default credentials). Google's client libraries
// never send either: they trade it for a short-lived access token. So prfect
// plays the GCE metadata server, the one every library and gcloud already
// asks for tokens when they run on Google Cloud. The command gets
// GCE_METADATA_HOST pointing at the proxy (plain HTTP, no CA, no key file),
// and the proxy makes the token with the real key.
//
// The command holds the access token (an hour at most), never the key: the
// token goes straight to Google's APIs, gRPC included, so nothing else has
// to pass through prfect.
//
// GCE_METADATA_HOST is a host, not a URL. Python's and Go's libraries keep
// a path in it, but Node's drops it, so locally the run's password is the
// first label of a *.localhost name, which resolves to loopback:
// <password>[.<pane>].gce.localhost:PORT. Containers can't resolve that to
// the host, so they get <host>:PORT/<password>/gce (Python and Go only).

import (
	"context"
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/subtle"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strings"
	"time"
)

const (
	signGoogle        = "google"
	googleTokenURI    = "https://oauth2.googleapis.com/token"
	googleCloudScope  = "https://www.googleapis.com/auth/cloud-platform"
	gceMetadataSuffix = ".gce.localhost"
)

// googleKey is the secret of a Google credential: the JSON of a service
// account key, or of gcloud's application_default_credentials.json.
type googleKey struct {
	Type           string `json:"type"` // service_account or authorized_user
	ProjectID      string `json:"project_id,omitempty"`
	QuotaProjectID string `json:"quota_project_id,omitempty"`
	ClientEmail    string `json:"client_email,omitempty"`
	PrivateKeyID   string `json:"private_key_id,omitempty"`
	PrivateKey     string `json:"private_key,omitempty"`
	TokenURI       string `json:"token_uri,omitempty"`
	ClientID       string `json:"client_id,omitempty"`
	ClientSecret   string `json:"client_secret,omitempty"`
	RefreshToken   string `json:"refresh_token,omitempty"`

	key *rsa.PrivateKey
}

func parseGoogleKey(secret string, c *credential) (*googleKey, error) {
	var k googleKey
	if err := json.Unmarshal([]byte(secret), &k); err != nil {
		return nil, errors.New("a Google credential's secret is the JSON of a service account key or of application_default_credentials.json")
	}
	switch k.Type {
	case "service_account":
		block, _ := pem.Decode([]byte(k.PrivateKey))
		if block == nil || k.ClientEmail == "" {
			return nil, errors.New("the service account key has no private_key or client_email")
		}
		pk, err := x509.ParsePKCS8PrivateKey(block.Bytes)
		if err != nil {
			pk, err = x509.ParsePKCS1PrivateKey(block.Bytes)
		}
		rk, ok := pk.(*rsa.PrivateKey)
		if err != nil || !ok {
			return nil, errors.New("the service account's private_key isn't an RSA key")
		}
		k.key = rk
	case "authorized_user":
		if k.ClientID == "" || k.ClientSecret == "" || k.RefreshToken == "" {
			return nil, errors.New("the user credentials need client_id, client_secret and refresh_token")
		}
		k.TokenURI = "" // Google's libraries ignore it for users too
	default:
		return nil, fmt.Errorf("unsupported Google credential type %q (service_account or authorized_user)", k.Type)
	}
	if k.TokenURI == "" {
		k.TokenURI = googleTokenURI
	}
	u, err := url.Parse(k.TokenURI)
	if err != nil || u.Scheme != "https" || !c.matches(u.Host) {
		return nil, fmt.Errorf("its token_uri %q isn't https:// on one of the credential's hosts", k.TokenURI)
	}
	return &k, nil
}

// project is the default project the command gets.
func (c *credential) project() string {
	if c.GoogleProject != "" {
		return c.GoogleProject
	}
	if c.google != nil {
		if c.google.ProjectID != "" {
			return c.google.ProjectID
		}
		return c.google.QuotaProjectID
	}
	return ""
}

// gceEnv points Google's libraries and gcloud at the proxy's metadata
// server. hostport is where the command reaches the proxy; local says it
// can resolve *.localhost (not a container). emptyDir, if set, becomes
// CLOUDSDK_CONFIG, so a gcloud login or application default credentials
// file of yours isn't found ahead of the metadata server.
func gceEnv(project, hostport, pass, user string, local bool, emptyDir string) []string {
	var host string
	if local {
		_, port, _ := net.SplitHostPort(hostport)
		host = pass
		if user != "" && user != "prfect" {
			host += "." + user
		}
		host += gceMetadataSuffix + ":" + port
	} else {
		host = hostport + "/" + pass
		if user != "" && user != "prfect" {
			host += "/@" + user
		}
		host += "/gce"
	}
	// METADATA_SERVER_DETECTION: Node's library would probe first.
	env := []string{"GCE_METADATA_HOST=" + host, "GCE_METADATA_IP=" + host, "GOOGLE_APPLICATION_CREDENTIALS=", "METADATA_SERVER_DETECTION=assume-present"}
	if emptyDir != "" {
		env = append(env, "CLOUDSDK_CONFIG="+emptyDir)
	}
	if project != "" {
		env = append(env, "GOOGLE_CLOUD_PROJECT="+project, "CLOUDSDK_CORE_PROJECT="+project)
	}
	return env
}

// gceHost reads a metadata request's Host: <pass>[.<user>].gce.localhost.
func gceHost(hostport string) (pass, user string, ok bool) {
	h := hostport
	if hh, _, err := net.SplitHostPort(hostport); err == nil {
		h = hh
	}
	rest, ok := strings.CutSuffix(strings.ToLower(h), gceMetadataSuffix)
	if !ok {
		return "", "", false
	}
	pass, user, _ = strings.Cut(rest, ".")
	if user != "" && !paneUser.MatchString(user) {
		return "", "", false
	}
	return pass, user, pass != ""
}

func samePass(a, b string) bool { return subtle.ConstantTimeCompare([]byte(a), []byte(b)) == 1 }

// serveGCE answers a metadata request. path is the request's path past the
// password (it starts at /computeMetadata/v1, or is "/" for the ping); get
// returns the credential, asking you first if it must. Only a token or an
// ID token needs the key: the rest is the project, the account and so on.
func (p *credProxy) serveGCE(w http.ResponseWriter, r *http.Request, path, project string, get func() (*credential, error)) {
	w.Header().Set("Metadata-Flavor", "Google")
	w.Header().Set("Server", "Metadata Server for VM") // google-auth checks for a GCE metadata server
	if path == "" || path == "/" {
		io.WriteString(w, "computeMetadata/\n")
		return
	}
	if r.Header.Get("Metadata-Flavor") != "Google" || r.Header.Get("X-Forwarded-For") != "" {
		http.Error(w, "Missing required header: Metadata-Flavor: Google", http.StatusForbidden)
		return
	}
	rest, ok := strings.CutPrefix(path, "/computeMetadata/v1")
	if !ok {
		http.NotFound(w, r)
		return
	}
	text := func(s string) {
		w.Header().Set("Content-Type", "application/text")
		io.WriteString(w, s)
	}
	account := func() (*credential, string, bool) {
		c, err := get()
		if err != nil {
			http.Error(w, "prfect: "+err.Error(), http.StatusForbidden)
			return nil, "", false
		}
		if c.google == nil {
			http.Error(w, "prfect: this credential isn't a Google one", http.StatusInternalServerError)
			return nil, "", false
		}
		email := c.google.ClientEmail
		if email == "" {
			email = "default" // a user login: its address isn't in the file
		}
		return c, email, true
	}
	q := r.URL.Query()
	sa, sub, isSA := strings.Cut(strings.TrimPrefix(rest, "/instance/service-accounts/"), "/")
	switch {
	case rest == "/project/project-id":
		if project == "" {
			http.NotFound(w, r)
			return
		}
		text(project)
	case rest == "/instance" || rest == "/instance/": // the probe Node's library makes
		text("service-accounts/\n")
	case rest == "/universe/universe-domain":
		text("googleapis.com")
	case rest == "/instance/service-accounts/" || rest == "/instance/service-accounts":
		text("default/\n")
	case !isSA || !strings.HasPrefix(rest, "/instance/service-accounts/"):
		http.NotFound(w, r)
	case sub == "" && q.Get("recursive") == "true":
		_, email, ok := account()
		if ok {
			w.Header().Set("Content-Type", "application/json")
			json.NewEncoder(w).Encode(map[string]any{"aliases": []string{"default"}, "email": email, "scopes": []string{googleCloudScope}})
		}
	case sub == "email":
		if _, email, ok := account(); ok {
			text(email)
		}
	case sub == "scopes":
		text(googleCloudScope + "\n")
	case sub == "token":
		c, email, ok := account()
		if !ok || (sa != "default" && sa != email) {
			if ok {
				http.NotFound(w, r)
			}
			return
		}
		var scopes []string
		for _, s := range strings.Split(q.Get("scopes"), ",") {
			if s = strings.TrimSpace(s); s != "" {
				scopes = append(scopes, s)
			}
		}
		tok, err := p.googleToken(r.Context(), c, scopes, "")
		if err != nil {
			http.Error(w, "prfect: "+err.Error(), http.StatusBadGateway)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(map[string]any{"access_token": tok.value, "expires_in": int(time.Until(tok.until).Seconds()), "token_type": "Bearer"})
	case sub == "identity":
		c, _, ok := account()
		if !ok {
			return
		}
		aud := q.Get("audience")
		if aud == "" {
			http.Error(w, "audience is required", http.StatusBadRequest)
			return
		}
		tok, err := p.googleToken(r.Context(), c, nil, aud)
		if err != nil {
			http.Error(w, "prfect: "+err.Error(), http.StatusBadGateway)
			return
		}
		text(tok.value)
	default:
		http.NotFound(w, r)
	}
}

type googleTok struct {
	value string
	until time.Time
}

// googleToken trades c's key for an access token for scopes (none: cloud
// platform), or, with audience, for an ID token. Tokens are kept until five
// minutes before they expire.
func (p *credProxy) googleToken(ctx context.Context, c *credential, scopes []string, audience string) (googleTok, error) {
	if !p.expires.IsZero() && time.Now().After(p.expires) {
		return googleTok{}, errExpired
	}
	if len(scopes) == 0 {
		scopes = []string{googleCloudScope}
	}
	// By the key itself, not the item's id: an item that changed (another
	// account) keeps its id, and the daemon's proxy serves every session.
	key := fmt.Sprintf("%s|%s|%s", c.fingerprint(), strings.Join(scopes, " "), audience)
	p.mu.Lock()
	if p.gtoks == nil {
		p.gtoks = map[string]googleTok{}
	}
	if t, ok := p.gtoks[key]; ok && time.Until(t.until) > 5*time.Minute {
		p.mu.Unlock()
		return t, nil
	}
	p.mu.Unlock()

	g := c.google
	form := url.Values{}
	switch g.Type {
	case "service_account":
		now := time.Now()
		claims := map[string]any{"iss": g.ClientEmail, "aud": g.TokenURI, "iat": now.Unix(), "exp": now.Add(time.Hour).Unix()}
		if audience != "" {
			claims["target_audience"] = audience
		} else {
			claims["scope"] = strings.Join(scopes, " ")
		}
		assertion, err := signRS256(g.key, g.PrivateKeyID, claims)
		if err != nil {
			return googleTok{}, err
		}
		form.Set("grant_type", "urn:ietf:params:oauth:grant-type:jwt-bearer")
		form.Set("assertion", assertion)
	default: // authorized_user: its scopes are the login's
		if audience != "" {
			return googleTok{}, errors.New("ID tokens for an audience need a service account, not a user login")
		}
		form.Set("grant_type", "refresh_token")
		form.Set("refresh_token", g.RefreshToken)
		form.Set("client_id", g.ClientID)
		form.Set("client_secret", g.ClientSecret)
	}
	req, _ := http.NewRequestWithContext(ctx, "POST", g.TokenURI, strings.NewReader(form.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	// No redirects: token_uri was checked (https, one of the credential's
	// hosts); a redirect could carry the assertion or refresh token anywhere.
	resp, err := (&http.Client{Transport: p.upstream, Timeout: 30 * time.Second,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}).Do(req)
	if err != nil {
		return googleTok{}, err
	}
	defer resp.Body.Close()
	var out struct {
		AccessToken string `json:"access_token"`
		IDToken     string `json:"id_token"`
		ExpiresIn   int    `json:"expires_in"`
		Error       string `json:"error"`
		Description string `json:"error_description"`
	}
	json.NewDecoder(io.LimitReader(resp.Body, 1<<20)).Decode(&out)
	if resp.StatusCode != http.StatusOK {
		err := fmt.Errorf("Google refused the %s: %s %s (%d)", map[bool]string{true: "ID token", false: "token"}[audience != ""], out.Error, out.Description, resp.StatusCode)
		if resp.StatusCode == http.StatusBadRequest || resp.StatusCode == http.StatusUnauthorized {
			p.result(c, err)
		}
		return googleTok{}, err
	}
	t := googleTok{value: out.AccessToken, until: time.Now().Add(time.Duration(out.ExpiresIn) * time.Second)}
	if audience != "" {
		t.value, t.until = out.IDToken, time.Now().Add(time.Hour) // the ID token's own exp is an hour
	}
	if t.value == "" {
		return googleTok{}, errors.New("Google's answer had no token")
	}
	if out.ExpiresIn == 0 && audience == "" {
		t.until = time.Now().Add(time.Hour)
	}
	p.mu.Lock()
	p.gtoks[key] = t
	p.used[c.name+" → "+req.URL.Host]++
	p.mu.Unlock()
	p.result(c, nil)
	return t, nil
}

// signRS256 makes a JWT signed with key.
func signRS256(key *rsa.PrivateKey, kid string, claims map[string]any) (string, error) {
	hdr := map[string]string{"alg": "RS256", "typ": "JWT"}
	if kid != "" {
		hdr["kid"] = kid
	}
	h, _ := json.Marshal(hdr)
	c, _ := json.Marshal(claims)
	enc := base64.RawURLEncoding
	signing := enc.EncodeToString(h) + "." + enc.EncodeToString(c)
	sum := sha256.Sum256([]byte(signing))
	sig, err := rsa.SignPKCS1v15(rand.Reader, key, crypto.SHA256, sum[:])
	if err != nil {
		return "", err
	}
	return signing + "." + enc.EncodeToString(sig), nil
}

// gceCred is the run's Google credential, if it has one.
func gceCred(creds []*credential) *credential {
	for _, c := range creds {
		if c.Sign == signGoogle {
			return c
		}
	}
	return nil
}
