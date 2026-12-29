package main

// OAuth credentials (sign: "oauth"): prfect signs in to a service that speaks
// OAuth 2.1, the way MCP servers do, and keeps the refresh token in your
// vault. A session never holds either token: the proxy trades the refresh
// token for a short-lived access token when a request needs one, and puts it
// in the request's Authorization header.
//
// prfect add oauth <url> finds out how to sign in, from the URL alone:
//
//	discovery      the server's protected resource metadata (RFC 9728): from
//	               its 401's WWW-Authenticate resource_metadata, else the
//	               well-known URL; then its authorization server's metadata
//	               (RFC 8414, or OpenID Connect discovery)
//	registration   prfect's client ID metadata document, if the server takes
//	               one (its client_id is a URL: <vault>/oauth/client.json);
//	               else dynamic client registration (RFC 7591); else the
//	               client you registered yourself (--client-id)
//	sign-in        the authorization code flow with PKCE (S256), in your
//	               browser, back to a loopback address (RFC 8252); every
//	               request names the server it's for (RFC 8707: resource)
//
// Then the proxy refreshes. A server that rotates refresh tokens (OAuth 2.1
// asks that of public clients) gets each new one used at once and sealed in
// the old one's place ("rotated"): the catalog hides the one it replaces.
// See docs/OAUTH.md.

import (
	"bytes"
	"cmp"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"html"
	"io"
	"log"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/spf13/cobra"
)

const (
	signOAuth = "oauth"
	// oauthPort: the loopback port the sign-in comes back to. Fixed, because
	// a client ID metadata document lists its redirect URIs exactly; when
	// it's taken, prfect listens on any port and registers that instead.
	oauthPort     = 47614
	oauthCallback = "/callback"
	oauthCIMDPath = "/oauth/client.json"
)

// oauthSpec is how prfect refreshes: everything but the refresh token
// (the credential's secret).
type oauthSpec struct {
	Issuer             string `json:"issuer"`
	TokenEndpoint      string `json:"token_endpoint"`
	RevocationEndpoint string `json:"revocation_endpoint,omitempty"`
	ClientID           string `json:"client_id"`
	ClientSecret       string `json:"client_secret,omitempty"` // a confidential client's (rare: prfect registers public clients)
	AuthMethod         string `json:"auth_method,omitempty"`   // none (default), client_secret_basic or client_secret_post
	Resource           string `json:"resource,omitempty"`      // RFC 8707: the server the tokens are for
	Scope              string `json:"scope,omitempty"`
	Registration       string `json:"registration,omitempty"` // cimd, dynamic or manual: how the client was registered
}

func parseOAuthSpec(c *credential) error {
	o := c.OAuth
	for name, v := range map[string]string{"token_endpoint": o.TokenEndpoint, "issuer": o.Issuer} {
		u, err := url.Parse(v)
		if err != nil || u.Scheme != "https" || u.Host == "" || u.User != nil || u.Fragment != "" {
			return fmt.Errorf("oauth %s %q must be an https:// URL", name, v)
		}
	}
	if o.Resource != "" {
		if u, err := url.Parse(o.Resource); err != nil || u.Scheme != "https" || !c.matches(u.Host) {
			return fmt.Errorf("oauth resource %q must be an https:// URL on one of the credential's hosts", o.Resource)
		}
	}
	if o.ClientID == "" {
		return errors.New("oauth needs a client_id")
	}
	switch o.AuthMethod {
	case "", "none":
	case "client_secret_basic", "client_secret_post":
		if o.ClientSecret == "" && c.Secret != "catalog" {
			return fmt.Errorf("oauth auth_method %s needs a client_secret", o.AuthMethod)
		}
	default:
		return fmt.Errorf("oauth auth_method %q: use none, client_secret_basic or client_secret_post", o.AuthMethod)
	}
	return nil
}

// ---- the proxy: access tokens from the refresh token ----

type oauthTok struct {
	value string
	until time.Time
}

// oauthState is what the proxy keeps for OAuth credentials, in memory.
//
// A login outlives its refresh tokens: a server that rotates them makes each
// one a new vault item, so leases of the same login can hold different items
// and different refresh tokens. A login is known here by the hash of the
// first of its refresh tokens this process saw, so they all share one access
// token and one refresh at a time.
type oauthState struct {
	toks   map[string]oauthTok    // access tokens, by login and spec (tokKey)
	login  map[string]string      // hash of a rotated-in refresh token -> its login
	latest map[string]string      // login -> its newest refresh token, once rotated
	flight map[string]*sync.Mutex // one refresh at a time per login: a rotated token works once
}

func rtHash(rt string) string {
	sum := sha256.Sum256([]byte(rt))
	return hex.EncodeToString(sum[:])
}

// loginOf is the login a refresh token belongs to. Hold p.mu.
func (s *oauthState) loginOf(rt string) string {
	h := rtHash(rt)
	if l, ok := s.login[h]; ok {
		return l
	}
	return h
}

// tokKey is where c's access token is kept: by its login, and by its spec,
// so a token made for one resource or client never serves another. Hold p.mu.
func (s *oauthState) tokKey(c *credential) string {
	spec, _ := json.Marshal(c.OAuth)
	return s.loginOf(c.Secret) + "\x00" + string(spec)
}

// oauthToken is an access token for c, refreshed when the last has under a
// minute left.
func (p *credProxy) oauthToken(ctx context.Context, c *credential) (string, error) {
	if !p.expires.IsZero() && time.Now().After(p.expires) {
		return "", errExpired
	}
	p.mu.Lock()
	if p.oauth.toks == nil {
		p.oauth = oauthState{toks: map[string]oauthTok{}, login: map[string]string{}, latest: map[string]string{}, flight: map[string]*sync.Mutex{}}
	}
	login, key := p.oauth.loginOf(c.Secret), p.oauth.tokKey(c)
	if t, ok := p.oauth.toks[key]; ok && time.Until(t.until) > time.Minute {
		p.mu.Unlock()
		return t.value, nil
	}
	f := p.oauth.flight[login]
	if f == nil {
		f = &sync.Mutex{}
		p.oauth.flight[login] = f
	}
	p.mu.Unlock()

	f.Lock()
	defer f.Unlock()
	p.mu.Lock()
	if t, ok := p.oauth.toks[key]; ok && time.Until(t.until) > time.Minute { // another request refreshed meanwhile
		p.mu.Unlock()
		return t.value, nil
	}
	// The sealed token may have been replaced since the tab last lent it
	// (sealing the new one, or the tab hearing of it, can lag).
	rt := cmp.Or(p.oauth.latest[login], c.Secret)
	p.mu.Unlock()

	// A second command may hold the same grant, independently of this
	// proxy's in-memory singleflight. Never replay a spent refresh token.
	claim, err := claimRefresh(p.oauthClaims, rt)
	if err != nil {
		return "", err
	}
	form := url.Values{"grant_type": {"refresh_token"}, "refresh_token": {rt}}
	if c.OAuth.Resource != "" {
		form.Set("resource", c.OAuth.Resource)
	}
	hc := &http.Client{Transport: p.upstream, Timeout: 30 * time.Second}
	out, err := oauthPost(ctx, hc, c.OAuth, form)
	if claim != "" && (err != nil || out.RefreshToken == "" || out.RefreshToken == rt) {
		if removeErr := os.Remove(claim); removeErr != nil {
			log.Printf("prfect: failed to release OAuth refresh claim: %v", removeErr)
		}
	}
	if err != nil {
		err = fmt.Errorf("%s: refreshing its token: %w", c.name, err)
		var oe *oauthError
		if errors.As(err, &oe) && (oe.Code == "invalid_grant" || oe.Code == "bad_refresh_token" || oe.Code == "invalid_client" || oe.Status == http.StatusUnauthorized) {
			p.result(c, err)
		}
		return "", err
	}
	ttl := time.Duration(out.ExpiresIn) * time.Second
	if ttl <= 0 {
		ttl = 10 * time.Minute // it didn't say: assume short, refresh again soon
	}
	p.mu.Lock()
	until := time.Now().Add(ttl)
	rotated := out.RefreshToken != "" && out.RefreshToken != rt
	if rotated {
		p.oauth.login[rtHash(out.RefreshToken)] = login
		p.oauth.latest[login] = out.RefreshToken
	}
	onRotate := p.onRotate
	p.mu.Unlock()
	if rotated {
		if onRotate != nil {
			// Finish sealing before a short-lived command can exit.
			onRotate(c, out.RefreshToken)
		} else {
			log.Printf("prfect: %s's server replaced its refresh token: the new one lasts as long as this process (nothing here seals it)", c.name)
		}
	}
	// Publish only after persistence finishes, even to concurrent callers.
	p.mu.Lock()
	p.oauth.toks[key] = oauthTok{out.AccessToken, until}
	p.mu.Unlock()
	return out.AccessToken, nil
}

// forgetOAuth drops c's access token after the server refused it, so the
// next request refreshes.
func (p *credProxy) forgetOAuth(c *credential) {
	p.mu.Lock()
	delete(p.oauth.toks, p.oauth.tokKey(c))
	p.mu.Unlock()
}

// refusedOAuth is forgetOAuth for a request the server answered 401: unless
// it carried an older access token than the one kept now, which a late
// answer says nothing about.
func (p *credProxy) refusedOAuth(c *credential, r *http.Request) {
	p.mu.Lock()
	defer p.mu.Unlock()
	key := p.oauth.tokKey(c)
	if sent, ok := strings.CutPrefix(r.Header.Get("Authorization"), "Bearer "); ok && sent != p.oauth.toks[key].value {
		return
	}
	delete(p.oauth.toks, key)
}

// All production proxies use the same private directory. Keep secrets in
// memory and in the vault. Only the digest of a consumed token survives.
// An interrupted exchange leaves a claim: recovering by signing in again
// is safer than replaying a possibly consumed token and revoking the grant.
func (p *credProxy) enableOAuthReseal(server string, logf func(string, ...any)) {
	p.oauthClaims = filepath.Join(configDir(), "oauth-claims")
	p.onRotate = oauthResealer(server, logf)
}

func claimRefresh(dir, rt string) (string, error) {
	if dir == "" {
		return "", nil
	}
	if !filepath.IsAbs(dir) {
		return "", errors.New("missing OAuth state directory")
	}
	if err := os.MkdirAll(dir, 0700); err != nil {
		return "", err
	}
	path := filepath.Join(dir, rtHash(rt))
	f, err := os.OpenFile(path, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
	if errors.Is(err, os.ErrExist) {
		return "", errors.New("another process is refreshing this login or already rotated it: retry with the newest vault item, or sign in again if interrupted")
	}
	if err != nil {
		return "", err
	}
	return path, f.Close()
}

// oauthResealer seals a rotated refresh token in the old one's place, with
// prfect oauth-reseal (a process of its own: sealing signs in as this
// machine's device, and gives up by exiting).
func oauthResealer(server string, logf func(string, ...any)) func(c *credential, rt string) {
	return chainOAuthRotations(func(c *credential, rt string) int64 {
		return sealOAuthRotation(server, logf, c, rt)
	})
}

// A lease can outlive several refresh tokens. Point each new item at the
// last successful upload, even if the tab is still lending the original.
func chainOAuthRotations(seal func(*credential, string) int64) func(*credential, string) {
	var mu sync.Mutex
	next := map[int64]int64{}
	return func(c *credential, rt string) {
		mu.Lock()
		defer mu.Unlock()
		current := *c
		for next[current.id] > current.id {
			current.id = next[current.id]
		}
		if id := seal(&current, rt); current.id > 0 && id > current.id {
			next[current.id] = id
			next[c.id] = id
		}
	}
}

// rotatedOAuth is c with a new refresh token, and everything else you set
// on it kept.
func rotatedOAuth(c *credential, rt string) map[string]any {
	cred := map[string]any{"v": 1, "sign": signOAuth, "secret": rt, "hosts": c.Hosts, "header": c.Header, "oauth": c.OAuth, "rotated": true}
	if c.id > 0 {
		cred["replaces"] = c.id
	}
	if c.Env != "" {
		cred["env"] = c.Env
	}
	if c.BaseURL != "" {
		cred["base_url"], cred["base_url_env"] = c.BaseURL, c.BaseURLEnv
	}
	if c.Intercept != nil {
		cred["intercept"] = *c.Intercept
	}
	if c.RequireApproval {
		cred["require_approval"] = true
	}
	setAllow(cred, c.Allow)
	return cred
}

func sealOAuthRotation(server string, logf func(string, ...any), c *credential, rt string) int64 {
	body, _ := json.Marshal(rotatedOAuth(c, rt))
	defer clear(body)
	self, err := os.Executable()
	if err != nil {
		logf("%s: couldn't seal its new refresh token: %v", c.name, err)
		return 0
	}
	cmd := exec.Command(self, "oauth-reseal", "--server", server, "--name", c.name)
	cmd.Stdin = bytes.NewReader(body)
	out, err := cmd.Output()
	if err != nil {
		logf("%s: couldn't seal its new refresh token (it works until prfect restarts): %v", c.name, err)
		return 0
	}
	id, err := strconv.ParseInt(strings.TrimPrefix(strings.TrimSpace(string(out)), "#"), 10, 64)
	if err != nil || id <= 0 {
		logf("%s: sealed refresh token but could not read its new item number", c.name)
		return 0
	}
	logf("%s: its server replaced the refresh token; the new one is sealed (#%d)", c.name, id)
	return id
}

// oauthResealCommand: prfect oauth-reseal (hidden), for oauthResealer.
func oauthResealCommand() *cobra.Command {
	c := &cobra.Command{Use: "oauth-reseal", Short: "Seal a refresh token an OAuth server rotated (prfectd runs it)", Hidden: true, Args: cobra.NoArgs}
	server := serverFlag(c)
	name := c.Flags().String("name", "", "the credential's name")
	c.Run = func(*cobra.Command, []string) {
		b, err := io.ReadAll(io.LimitReader(os.Stdin, 1<<20))
		if err != nil {
			log.Fatal(err)
		}
		defer clear(b)
		var cred map[string]any
		if err := json.Unmarshal(b, &cred); err != nil || cred["sign"] != signOAuth || cred["rotated"] != true {
			log.Fatal("oauth-reseal takes a rotated oauth credential (JSON) on stdin")
		}
		id, err := sealCredential(*server, *name, cred)
		if err != nil {
			log.Fatal(err)
		}
		fmt.Printf("#%d\n", id)
	}
	return c
}

// ---- the token endpoint ----

type oauthTokens struct {
	AccessToken  string `json:"access_token"`
	RefreshToken string `json:"refresh_token"`
	ExpiresIn    int    `json:"expires_in"`
	Scope        string `json:"scope"`
	TokenType    string `json:"token_type"`
}

// oauthError is the token endpoint's refusal.
type oauthError struct {
	Status      int
	Code        string
	Description string
}

func (e *oauthError) Error() string {
	return strings.TrimSpace(fmt.Sprintf("%s %s (%d)", e.Code, e.Description, e.Status))
}

// oauthPost sends form to the token endpoint, as spec's client. No
// redirects: the endpoint was checked; a redirect could carry the refresh
// token anywhere.
func oauthPost(ctx context.Context, hc *http.Client, spec *oauthSpec, form url.Values) (*oauthTokens, error) {
	form = maps2(form)
	switch spec.AuthMethod {
	case "client_secret_basic":
	case "client_secret_post":
		form.Set("client_id", spec.ClientID)
		form.Set("client_secret", spec.ClientSecret)
	default:
		form.Set("client_id", spec.ClientID)
	}
	req, err := http.NewRequestWithContext(ctx, "POST", spec.TokenEndpoint, strings.NewReader(form.Encode()))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("Accept", "application/json")
	if spec.AuthMethod == "client_secret_basic" {
		req.SetBasicAuth(url.QueryEscape(spec.ClientID), url.QueryEscape(spec.ClientSecret)) // RFC 6749 2.3.1
	}
	c := *hc
	c.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	resp, err := c.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	// GitHub returns OAuth refusals as JSON even with HTTP 200.
	var e struct {
		Error       string `json:"error"`
		Description string `json:"error_description"`
	}
	json.Unmarshal(b, &e)
	if resp.StatusCode != http.StatusOK || e.Error != "" {
		return nil, &oauthError{Status: resp.StatusCode, Code: e.Error, Description: e.Description}
	}
	var out oauthTokens
	if err := json.Unmarshal(b, &out); err != nil || out.AccessToken == "" {
		return nil, errors.New("the token endpoint's answer had no access_token")
	}
	if t := strings.ToLower(out.TokenType); t != "" && t != "bearer" {
		return nil, fmt.Errorf("the server issued a %q token: prfect sends bearer tokens only", out.TokenType)
	}
	return &out, nil
}

func maps2(v url.Values) url.Values {
	out := url.Values{}
	for k, vs := range v {
		out[k] = slices.Clone(vs)
	}
	return out
}

// ---- discovery ----

// resourceMeta: RFC 9728 protected resource metadata.
type resourceMeta struct {
	Resource             string   `json:"resource"`
	AuthorizationServers []string `json:"authorization_servers"`
	ScopesSupported      []string `json:"scopes_supported"`
	ResourceName         string   `json:"resource_name"`
}

// asMeta: RFC 8414 authorization server metadata (or OpenID Connect's).
type asMeta struct {
	Issuer                  string   `json:"issuer"`
	AuthorizationEndpoint   string   `json:"authorization_endpoint"`
	TokenEndpoint           string   `json:"token_endpoint"`
	RegistrationEndpoint    string   `json:"registration_endpoint"`
	RevocationEndpoint      string   `json:"revocation_endpoint"`
	ScopesSupported         []string `json:"scopes_supported"`
	CodeChallengeMethods    []string `json:"code_challenge_methods_supported"`
	TokenAuthMethods        []string `json:"token_endpoint_auth_methods_supported"`
	CIMDSupported           bool     `json:"client_id_metadata_document_supported"`
	IssParameterSupported   bool     `json:"authorization_response_iss_parameter_supported"`
	ResponseTypesSupported  []string `json:"response_types_supported"`
	GrantTypesSupported     []string `json:"grant_types_supported"`
	ResourceIndicatorsLegit bool     `json:"-"`
}

// oauthDiscovery is what prfect learned about signing in to a server.
type oauthDiscovery struct {
	URL      string // what you gave
	Resource string // RFC 8707's resource: the server's canonical URL
	Name     string // its resource_name, if it has one
	Scope    string // what to ask for
	AS       asMeta
	Legacy   bool // no metadata: MCP 2025-03-26's default endpoints
}

// discoverOAuth finds out how to sign in to the server at raw.
func discoverOAuth(ctx context.Context, hc *http.Client, raw string) (*oauthDiscovery, error) {
	u, err := url.Parse(raw)
	if err != nil || u.Scheme != "https" || u.Host == "" || u.User != nil {
		return nil, fmt.Errorf("%q isn't an https:// URL", raw)
	}
	u.Fragment, u.RawFragment = "", ""
	d := &oauthDiscovery{URL: u.String(), Resource: canonicalResource(u)}
	origin := u.Scheme + "://" + u.Host

	// The 401 says where its metadata is, and sometimes which scopes.
	var hinted, scope string
	if req, err := http.NewRequestWithContext(ctx, "GET", d.URL, nil); err == nil {
		req.Header.Set("Accept", "application/json, text/event-stream")
		if resp, err := hc.Do(req); err == nil {
			io.Copy(io.Discard, io.LimitReader(resp.Body, 1<<16))
			resp.Body.Close()
			if resp.StatusCode == http.StatusUnauthorized || resp.StatusCode == http.StatusForbidden {
				params := bearerParams(resp.Header.Values("WWW-Authenticate"))
				hinted, scope = params["resource_metadata"], params["scope"]
			}
		}
	}
	var candidates []string
	if hinted != "" {
		if h, err := url.Parse(hinted); err == nil && h.Scheme == "https" {
			candidates = append(candidates, hinted)
		}
	}
	if p := strings.TrimSuffix(u.EscapedPath(), "/"); p != "" {
		candidates = append(candidates, origin+"/.well-known/oauth-protected-resource"+p)
	}
	candidates = append(candidates, origin+"/.well-known/oauth-protected-resource")

	var prm *resourceMeta
	for _, c := range uniq(candidates) {
		var m resourceMeta
		err := getJSON(ctx, hc, c, &m)
		if errors.Is(err, errNoOAuthMetadata) {
			continue
		}
		if err != nil {
			return nil, fmt.Errorf("protected resource metadata: %w", err)
		}
		if len(m.AuthorizationServers) == 0 {
			return nil, errors.New("protected resource metadata lacks authorization servers")
		}
		prm = &m
		break
	}
	issuer := origin
	if prm != nil {
		if prm.Resource != "" {
			r, err := url.Parse(prm.Resource)
			if err != nil || r.Scheme != "https" || !strings.EqualFold(r.Host, u.Host) {
				return nil, fmt.Errorf("the server's metadata names another resource (%s): prfect won't sign in for it", prm.Resource)
			}
			d.Resource = prm.Resource // as the server wrote it: its authorization server may compare it exactly
		}
		d.Name = prm.ResourceName
		issuer = strings.TrimSuffix(prm.AuthorizationServers[0], "/")
		if scope == "" {
			scope = strings.Join(prm.ScopesSupported, " ")
		}
	}
	as, err := fetchASMeta(ctx, hc, issuer)
	switch {
	case err == nil:
		d.AS = *as
	case prm == nil && errors.Is(err, errNoOAuthMetadata):
		// No metadata at all: the endpoints MCP's first authorization spec
		// assumed, at the server's own origin.
		d.Legacy = true
		d.AS = asMeta{Issuer: origin, AuthorizationEndpoint: origin + "/authorize", TokenEndpoint: origin + "/token",
			RegistrationEndpoint: origin + "/register", CodeChallengeMethods: []string{"S256"}}
	default:
		return nil, fmt.Errorf("its authorization server %s: %v", issuer, err)
	}
	if !slices.Contains(d.AS.CodeChallengeMethods, "S256") {
		return nil, fmt.Errorf("%s doesn't say it supports PKCE (S256): prfect won't sign in without it", d.AS.Issuer)
	}
	for name, e := range map[string]string{"authorization_endpoint": d.AS.AuthorizationEndpoint, "token_endpoint": d.AS.TokenEndpoint} {
		if eu, err := url.Parse(e); err != nil || eu.Scheme != "https" || eu.Host == "" {
			return nil, fmt.Errorf("its %s %q isn't https://", name, e)
		}
	}
	if slices.Contains(d.AS.ScopesSupported, "offline_access") && !slices.Contains(strings.Fields(scope), "offline_access") {
		scope = strings.TrimSpace(scope + " offline_access") // a refresh token is the point
	}
	d.Scope = scope
	return d, nil
}

// canonicalResource is RFC 8707's form of u: no fragment, no query,
// lowercase scheme and host, no trailing slash.
func canonicalResource(u *url.URL) string {
	c := url.URL{Scheme: strings.ToLower(u.Scheme), Host: strings.ToLower(u.Host), Path: u.Path, RawPath: u.RawPath}
	return strings.TrimSuffix(c.String(), "/")
}

// fetchASMeta reads an issuer's metadata, from RFC 8414's well-known URL or
// OpenID Connect's, and checks it's the issuer's own (RFC 8414 3.3).
func fetchASMeta(ctx context.Context, hc *http.Client, issuer string) (*asMeta, error) {
	iu, err := url.Parse(issuer)
	if err != nil || iu.Scheme != "https" || iu.Host == "" {
		return nil, fmt.Errorf("%q isn't an https:// issuer", issuer)
	}
	origin := iu.Scheme + "://" + iu.Host
	p := strings.TrimSuffix(iu.EscapedPath(), "/")
	urls := []string{origin + "/.well-known/oauth-authorization-server" + p, origin + "/.well-known/openid-configuration" + p}
	if p != "" {
		urls = append(urls, origin+p+"/.well-known/openid-configuration")
	}

	for _, m := range urls {
		var as asMeta
		if err := getJSON(ctx, hc, m, &as); err != nil {
			if errors.Is(err, errNoOAuthMetadata) {
				continue
			}
			return nil, err
		}
		if strings.TrimSuffix(as.Issuer, "/") != strings.TrimSuffix(issuer, "/") {
			return nil, fmt.Errorf("its metadata names issuer %q, not %q", as.Issuer, issuer)
		}
		return &as, nil
	}
	return nil, errNoOAuthMetadata
}

var errNoOAuthMetadata = errors.New("no OAuth metadata")

func getJSON(ctx context.Context, hc *http.Client, u string, v any) error {
	req, err := http.NewRequestWithContext(ctx, "GET", u, nil)
	if err != nil {
		return err
	}
	req.Header.Set("Accept", "application/json")
	resp, err := hc.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode == http.StatusNotFound {
		return errNoOAuthMetadata
	}
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("%s: %s", u, resp.Status)
	}
	b, err := io.ReadAll(io.LimitReader(resp.Body, (1<<20)+1))
	if err != nil {
		return err
	}
	if len(b) > 1<<20 {
		return errors.New("metadata too large")
	}
	return json.Unmarshal(b, v)
}

// bearerParams reads the auth-params of WWW-Authenticate's Bearer challenge.
func bearerParams(headers []string) map[string]string {
	out := map[string]string{}
	for _, h := range headers {
		scheme, rest, _ := strings.Cut(strings.TrimSpace(h), " ")
		if !strings.EqualFold(scheme, "Bearer") {
			continue
		}
		for rest = strings.TrimSpace(rest); rest != ""; rest = strings.TrimLeft(strings.TrimSpace(rest), ",") {
			rest = strings.TrimSpace(rest)
			k, v, ok := strings.Cut(rest, "=")
			if !ok {
				break
			}
			k = strings.ToLower(strings.TrimSpace(k))
			v = strings.TrimSpace(v)
			if strings.HasPrefix(v, `"`) {
				var b strings.Builder
				i := 1
				for ; i < len(v) && v[i] != '"'; i++ {
					if v[i] == '\\' && i+1 < len(v) {
						i++
					}
					b.WriteByte(v[i])
				}
				out[k], rest = b.String(), v[min(i+1, len(v)):]
			} else {
				val, after, _ := strings.Cut(v, ",")
				out[k], rest = strings.TrimSpace(val), after
			}
		}
	}
	return out
}

func uniq(s []string) []string {
	var out []string
	for _, v := range s {
		if !slices.Contains(out, v) {
			out = append(out, v)
		}
	}
	return out
}

// ---- registration ----

// oauthClient is who prfect is to the authorization server.
type oauthClient struct {
	ID, Secret, AuthMethod string
	Kind                   string // cimd, dynamic or manual
}

// cimdURL is prfect's client ID metadata document at server, when an
// authorization server could fetch it (https, not this machine).
func cimdURL(server string) string {
	u, err := url.Parse(server)
	if err != nil || u.Scheme != "https" || isLoopbackHost(u.Hostname()) {
		return ""
	}
	return strings.TrimRight(server, "/") + oauthCIMDPath
}

func isLoopbackHost(h string) bool {
	if h == "localhost" || strings.HasSuffix(h, ".localhost") {
		return true
	}
	ip := net.ParseIP(h)
	return ip != nil && ip.IsLoopback()
}

// cimdDocument is prfect's client: what an authorization server that takes
// URL client IDs fetches (served by prfect serve, server.go).
func cimdDocument(clientID string) map[string]any {
	return map[string]any{
		"client_id":   clientID,
		"client_name": "prfect",
		"client_uri":  strings.TrimSuffix(clientID, oauthCIMDPath),
		"redirect_uris": []string{
			fmt.Sprintf("http://127.0.0.1:%d%s", oauthPort, oauthCallback),
			fmt.Sprintf("http://localhost:%d%s", oauthPort, oauthCallback),
		},
		"grant_types":                []string{"authorization_code", "refresh_token"},
		"response_types":             []string{"code"},
		"token_endpoint_auth_method": "none",
		"software_id":                "sh.cvp.prfect",
	}
}

// serveCIMD answers GET /oauth/client.json.
func serveCIMD(w http.ResponseWriter, r *http.Request) {
	scheme := "https"
	if r.TLS == nil && isLoopbackHost(strings.Split(r.Host, ":")[0]) {
		scheme = "http"
	}
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "public, max-age=3600")
	json.NewEncoder(w).Encode(cimdDocument(scheme + "://" + r.Host + oauthCIMDPath))
}

// registerOAuth decides who prfect is to d's authorization server.
func registerOAuth(ctx context.Context, hc *http.Client, d *oauthDiscovery, server, redirect string, fixedPort bool, manual oauthClient) (oauthClient, error) {
	if manual.ID != "" {
		manual.Kind = "manual"
		switch {
		case manual.Secret == "":
			manual.AuthMethod = "none"
		case slices.Contains(d.AS.TokenAuthMethods, "client_secret_basic") || len(d.AS.TokenAuthMethods) == 0:
			manual.AuthMethod = "client_secret_basic"
		default:
			manual.AuthMethod = "client_secret_post"
		}
		return manual, nil
	}
	if cimd := cimdURL(server); cimd != "" && d.AS.CIMDSupported && fixedPort {
		var doc struct {
			ClientID string `json:"client_id"`
		}
		if getJSON(ctx, hc, cimd, &doc) == nil && doc.ClientID == cimd {
			return oauthClient{ID: cimd, AuthMethod: "none", Kind: "cimd"}, nil
		}
	}
	if d.AS.RegistrationEndpoint == "" {
		return oauthClient{}, fmt.Errorf("%s registers no clients by itself (no client ID metadata documents, no dynamic registration): register one for prfect there, with redirect URI http://127.0.0.1:%d%s, and give --client-id", d.AS.Issuer, oauthPort, oauthCallback)
	}
	body, _ := json.Marshal(map[string]any{
		"client_name": "prfect", "redirect_uris": []string{redirect},
		"grant_types": []string{"authorization_code", "refresh_token"}, "response_types": []string{"code"},
		"token_endpoint_auth_method": "none", "software_id": "sh.cvp.prfect", "software_version": version,
	})
	req, err := http.NewRequestWithContext(ctx, "POST", d.AS.RegistrationEndpoint, bytes.NewReader(body))
	if err != nil || req.URL.Scheme != "https" || req.URL.Host == "" || req.URL.User != nil || req.URL.Fragment != "" {
		return oauthClient{}, errors.New("invalid HTTPS registration endpoint")
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json")
	resp, err := hc.Do(req)
	if err != nil {
		return oauthClient{}, fmt.Errorf("registering prfect: %v", err)
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if resp.StatusCode != http.StatusCreated && resp.StatusCode != http.StatusOK {
		return oauthClient{}, fmt.Errorf("registering prfect: %s %s", resp.Status, strings.TrimSpace(string(b)))
	}
	var reg struct {
		ClientID     string `json:"client_id"`
		ClientSecret string `json:"client_secret"`
		AuthMethod   string `json:"token_endpoint_auth_method"`
	}
	if err := json.Unmarshal(b, &reg); err != nil || reg.ClientID == "" {
		return oauthClient{}, errors.New("registering prfect: the answer had no client_id")
	}
	c := oauthClient{ID: reg.ClientID, Secret: reg.ClientSecret, AuthMethod: cmp.Or(reg.AuthMethod, "none"), Kind: "dynamic"}
	if c.Secret != "" && c.AuthMethod == "none" {
		c.AuthMethod = "client_secret_basic"
	}
	return c, nil
}

// ---- sign-in ----

// oauthListen listens for the sign-in's redirect: on oauthPort if it's
// free (fixed: true), else any port.
func oauthListen() (ln net.Listener, redirect string, fixed bool, err error) {
	ln, err = net.Listen("tcp", fmt.Sprintf("127.0.0.1:%d", oauthPort))
	if err != nil {
		if ln, err = net.Listen("tcp", "127.0.0.1:0"); err != nil {
			return nil, "", false, err
		}
	} else {
		fixed = true
	}
	return ln, fmt.Sprintf("http://127.0.0.1:%d%s", ln.Addr().(*net.TCPAddr).Port, oauthCallback), fixed, nil
}

// oauthLogin runs the authorization code flow with PKCE: open shows you the
// URL, and the code comes back to ln.
func oauthLogin(ctx context.Context, hc *http.Client, d *oauthDiscovery, client oauthClient, ln net.Listener, redirect string, open func(string) error) (*oauthTokens, error) {
	verifier := b64u(randBytes(32))
	sum := sha256.Sum256([]byte(verifier))
	state := randHex(16)
	q := url.Values{
		"response_type": {"code"}, "client_id": {client.ID}, "redirect_uri": {redirect},
		"code_challenge": {b64u(sum[:])}, "code_challenge_method": {"S256"}, "state": {state},
		"resource": {d.Resource},
	}
	if d.Scope != "" {
		q.Set("scope", d.Scope)
	}
	authURL := d.AS.AuthorizationEndpoint
	if strings.Contains(authURL, "?") {
		authURL += "&" + q.Encode()
	} else {
		authURL += "?" + q.Encode()
	}

	type result struct {
		code string
		err  error
	}
	done := make(chan result, 1)
	page := func(w http.ResponseWriter, ok bool, msg string) {
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		w.Header().Set("Content-Security-Policy", "default-src 'none'; style-src 'unsafe-inline'")
		title := map[bool]string{true: "Signed in", false: "Not signed in"}[ok]
		fmt.Fprintf(w, `<!doctype html><title>prfect: %s</title><body style="font:16px system-ui;margin:4em auto;max-width:32em"><h1>%s</h1><p>%s</p></body>`, title, title, html.EscapeString(msg))
	}
	srv := &http.Server{ReadHeaderTimeout: 10 * time.Second, Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != oauthCallback {
			http.NotFound(w, r)
			return
		}
		v := r.URL.Query()
		if subtle.ConstantTimeCompare([]byte(v.Get("state")), []byte(state)) != 1 {
			page(w, false, "This answer isn't for the sign-in prfect started.")
			return // not ours: keep waiting for the real one
		}
		var res result
		switch {
		case v.Get("error") != "":
			res.err = fmt.Errorf("the server said %s %s", v.Get("error"), v.Get("error_description"))
		case v.Get("iss") != "" && strings.TrimSuffix(v.Get("iss"), "/") != strings.TrimSuffix(d.AS.Issuer, "/"):
			res.err = fmt.Errorf("the answer came from %q, not %q (RFC 9207)", v.Get("iss"), d.AS.Issuer)
		case v.Get("iss") == "" && d.AS.IssParameterSupported:
			res.err = errors.New("the answer has no iss, though its server says it sends one (RFC 9207)")
		case v.Get("code") == "":
			res.err = errors.New("the answer has no code")
		default:
			res.code = v.Get("code")
		}
		if res.err != nil {
			page(w, false, res.err.Error())
		} else {
			page(w, true, "prfect has your login: you can close this tab.")
		}
		select {
		case done <- res:
		default:
		}
	})}
	go srv.Serve(ln)
	defer srv.Close()

	if err := open(authURL); err != nil {
		return nil, err
	}
	var res result
	select {
	case res = <-done:
	case <-ctx.Done():
		return nil, errors.New("no sign-in came back in time")
	}
	if res.err != nil {
		return nil, res.err
	}
	spec := &oauthSpec{TokenEndpoint: d.AS.TokenEndpoint, ClientID: client.ID, ClientSecret: client.Secret, AuthMethod: client.AuthMethod}
	return oauthPost(ctx, hc, spec, url.Values{
		"grant_type": {"authorization_code"}, "code": {res.code}, "redirect_uri": {redirect},
		"code_verifier": {verifier}, "resource": {d.Resource},
	})
}

func randBytes(n int) []byte {
	b := make([]byte, n)
	rand.Read(b)
	return b
}

// openBrowser opens u in your browser (a variable: tests answer instead).
var openBrowser = func(u string) error {
	var cmd *exec.Cmd
	switch runtime.GOOS {
	case "darwin":
		cmd = exec.Command("open", u)
	case "windows":
		cmd = exec.Command("rundll32", "url.dll,FileProtocolHandler", u)
	default:
		cmd = exec.Command("xdg-open", u)
	}
	return cmd.Start()
}

// oauthHTTP is the client for discovery and sign-in (a variable: tests
// reach their fake servers through it).
var oauthHTTP = &http.Client{Timeout: 30 * time.Second}

// addOAuth: prfect add oauth <url>.
func addOAuth(server, raw, name, clientID string, askSecret bool, scope string, noBrowser bool) {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Minute)
	defer cancel()
	cred, title, err := oauthCredential(ctx, server, raw, name, clientID, askSecret, scope, func(u string) error {
		notef("Sign in at:\n  %s", u)
		if noBrowser {
			return nil
		}
		if err := openBrowser(u); err != nil {
			warnf("couldn't open your browser (%v): open the link yourself", err)
		}
		return nil
	})
	if err != nil {
		log.Fatal(err)
	}
	defer clear([]byte(cred["secret"].(string)))
	n, err := sealCredential(server, title, cred)
	if err != nil {
		log.Fatal(err)
	}
	spec := cred["oauth"].(*oauthSpec)
	okf("sealed %s as #%d: prfect refreshes its tokens for requests to %s", boldStyle.Render(title), n, strings.Join(cred["hosts"].([]string), ", "))
	notef("%s", dimStyle.Render(fmt.Sprintf("  Signed in with %s (client registered: %s). Sessions get short-lived access tokens, never the refresh token.", spec.Issuer, spec.Registration)))
	notef("%s", dimStyle.Render("  An MCP client in a prfect session needs no login of its own: e.g. claude mcp add --transport http <name> "+raw))
	refreshDaemonCatalog()
}

// oauthCredential discovers, registers, signs in, and returns the
// credential to seal and its title.
func oauthCredential(ctx context.Context, server, raw, name, clientID string, askSecret bool, scope string, open func(string) error) (map[string]any, string, error) {
	d, err := discoverOAuth(ctx, oauthHTTP, raw)
	if err != nil {
		return nil, "", err
	}
	if scope != "" {
		d.Scope = scope
	}
	ln, redirect, fixed, err := oauthListen()
	if err != nil {
		return nil, "", err
	}
	defer ln.Close()
	manual := oauthClient{ID: clientID}
	if askSecret {
		if manual.Secret, err = readSecret("The client's secret: "); err != nil {
			return nil, "", err
		}
	}
	client, err := registerOAuth(ctx, oauthHTTP, d, server, redirect, fixed, manual)
	if err != nil {
		return nil, "", err
	}
	toks, err := oauthLogin(ctx, oauthHTTP, d, client, ln, redirect, open)
	if err != nil {
		return nil, "", fmt.Errorf("signing in: %v", err)
	}
	if toks.RefreshToken == "" {
		return nil, "", errors.New("the server issued no refresh token, so prfect couldn't keep this login past its first hour: it may want the offline_access scope (--scope)")
	}
	ru, _ := url.Parse(d.Resource)
	spec := &oauthSpec{Issuer: d.AS.Issuer, TokenEndpoint: d.AS.TokenEndpoint, RevocationEndpoint: d.AS.RevocationEndpoint,
		ClientID: client.ID, ClientSecret: client.Secret, AuthMethod: client.AuthMethod, Resource: d.Resource,
		Scope: cmp.Or(toks.Scope, d.Scope), Registration: client.Kind}
	title := cmp.Or(name, d.Name, ru.Hostname())
	return map[string]any{"v": 1, "sign": signOAuth, "secret": toks.RefreshToken, "hosts": []string{strings.ToLower(ru.Host)},
		"header": "Authorization: Bearer {secret}", "oauth": spec}, title, nil
}

// reloginOAuth signs in again for an OAuth credential.
func reloginOAuth(self string, e catalogEntry) {
	if e.OAuth != nil && e.OAuth.ClientID == wranglerClient {
		log.Fatalf("run wrangler login outside prfect, then %s", wranglerReloginCommand(e))
	}
	target := ""
	if e.OAuth != nil {
		target = e.OAuth.Resource
	}
	if target == "" && len(e.Hosts) > 0 {
		target = "https://" + e.Hosts[0]
	}
	notef("Signing in again to %s for %s: prfect opens your browser.", target, boldStyle.Render(e.Name))
	add := exec.Command(self, oauthReloginArgs(e, target)...)
	add.Stdin, add.Stdout, add.Stderr = os.Stdin, os.Stdout, os.Stderr
	if err := add.Run(); err != nil {
		log.Fatalf("the new login wasn't sealed: %v", err)
	}
}

func oauthReloginArgs(e catalogEntry, target string) []string {
	args := []string{"add", "oauth", target, "--name", e.Name, "--replaces", strconv.FormatInt(e.ID, 10)}
	args = append(args, allowArgs(e.Allow)...)
	if o := e.OAuth; o != nil {
		if o.Scope != "" {
			args = append(args, "--scope", o.Scope)
		}
		if o.Registration == "manual" {
			args = append(args, "--client-id", o.ClientID)
			if o.AuthMethod == "client_secret_basic" || o.AuthMethod == "client_secret_post" {
				args = append(args, "--client-secret")
			}
		}
	}
	return args
}
