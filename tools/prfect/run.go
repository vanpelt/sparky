package main

// `prfect run`: use a credential from the vault without handing it to the
// command that needs it. See docs/RUN.md.
//
//  1. The tab approves the credential item, like any `prfect download`, and
//     this process decrypts it into memory only.
//  2. The command gets a placeholder instead of the secret (in the env var the
//     credential names) and HTTPS_PROXY pointing at a proxy on 127.0.0.1.
//  3. For the credential's hosts only, the proxy terminates TLS with a
//     certificate from a CA made for this run (in memory, name-constrained to
//     those hosts), swaps the placeholder for the secret, and makes the real
//     HTTPS request. Everything else is tunnelled untouched. A placeholder sent
//     anywhere else is worthless.
//
// The proxy needs a per-run password (in the proxy URL), so other local users
// and processes can't borrow the credential through it.

import (
	"bufio"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"log"
	"math/big"
	"net"
	"net/http"
	"net/http/httputil"
	"net/url"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"regexp"
	"runtime"
	"slices"
	"sort"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/spf13/cobra"
)

const credentialKind = "credential"

// credential is the sealed JSON content of a vault item of kind "credential".
type credential struct {
	V          int      `json:"v"`
	Secret     string   `json:"secret"`
	Hosts      []string `json:"hosts"`                  // api.github.com, *.example.com, host:8443
	Env        string   `json:"env,omitempty"`          // the variable the command reads its key from; it gets the placeholder
	Header     string   `json:"header,omitempty"`       // "Authorization: Bearer {secret}": added when a request lacks it
	BaseURL    string   `json:"base_url,omitempty"`     // https://api.openai.com/v1, for tools that take a base URL...
	BaseURLEnv string   `json:"base_url_env,omitempty"` // ...from this variable: set to the proxy's plain-HTTP address for it
	// Intercept: the proxy answers TLS for the credential's hosts with its
	// own CA, so tools that only honor HTTPS_PROXY get the secret too. Left
	// out, it's on only for a credential without a base URL (intercepted).
	Intercept *bool `json:"intercept,omitempty"`
	// Sign: the proxy signs requests instead of swapping a placeholder.
	// "aws-sigv4": Secret is the secret access key (sigv4.go). "google":
	// Secret is a service account key's JSON or a gcloud login's, lent as
	// a GCE metadata server (gce.go).
	Sign            string `json:"sign,omitempty"`
	AWSAccessKeyID  string `json:"aws_access_key_id,omitempty"`
	AWSSessionToken string `json:"aws_session_token,omitempty"`
	GoogleProject   string `json:"google_project,omitempty"` // the command's default project (else the key's)
	// "jwt": Secret is a private key (PEM), or HS256's shared secret; the
	// header or placeholder gets a token minted from it (jwt.go).
	JWT *jwtSpec `json:"jwt,omitempty"`
	// "oauth": Secret is a refresh token; the header gets an access token
	// refreshed from it (oauth.go).
	OAuth *oauthSpec `json:"oauth,omitempty"`
	// RequireApproval: a Rex session asks you each time it wants this one
	// (15 minutes, an hour, the session). Off, the default: lent without
	// asking while your tab is unlocked (web/app.js pairOpen).
	RequireApproval bool `json:"require_approval,omitempty"`
	// Allow: the requests that may carry the secret (limits.go). Left out:
	// any request to its hosts. With it, V is 2.
	Allow []string `json:"allow,omitempty"`

	rules       []rule // Allow, parsed
	id          int64
	name        string
	placeholder string
	from        string     // "" for your own vault, else e.g. team “infra” (preferOwn)
	google      *googleKey // sign "google", parsed from Secret
}

// preferOwn drops a team's (or a share's) credential that one of your own
// replaces: the same env variable, or the same header on the same host. A
// team keeps one set for everyone, and you override a key in it with yours.
// It returns what it dropped, each with what replaced it.
func preferOwn(creds []*credential) (kept []*credential, dropped [][2]*credential) {
	headerOf := func(c *credential) string {
		n, _, _ := strings.Cut(c.Header, ":")
		return strings.ToLower(strings.TrimSpace(n))
	}
	overlap := func(a, b *credential) bool {
		for _, h := range a.Hosts {
			if !strings.HasPrefix(h, "*.") && b.matches(h) {
				return true
			}
			for _, g := range b.Hosts {
				if g == h {
					return true
				}
			}
		}
		for _, h := range b.Hosts {
			if !strings.HasPrefix(h, "*.") && a.matches(h) {
				return true
			}
		}
		return false
	}
	replaces := func(own, other *credential) bool {
		return (own.Env != "" && own.Env == other.Env) || (own.Header != "" && headerOf(own) == headerOf(other) && overlap(own, other))
	}
next:
	for _, c := range creds {
		if c.from != "" {
			for _, own := range creds {
				if own.from == "" && replaces(own, c) {
					dropped = append(dropped, [2]*credential{c, own})
					continue next
				}
			}
		}
		kept = append(kept, c)
	}
	return kept, dropped
}

var (
	envName    = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_]*$`)
	headerName = regexp.MustCompile(`^[A-Za-z0-9-]+$`)
	hostRe     = regexp.MustCompile(`^(\*\.)?[a-z0-9]([a-z0-9-]*[a-z0-9])?(\.[a-z0-9]([a-z0-9-]*[a-z0-9])?)*(:[0-9]{1,5})?$`)
)

// parseCredential checks a decrypted item. Whoever can upload to the vault
// can seal an item, so nothing here is trusted until it's validated.
func parseCredential(id int64, meta SealMeta, content []byte) (*credential, error) {
	if meta.Kind != credentialKind {
		return nil, fmt.Errorf("#%d (%s) isn't a credential: make one with “+ New credential” in the vault", id, meta.Name)
	}
	var c credential
	if err := json.Unmarshal(content, &c); err != nil {
		return nil, fmt.Errorf("#%d: credential isn't valid JSON: %v", id, err)
	}
	c.id, c.name = id, meta.Name
	switch {
	case c.V != 1 && c.V != 2:
		return nil, fmt.Errorf("#%d: unknown credential version %d", id, c.V)
	case c.Secret == "":
		return nil, fmt.Errorf("#%d: credential has no secret", id)
	case strings.ContainsAny(c.Secret, "\r\n\x00") && c.Sign != signJWT: // a PEM key has them; it never goes in a header
		return nil, fmt.Errorf("#%d: credential secret contains a line break", id)
	case len(c.Hosts) == 0:
		return nil, fmt.Errorf("#%d: credential has no hosts, so it could never be used", id)
	case c.Env != "" && !envName.MatchString(c.Env):
		return nil, fmt.Errorf("#%d: %q isn't a variable name", id, c.Env)
	case c.BaseURLEnv != "" && !envName.MatchString(c.BaseURLEnv):
		return nil, fmt.Errorf("#%d: %q isn't a variable name", id, c.BaseURLEnv)
	case (c.BaseURL == "") != (c.BaseURLEnv == ""):
		return nil, fmt.Errorf("#%d: base_url and base_url_env go together", id)
	case c.Sign != "" && c.Sign != signAWS && c.Sign != signGoogle && c.Sign != signJWT && c.Sign != signOAuth:
		return nil, fmt.Errorf("#%d: unknown sign %q (this prfect knows %q, %q, %q and %q)", id, c.Sign, signAWS, signGoogle, signJWT, signOAuth)
	case (c.OAuth != nil) != (c.Sign == signOAuth) && !(c.Secret == "catalog" && c.OAuth == nil): // an older tab's catalog leaves the spec out
		return nil, fmt.Errorf("#%d: \"oauth\" and \"sign\": %q go together", id, signOAuth)
	case (c.JWT != nil) != (c.Sign == signJWT):
		return nil, fmt.Errorf("#%d: \"jwt\" and \"sign\": %q go together", id, signJWT)
	case (c.Sign == signAWS || c.Sign == signGoogle) && (c.Header != "" || c.BaseURL != ""):
		return nil, fmt.Errorf("#%d: a %s credential is signed, so it takes no header or base_url", id, c.Sign)
	case c.Sign == "" && (c.AWSAccessKeyID != "" || c.AWSSessionToken != ""):
		return nil, fmt.Errorf("#%d: aws_access_key_id goes with \"sign\": %q", id, signAWS)
	}
	if err := parseLimits(&c); err != nil {
		return nil, fmt.Errorf("#%d: %v", id, err)
	}
	if c.Sign == signAWS {
		switch {
		case c.Secret != "catalog" && !awsKeyID.MatchString(c.AWSAccessKeyID):
			return nil, fmt.Errorf("#%d: an AWS credential needs aws_access_key_id (AKIA…)", id)
		case strings.ContainsAny(c.AWSSessionToken, "\r\n\x00"):
			return nil, fmt.Errorf("#%d: aws_session_token contains a line break", id)
		}
		if c.Env == "" {
			c.Env = "AWS_SECRET_ACCESS_KEY"
		}
	}
	for i, h := range c.Hosts {
		h = strings.ToLower(strings.TrimSpace(h))
		if !hostRe.MatchString(h) || net.ParseIP(strings.Trim(h, "[]")) != nil {
			return nil, fmt.Errorf("#%d: %q isn't a host name (no scheme, path or IP address)", id, h)
		}
		c.Hosts[i] = h
	}
	if c.Header != "" {
		name, tmpl, ok := strings.Cut(c.Header, ":")
		if !ok || !headerName.MatchString(name) || !strings.Contains(tmpl, "{secret}") {
			return nil, fmt.Errorf("#%d: header must look like “Authorization: Bearer {secret}”", id)
		}
		if n := http.CanonicalHeaderKey(name); n == "Host" || strings.HasPrefix(n, "Proxy-") {
			return nil, fmt.Errorf("#%d: can't set the %s header", id, n)
		}
	}
	if c.BaseURL != "" {
		u, err := url.Parse(c.BaseURL)
		if err != nil || u.Scheme != "https" || u.User != nil || u.RawQuery != "" || !c.matches(u.Host) {
			return nil, fmt.Errorf("#%d: base_url must be an https:// URL on one of the credential's hosts", id)
		}
	}
	if c.Sign == signGoogle && c.Secret != "catalog" { // "catalog": the broker's shape, with no secret
		g, err := parseGoogleKey(c.Secret, &c)
		if err != nil {
			return nil, fmt.Errorf("#%d: %v", id, err)
		}
		c.google = g
	}
	if c.Sign == signJWT {
		if err := parseJWTSpec(&c); err != nil {
			return nil, fmt.Errorf("#%d: %v", id, err)
		}
	}
	if c.OAuth != nil {
		if err := parseOAuthSpec(&c); err != nil {
			return nil, fmt.Errorf("#%d: %v", id, err)
		}
	}
	if c.Env == "" && c.Header == "" && (c.Sign == "" || c.Sign == signJWT || c.Sign == signOAuth) {
		return nil, fmt.Errorf("#%d: credential needs an env variable or a header, or it can't be used", id)
	}
	c.placeholder = newPlaceholder(c.Secret)
	if c.Sign == signAWS {
		c.placeholder = awsPlaceholder()
	}
	return &c, nil
}

// Some tools check a key's prefix before sending it, so a placeholder keeps a
// well-known public prefix. Only listed prefixes: copying characters from an
// arbitrary secret would leak part of it.
var keyPrefixes = []string{"sk-ant-", "sk-proj-", "sk-", "github_pat_", "ghp_", "gho_", "ghu_", "ghs_", "glpat-", "xoxb-", "xoxp-", "npm_", "pypi-"}

func newPlaceholder(secret string) string {
	prefix := ""
	for _, p := range keyPrefixes {
		if strings.HasPrefix(secret, p) {
			prefix = p
			break
		}
	}
	return prefix + "prfect_placeholder_" + randHex(16)
}

func randHex(n int) string {
	b := make([]byte, n)
	rand.Read(b)
	return hex.EncodeToString(b)
}

// intercepted says whether the proxy answers TLS for the credential's hosts
// with its CA (HTTPS_PROXY). A credential with a base URL isn't, unless it
// says so: tools reach it at $base_url_env, plain HTTP to 127.0.0.1, and
// nothing has to trust a certificate. A tool that goes through HTTPS_PROXY
// anyway is tunneled to the real host with its placeholder (bypassed).
func (c *credential) intercepted() bool {
	if c.Intercept != nil {
		return *c.Intercept
	}
	return c.BaseURL == "" && (c.Sign == "" || c.Sign == signJWT || c.Sign == signOAuth) // AWS: $AWS_ENDPOINT_URL (sigv4.go); Google: GCE_METADATA_HOST (gce.go)
}

// fingerprint identifies the credential's secret and how it's used, for
// caches of what's made from it (Google tokens, JWTs).
func (c *credential) fingerprint() string {
	spec, _ := json.Marshal(c.JWT)
	ospec, _ := json.Marshal(c.OAuth)
	sum := sha256.Sum256([]byte(fmt.Sprintf("%d\x00%s\x00%s\x00%s\x00%s", c.id, c.Sign, c.Secret, spec, ospec)))
	return hex.EncodeToString(sum[:12])
}

func anyIntercepted(creds []*credential) bool {
	return slices.ContainsFunc(creds, (*credential).intercepted)
}

// bypassed notes, once per host, a tool that reached a credential's host
// through HTTPS_PROXY when the credential is lent by base URL: it didn't
// read the variable, so it got no secret (tunneled), or it got one only
// because the credential also says "intercept" (not tunneled).
func (p *credProxy) bypassed(hostport string, creds []*credential, tunneled bool) {
	creds = slices.DeleteFunc(slices.Clone(creds), func(c *credential) bool { return c.Sign == signGoogle }) // lent as tokens, never on the wire
	if len(creds) == 0 {
		return
	}
	var vars []string
	for _, c := range creds {
		if c.BaseURLEnv != "" {
			vars = append(vars, "$"+c.BaseURLEnv)
		}
		if c.Sign == signAWS {
			vars = append(vars, "$AWS_ENDPOINT_URL")
		}
	}
	if len(vars) == 0 {
		if tunneled {
			p.note("bypass:"+hostport, "%s went through HTTPS_PROXY, passed on without a credential: its credential is lent only by base URL ($PRFECT_RUN_BASE/%s/…)", hostport, hostport)
		}
		return
	}
	if tunneled {
		p.note("bypass:"+hostport, "a tool reached %s through HTTPS_PROXY, not %s, so it was passed on without a secret. Point the tool at %s, or set \"intercept\": true on the credential", hostport, strings.Join(vars, " or "), strings.Join(vars, " or "))
	} else {
		p.note("bypass:"+hostport, "a tool reached %s through HTTPS_PROXY and the run's CA, not %s", hostport, strings.Join(vars, " or "))
	}
}

// matches reports whether hostport (host or host:port) is one of the
// credential's hosts. A bare host means port 443.
func (c *credential) matches(hostport string) bool {
	host, port := splitHostPort(hostport)
	for _, pat := range c.Hosts {
		ph, pp := splitHostPort(pat)
		if pp != port {
			continue
		}
		if strings.HasPrefix(ph, "*.") {
			if strings.HasSuffix(host, ph[1:]) && len(host) > len(ph)-1 {
				return true
			}
		} else if host == ph {
			return true
		}
	}
	return false
}

func splitHostPort(hp string) (string, string) {
	hp = strings.ToLower(hp)
	if h, p, err := net.SplitHostPort(hp); err == nil {
		return h, p
	}
	return strings.Trim(hp, "[]"), "443"
}

// ---- the proxy ----

type credProxy struct {
	creds    []*credential
	nonce    string // the proxy's password, and the first path segment of base URLs
	ca       *localCA
	upstream http.RoundTripper // to the real hosts: verifies their certificates as usual, no proxy
	dial     func(ctx context.Context, network, addr string) (net.Conn, error)
	expires  time.Time // zero: until the command exits
	verbose  bool

	mu    sync.Mutex
	used  map[string]int // "name → host" -> requests the secret went into
	warn  map[string]bool
	gtoks map[string]googleTok // Google tokens made for the command (gce.go)
	jwts  map[string]jwtTok    // tokens minted for "jwt" credentials, by fingerprint (jwt.go)
	oauth oauthState           // access tokens and rotated refresh tokens for "oauth" credentials (oauth.go)

	// more: prfectd's CAs after the first, made when a catalog refresh
	// brought hosts the first doesn't cover. A host's leaf comes from the
	// oldest CA that covers it, so programs that trust only an older CA
	// keep working for its hosts.
	caMu sync.RWMutex
	more []*localCA

	// onResult hears whether a lent credential worked: nil, or what the
	// service said when it refused it (prfectd's health, health.go).
	onResult func(c *credential, err error)
	// onRotate keeps a refresh token the server replaced: prfectd and prfect
	// run seal it in the old one's place (oauth.go: oauthResealer).
	onRotate    func(c *credential, refreshToken string)
	oauthClaims string // shared by processes using this account on this machine
}

// result tells onResult, if anyone listens.
func (p *credProxy) result(c *credential, err error) {
	if p.onResult != nil && c != nil {
		p.onResult(c, err)
	}
}

// caFor is the CA that issues host's leaf.
func (p *credProxy) caFor(host string) *localCA {
	p.caMu.RLock()
	defer p.caMu.RUnlock()
	if len(p.more) == 0 || p.ca.covers(host) {
		return p.ca
	}
	for _, ca := range p.more {
		if ca.covers(host) {
			return ca
		}
	}
	return p.ca
}

// addCA adds a CA for hosts the ones before it don't cover.
func (p *credProxy) addCA(ca *localCA) {
	p.caMu.Lock()
	p.more = append(p.more, ca)
	p.caMu.Unlock()
}

// caPEMs is every CA's certificate, oldest first: what programs trust.
func (p *credProxy) caPEMs() []byte {
	p.caMu.RLock()
	defer p.caMu.RUnlock()
	out := slices.Clone(p.ca.pem)
	for _, ca := range p.more {
		out = append(out, ca.pem...)
	}
	return out
}

func newCredProxy(creds []*credential, expires time.Time) (*credProxy, error) {
	ca, err := newLocalCA(creds, expires)
	if err != nil {
		return nil, err
	}
	d := &net.Dialer{Timeout: 30 * time.Second, KeepAlive: 30 * time.Second}
	return &credProxy{
		creds: creds, nonce: randHex(16), ca: ca, dial: d.DialContext, expires: expires,
		upstream: &http.Transport{
			Proxy: nil, DialContext: d.DialContext, ForceAttemptHTTP2: true,
			TLSHandshakeTimeout: 15 * time.Second, IdleConnTimeout: 90 * time.Second,
		},
		used: map[string]int{}, warn: map[string]bool{},
	}, nil
}

func (p *credProxy) credsFor(hostport string) []*credential {
	var out []*credential
	for _, c := range p.creds {
		if c.matches(hostport) {
			out = append(out, c)
		}
	}
	return out
}

func (p *credProxy) authorized(r *http.Request) bool {
	user, pass, ok := parseBasic(r.Header.Get("Proxy-Authorization"))
	return ok && user == "prfect" && subtle.ConstantTimeCompare([]byte(pass), []byte(p.nonce)) == 1
}

// standIn is the placeholder a tool's own config holds in place of a secret
// prfect took over (prfect add netrc writes it). It belongs to no session,
// so the credential for the request's host fills in its header, replacing
// the header the tool built around the stand-in. standInFor keeps the
// secret's shape. A session's own placeholders (prfect_placeholder_<hex>)
// aren't stand-ins: a stand-in never has "_" after the marker.
const standIn = "prfect_placeholder"

var standInRe = regexp.MustCompile(`prfect_placeholder(?:[^_]|$)`)

// standInFor is the stand-in shaped like secret, for tools that check a
// token's form: its well-known prefix (keyPrefixes, never the secret's own
// characters), the marker, then x's to the secret's length.
func standInFor(secret string) string {
	s := ""
	for _, p := range keyPrefixes {
		if strings.HasPrefix(secret, p) {
			s = p
			break
		}
	}
	s += standIn
	if n := len(secret) - len(s); n > 0 {
		s += strings.Repeat("x", n)
	}
	return s
}

// isStandIn says whether v is a whole stand-in (one standInFor made).
func isStandIn(v string) bool { return standInRe.MatchString(v) }

// holdsStandIn says whether a header value carries the stand-in, as is or
// inside Basic auth.
func holdsStandIn(v string) bool {
	if standInRe.MatchString(v) {
		return true
	}
	u, pw, ok := parseBasic(v)
	return ok && standInRe.MatchString(u+":"+pw)
}

func parseBasic(h string) (user, pass string, ok bool) {
	scheme, val, _ := strings.Cut(h, " ")
	if !strings.EqualFold(scheme, "Basic") {
		return "", "", false
	}
	b, err := base64.StdEncoding.DecodeString(strings.TrimSpace(val))
	if err != nil {
		return "", "", false
	}
	return strings.Cut(string(b), ":")
}

func (p *credProxy) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	switch {
	case r.Method == http.MethodConnect:
		if !p.authorized(r) {
			w.Header().Set("Proxy-Authenticate", `Basic realm="prfect run"`)
			http.Error(w, "prfect run: proxy password required", http.StatusProxyAuthRequired)
			return
		}
		creds := p.credsFor(r.Host)
		switch {
		case len(creds) == 0:
			p.tunnel(w, r.Host)
		case !anyIntercepted(creds):
			p.bypassed(r.Host, creds, true)
			p.tunnel(w, r.Host)
		default:
			p.bypassed(r.Host, creds, false)
			// Only the ones lent through HTTPS_PROXY: one lent at its base
			// URL alone (intercept: false) isn't added here.
			p.intercept(w, r.Host, slices.DeleteFunc(slices.Clone(creds), func(c *credential) bool { return !c.intercepted() }))
		}
	case r.URL.IsAbs(): // plain http:// through the proxy: passed on, never given a secret
		if !p.authorized(r) {
			w.Header().Set("Proxy-Authenticate", `Basic realm="prfect run"`)
			http.Error(w, "prfect run: proxy password required", http.StatusProxyAuthRequired)
			return
		}
		if len(p.credsFor(r.URL.Host)) > 0 {
			p.note("plain:"+r.URL.Host, "not adding credentials to plain http://%s (use https)", r.URL.Host)
		}
		p.reverse(r.URL.Scheme, r.URL.Host, nil).ServeHTTP(w, r)
	default: // base URL mode: /<nonce>/<host>/<path>, or the GCE metadata server
		if pass, _, ok := gceHost(r.Host); ok {
			if !samePass(pass, p.nonce) {
				http.NotFound(w, r)
				return
			}
			p.serveRunGCE(w, r, r.URL.Path)
			return
		}
		rest, ok := strings.CutPrefix(r.URL.EscapedPath(), "/"+p.nonce+"/")
		if !ok {
			http.NotFound(w, r)
			return
		}
		if after, ok := strings.CutPrefix(rest, "gce"); ok && (after == "" || after[0] == '/') {
			p.serveRunGCE(w, r, after)
			return
		}
		host, r2, err := baseTarget(r, rest)
		if err != nil {
			http.Error(w, "prfect run: "+err.Error(), http.StatusBadRequest)
			return
		}
		creds := p.credsFor(host)
		if len(creds) == 0 {
			http.Error(w, "prfect run: "+host+" isn't one of this run's credential hosts", http.StatusForbidden)
			return
		}
		p.reverse("https", host, creds).ServeHTTP(w, r2)
	}
}

// serveRunGCE: the metadata server, for a run's own Google credential.
func (p *credProxy) serveRunGCE(w http.ResponseWriter, r *http.Request, path string) {
	c := gceCred(p.creds)
	if c == nil {
		http.Error(w, "prfect run: this run has no Google credential", http.StatusNotFound)
		return
	}
	p.serveGCE(w, r, path, c.project(), func() (*credential, error) { return c, nil })
}

// baseTarget splits a base-URL path after the password, "<host>/<path>"
// (still percent-encoded), into the real host and the request to send it.
// The host may be "aws" or "aws=<prefix>" (sigv4.go).
func baseTarget(r *http.Request, rest string) (string, *http.Request, error) {
	host, path, _ := strings.Cut(rest, "/")
	if h, ok, err := awsBaseHost(host, r); err != nil {
		return "", nil, err
	} else if ok {
		host = h
	}
	r2 := r.Clone(r.Context())
	r2.URL.RawPath = "/" + path
	p, err := url.PathUnescape(r2.URL.RawPath)
	if err != nil {
		return "", nil, err
	}
	r2.URL.Path = p
	return host, r2, nil
}

// reverse forwards to scheme://host, adding creds (nil: add nothing).
func (p *credProxy) reverse(scheme, host string, creds []*credential) *httputil.ReverseProxy {
	return &httputil.ReverseProxy{
		Rewrite: func(pr *httputil.ProxyRequest) {
			pr.Out.URL.Scheme, pr.Out.URL.Host, pr.Out.Host = scheme, host, host
			if len(creds) > 0 {
				p.inject(pr.Out, creds)
			}
		},
		Transport:     failTransport{p.upstream},
		FlushInterval: -1, // stream (server-sent events, long polls)
		ModifyResponse: func(resp *http.Response) error {
			if len(creds) == 1 && (creds[0].Sign != signOAuth || resp.Request.Context().Value(oauthUsedKey{}) != nil) {
				switch {
				case resp.StatusCode == http.StatusUnauthorized && isWranglerTokenProbe(creds[0], resp.Request):
					// Wrangler probes API-token type even when the bearer
					// is OAuth. Forward the response without dropping a valid login.
				case resp.StatusCode == http.StatusUnauthorized:
					if creds[0].Sign == signOAuth {
						p.refusedOAuth(creds[0], resp.Request) // revoked early, perhaps: the next request refreshes
					}
					p.result(creds[0], fmt.Errorf("%s answered 401 %s", host, strings.TrimSpace(resp.Header.Get("WWW-Authenticate"))))
				case resp.StatusCode < 300:
					p.result(creds[0], nil)
				}
			}
			scrubHeaders(resp, creds)
			return nil
		},
		ErrorHandler: func(w http.ResponseWriter, r *http.Request, err error) {
			var na *errNotAllowed
			if errors.As(err, &na) {
				writeNotAllowed(w, na)
				return
			}
			if errors.Is(err, errExpired) {
				http.Error(w, "prfect run: "+err.Error(), http.StatusForbidden)
				return
			}
			http.Error(w, "prfect run: "+host+": "+err.Error(), http.StatusBadGateway)
		},
	}
}

var errExpired = errors.New("this run's access to the credential has expired")

type oauthUsedKey struct{}

// sentKey holds what inject put in a request in place of placeholders: the
// secret, or the token made from it.
type sentKey struct{}

type sentSecret struct{ value, placeholder string }

func noteSent(r *http.Request, value, placeholder string) {
	if value == "" {
		return
	}
	sent, _ := r.Context().Value(sentKey{}).([]sentSecret)
	*r = *r.WithContext(context.WithValue(r.Context(), sentKey{}, append(slices.Clone(sent), sentSecret{value, placeholder})))
}

// scrubHeaders: an API that echoes a key back in its headers doesn't hand it
// to the command: neither the vault's secret nor the token sent for it (an
// OAuth access token, a JWT, an AWS session token).
func scrubHeaders(resp *http.Response, creds []*credential) {
	sent, _ := resp.Request.Context().Value(sentKey{}).([]sentSecret)
	sent = slices.Clone(sent)
	for _, c := range creds {
		sent = append(sent, sentSecret{c.Secret, c.placeholder})
	}
	var pairs []string
	for _, s := range sent {
		pairs = append(pairs, s.value, s.placeholder)
		if q := url.QueryEscape(s.value); q != s.value { // a redirect that keeps the query
			pairs = append(pairs, q, s.placeholder)
		}
	}
	clean := strings.NewReplacer(pairs...)
	for _, vs := range resp.Header {
		for i, v := range vs {
			vs[i] = clean.Replace(v)
		}
	}
}

// inject swaps each credential's placeholder for its secret in the request's
// headers (Basic auth included) and query, and adds its header if missing.
func (p *credProxy) inject(r *http.Request, creds []*credential) {
	if !p.expires.IsZero() && time.Now().After(p.expires) {
		// The transport refuses a request with this set; see expiredTransport.
		*r = *r.WithContext(context.WithValue(r.Context(), expiredKey{}, true))
		return
	}
	for _, c := range creds {
		if len(c.rules) > 0 && needsCredential(r, c.placeholder, c.Header) {
			if err := c.permits(r); err != nil {
				*r = *r.WithContext(context.WithValue(r.Context(), failKey{}, err))
				return
			}
		}
		if c.Sign == signAWS {
			// Signed with its placeholder: in the Authorization header, or
			// a presigned URL's X-Amz-Credential (refused by resignAWS).
			if !strings.Contains(r.Header.Get("Authorization"), c.placeholder) && !strings.Contains(r.URL.Query().Get("X-Amz-Credential"), c.placeholder) {
				continue
			}
			if err := resignAWS(r, c); err != nil {
				*r = *r.WithContext(context.WithValue(r.Context(), failKey{}, err))
				return
			}
			noteSent(r, c.AWSSessionToken, c.placeholder)
			p.count(c, r)
			continue
		}
		secret := c.Secret
		if c.Sign == signJWT {
			tok, err := p.mintJWT(c)
			if err != nil {
				*r = *r.WithContext(context.WithValue(r.Context(), failKey{}, fmt.Errorf("%s: minting its token: %v", c.name, err)))
				return
			}
			secret = tok
		}
		if c.Sign == signOAuth {
			if !needsCredential(r, c.placeholder, c.Header) {
				continue
			}
			*r = *r.WithContext(context.WithValue(r.Context(), oauthUsedKey{}, true))
			tok, err := p.oauthToken(r.Context(), c)
			if err != nil {
				*r = *r.WithContext(context.WithValue(r.Context(), failKey{}, err))
				return
			}
			secret = tok
		}
		used := false
		for k, vs := range r.Header {
			for i, v := range vs {
				if strings.Contains(v, c.placeholder) {
					r.Header[k][i], used = strings.ReplaceAll(v, c.placeholder, secret), true
				} else if k == "Authorization" {
					if u, pw, ok := parseBasic(v); ok && strings.Contains(u+":"+pw, c.placeholder) {
						up := strings.ReplaceAll(u+":"+pw, c.placeholder, secret)
						r.Header[k][i], used = "Basic "+base64.StdEncoding.EncodeToString([]byte(up)), true
					}
				}
			}
		}
		if strings.Contains(r.URL.RawQuery, c.placeholder) {
			r.URL.RawQuery, used = strings.ReplaceAll(r.URL.RawQuery, c.placeholder, url.QueryEscape(secret)), true
		}
		if c.Header != "" {
			name, tmpl, _ := strings.Cut(c.Header, ":")
			if v := r.Header.Get(name); v == "" || holdsStandIn(v) {
				r.Header.Set(name, strings.TrimSpace(strings.ReplaceAll(tmpl, "{secret}", secret)))
				used = true
			}
		}
		if used {
			noteSent(r, secret, c.placeholder)
			p.count(c, r)
		}
	}
}

func (p *credProxy) count(c *credential, r *http.Request) {
	p.mu.Lock()
	p.used[c.name+" → "+r.URL.Host]++
	p.mu.Unlock()
	if p.verbose {
		log.Printf("%s %s %s://%s%s", dimStyle.Render("prfect run:"), c.name, r.Method, r.URL.Host, r.URL.Path)
	}
}

// failKey marks a request inject couldn't prepare (a signature it couldn't
// make): failTransport refuses it with this error, never sending it.
type failKey struct{}

type failTransport struct{ http.RoundTripper }

func (t failTransport) RoundTrip(r *http.Request) (*http.Response, error) {
	if err, ok := r.Context().Value(failKey{}).(error); ok {
		return nil, err
	}
	return t.RoundTripper.RoundTrip(r)
}

type expiredKey struct{}

// expiredTransport refuses requests inject marked as past the deadline.
type expiredTransport struct{ http.RoundTripper }

func (t expiredTransport) RoundTrip(r *http.Request) (*http.Response, error) {
	if r.Context().Value(expiredKey{}) != nil {
		return nil, errExpired
	}
	return t.RoundTripper.RoundTrip(r)
}

func (p *credProxy) note(key, format string, args ...any) {
	p.mu.Lock()
	seen := p.warn[key]
	p.warn[key] = true
	p.mu.Unlock()
	if !seen {
		warnf("prfect run: "+format, args...)
	}
}

func hijack(w http.ResponseWriter) (net.Conn, *bufio.ReadWriter, error) {
	conn, rw, err := http.NewResponseController(w).Hijack()
	if err != nil {
		http.Error(w, "prfect run: can't take over the connection", http.StatusInternalServerError)
		return nil, nil, err
	}
	if _, err := conn.Write([]byte("HTTP/1.1 200 Connection established\r\n\r\n")); err != nil {
		conn.Close()
		return nil, nil, err
	}
	return conn, rw, nil
}

// tunnel passes a CONNECT straight through: hosts without a credential.
func (p *credProxy) tunnel(w http.ResponseWriter, hostport string) {
	up, err := p.dial(context.Background(), "tcp", hostport)
	if err != nil {
		http.Error(w, "prfect run: "+err.Error(), http.StatusBadGateway)
		return
	}
	conn, rw, err := hijack(w)
	if err != nil {
		up.Close()
		return
	}
	go func() {
		io.Copy(up, rw.Reader)
		if cw, ok := up.(interface{ CloseWrite() error }); ok {
			cw.CloseWrite()
		}
	}()
	io.Copy(conn, up)
	conn.Close()
	up.Close()
}

// intercept terminates TLS for a credential host and serves the requests
// inside it, adding the credential on the way out.
func (p *credProxy) intercept(w http.ResponseWriter, hostport string, creds []*credential) {
	p.interceptWith(w, hostport, func(target string) http.Handler { return p.reverse("https", target, creds) })
}

// interceptWith terminates TLS for hostport with a leaf from the run's CA and
// serves what's inside with the handler made for the upstream target (the
// session broker, rex.go, decides per request which credentials to add).
func (p *credProxy) interceptWith(w http.ResponseWriter, hostport string, handler func(target string) http.Handler) {
	host, port := splitHostPort(hostport)
	cert, err := p.caFor(host).leaf(host)
	if err != nil {
		http.Error(w, "prfect run: "+err.Error(), http.StatusInternalServerError)
		return
	}
	conn, rw, err := hijack(w)
	if err != nil {
		return
	}
	target := host
	if port != "443" {
		target = net.JoinHostPort(host, port)
	}
	tconn := tls.Server(&bufConn{Conn: conn, r: rw.Reader}, &tls.Config{
		Certificates: []tls.Certificate{*cert}, NextProtos: []string{"http/1.1"}, MinVersion: tls.VersionTLS12,
	})
	srv := &http.Server{Handler: handler(target), ReadHeaderTimeout: time.Minute, ErrorLog: log.New(io.Discard, "", 0)}
	srv.Serve(newOneConnListener(tconn))
}

type bufConn struct {
	net.Conn
	r *bufio.Reader
}

func (c *bufConn) Read(b []byte) (int, error) { return c.r.Read(b) }

// oneConnListener hands http.Server a single connection, then blocks until
// that connection closes so Serve returns.
type oneConnListener struct {
	c    net.Conn
	once sync.Once
	done chan struct{}
}

func newOneConnListener(c net.Conn) *oneConnListener {
	return &oneConnListener{c: c, done: make(chan struct{})}
}

func (l *oneConnListener) Accept() (net.Conn, error) {
	var c net.Conn
	l.once.Do(func() { c = &closeNotifyConn{Conn: l.c, done: l.done} })
	if c != nil {
		return c, nil
	}
	<-l.done
	return nil, net.ErrClosed
}
func (l *oneConnListener) Close() error   { return nil }
func (l *oneConnListener) Addr() net.Addr { return l.c.LocalAddr() }

type closeNotifyConn struct {
	net.Conn
	done chan struct{}
	once sync.Once
}

func (c *closeNotifyConn) Close() error {
	c.once.Do(func() { close(c.done) })
	return c.Conn.Close()
}

// ---- a CA for this run only ----

// localCA lives in memory and dies with the process. It's name-constrained
// to the hosts of the credentials it intercepts, so even if a command trusted it beyond this run
// it couldn't vouch for any other site. Its keys are P-384, past the 256-bit
// curves the NSA advisory flags (POST-QUANTUM.md).
type localCA struct {
	cert   *x509.Certificate
	key    *ecdsa.PrivateKey
	pem    []byte
	mu     sync.Mutex
	leaves map[string]*tls.Certificate
}

func newLocalCA(creds []*credential, expires time.Time) (*localCA, error) {
	key, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	if err != nil {
		return nil, err
	}
	var domains []string
	for _, c := range creds {
		if !c.intercepted() {
			continue // lent by base URL: the CA never vouches for its hosts
		}
		for _, h := range c.Hosts {
			h, _ := splitHostPort(h)
			domains = append(domains, strings.TrimPrefix(h, "*."))
		}
	}
	sort.Strings(domains)
	domains = slices.Compact(domains)
	if len(domains) == 0 {
		// No constraint at all would mean every name: ".invalid" is reserved
		// (RFC 6761), so this CA can vouch for nothing real.
		domains = []string{"invalid"}
	}
	notAfter := time.Now().Add(30 * 24 * time.Hour) // no limit: until the command exits (the key dies with the process)
	if !expires.IsZero() {
		notAfter = expires.Add(time.Hour)
	}
	_, all4, _ := net.ParseCIDR("0.0.0.0/0")
	_, all6, _ := net.ParseCIDR("::/0")
	tmpl := &x509.Certificate{
		SerialNumber:                serial(),
		Subject:                     pkix.Name{CommonName: "prfect run (this run only)"},
		NotBefore:                   time.Now().Add(-time.Minute),
		NotAfter:                    notAfter,
		KeyUsage:                    x509.KeyUsageCertSign,
		BasicConstraintsValid:       true,
		IsCA:                        true,
		MaxPathLenZero:              true,
		PermittedDNSDomainsCritical: true,
		PermittedDNSDomains:         domains,
		ExcludedIPRanges:            []*net.IPNet{all4, all6},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		return nil, err
	}
	cert, _ := x509.ParseCertificate(der)
	return &localCA{cert: cert, key: key, pem: pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), leaves: map[string]*tls.Certificate{}}, nil
}

func serial() *big.Int {
	n, _ := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 120))
	return n
}

// covers says whether the CA's name constraints allow a leaf for host.
func (ca *localCA) covers(host string) bool {
	host = strings.ToLower(host)
	for _, d := range ca.cert.PermittedDNSDomains {
		if host == d || strings.HasSuffix(host, "."+d) {
			return true
		}
	}
	return false
}

func (ca *localCA) leaf(host string) (*tls.Certificate, error) {
	ca.mu.Lock()
	defer ca.mu.Unlock()
	if c := ca.leaves[host]; c != nil {
		return c, nil
	}
	key, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	if err != nil {
		return nil, err
	}
	tmpl := &x509.Certificate{
		SerialNumber: serial(),
		Subject:      pkix.Name{CommonName: host},
		DNSNames:     []string{host},
		NotBefore:    time.Now().Add(-time.Minute),
		NotAfter:     ca.cert.NotAfter,
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, ca.cert, &key.PublicKey, ca.key)
	if err != nil {
		return nil, err
	}
	c := &tls.Certificate{Certificate: [][]byte{der, ca.cert.Raw}, PrivateKey: key}
	ca.leaves[host] = c
	return c, nil
}

// systemRoots finds a PEM bundle of the usual roots, to which SSL_CERT_FILE
// and friends add this run's CA: they replace the trust store rather than
// add to it, and other hosts must keep working.
func systemRoots() []byte {
	for _, f := range []string{os.Getenv("SSL_CERT_FILE"), "/etc/ssl/cert.pem", "/etc/ssl/certs/ca-certificates.crt",
		"/etc/pki/tls/certs/ca-bundle.crt", "/etc/ssl/ca-bundle.pem", "/usr/local/etc/openssl/cert.pem"} {
		if f == "" {
			continue
		}
		if b, err := os.ReadFile(f); err == nil && len(b) > 0 {
			return b
		}
	}
	return nil
}

// ---- the command ----

// session is a running proxy plus the files and variables a command needs.
type runSession struct {
	proxy  *credProxy
	lns    []net.Listener
	gh     net.Listener // gh's socket (ghsock.go), nil without a GitHub credential
	ghCfg  string       // its GH_CONFIG_DIR
	dir    string       // CA files and the Docker env file; removed at the end
	env    []string
	docker *dockerSetup
	track  *runTracker  // the record `prfect runs` reads
	report *runReporter // what your tab sees (and can stop)
}

// dockerSetup is what `docker run` needs to use the proxy from a container.
type dockerSetup struct {
	envFile, bundle string // bundle: "" when no credential is intercepted, so nothing is mounted
}

const containerBundle = "/etc/ssl/certs/ca-certificates.crt" // Debian, Ubuntu and Alpine's bundle; SSL_CERT_FILE covers the rest

func (d *dockerSetup) args() []string {
	if d.bundle == "" {
		return []string{"--env-file", d.envFile}
	}
	return []string{"--env-file", d.envFile, "-v", d.bundle + ":" + containerBundle + ":ro"}
}

// dockerHost is where containers reach this machine. Docker Desktop and
// OrbStack forward host.docker.internal to the host's 127.0.0.1, so the
// proxy's usual listener is enough there. On Linux the proxy also listens on
// docker0's address (still behind the run's password).
func dockerHost() (listen, host string, err error) {
	if runtime.GOOS != "linux" {
		return "", "host.docker.internal", nil
	}
	ifi, err := net.InterfaceByName("docker0")
	if err != nil {
		return "", "", fmt.Errorf("--docker: no docker0 interface (is Docker running?): %v", err)
	}
	addrs, _ := ifi.Addrs()
	for _, a := range addrs {
		if n, ok := a.(*net.IPNet); ok && n.IP.To4() != nil {
			return n.IP.String() + ":0", n.IP.String(), nil
		}
	}
	return "", "", errors.New("--docker: docker0 has no IPv4 address")
}

func startRunSession(creds []*credential, expires time.Time, verbose, docker bool) (*runSession, error) {
	p, err := newCredProxy(creds, expires)
	if err != nil {
		return nil, err
	}
	p.verbose = verbose
	p.upstream = expiredTransport{p.upstream}
	s := &runSession{proxy: p}
	serve := func(addr string) (net.Listener, error) {
		ln, err := net.Listen("tcp", addr)
		if err != nil {
			return nil, err
		}
		s.lns = append(s.lns, ln)
		go (&http.Server{Handler: p, ReadHeaderTimeout: time.Minute, ErrorLog: log.New(io.Discard, "", 0)}).Serve(ln)
		return ln, nil
	}
	ln, err := serve("127.0.0.1:0")
	if err != nil {
		return nil, err
	}
	if s.dir, err = newCADir("run"); err != nil {
		s.close()
		return nil, err
	}
	// Only credentials lent through HTTPS_PROXY need the run's CA. With
	// every one lent by base URL, nothing has to trust a certificate: no
	// CA files, no SSL_CERT_FILE and friends, no bundle in containers.
	needCA := anyIntercepted(creds)
	caFile, bundle := filepath.Join(s.dir, "ca.pem"), filepath.Join(s.dir, "bundle.pem")
	if needCA {
		roots := systemRoots()
		if roots == nil {
			warnf("prfect run: no system CA bundle found, so tools that read SSL_CERT_FILE may reject other hosts")
		}
		os.WriteFile(caFile, p.ca.pem, 0o644)
		os.WriteFile(bundle, append(append(roots, '\n'), p.ca.pem...), 0o644)
	}

	// The variables for a command at addr that trusts the CA bundle at ca.
	gcloudDir := ""
	if gceCred(creds) != nil {
		gcloudDir = filepath.Join(s.dir, "gcloud") // empty: your own gcloud login isn't found first
		os.Mkdir(gcloudDir, 0o700)
	}
	vars := func(addr, ca, extraNoProxy string, local bool) []string {
		proxyURL := fmt.Sprintf("http://prfect:%s@%s", p.nonce, addr)
		base := fmt.Sprintf("http://%s/%s", addr, p.nonce)
		// Yours too: whatever you keep off proxies (local services, a
		// corporate network) stays off prfect's.
		noProxy := mergeNoProxy("localhost,.localhost,127.0.0.1,::1"+extraNoProxy, yourNoProxy())
		env := []string{
			"HTTPS_PROXY=" + proxyURL, "https_proxy=" + proxyURL, "HTTP_PROXY=" + proxyURL, "http_proxy=" + proxyURL,
			"NO_PROXY=" + noProxy, "no_proxy=" + noProxy,
			"NODE_USE_ENV_PROXY=1", "PRFECT_RUN_BASE=" + base,
		}
		if needCA {
			env = append(env, "SSL_CERT_FILE="+ca, "CURL_CA_BUNDLE="+ca, "REQUESTS_CA_BUNDLE="+ca, "GIT_SSL_CAINFO="+ca, "AWS_CA_BUNDLE="+ca)
		}
		for _, c := range creds {
			if c.Sign == signAWS {
				env = append(env, awsEnv(c, base)...)
				continue
			}
			if c.Sign == signGoogle {
				if c == gceCred(creds) { // one metadata server: the first Google credential
					env = append(env, gceEnv(c.project(), addr, p.nonce, "", local, map[bool]string{true: gcloudDir}[local])...)
				}
				continue
			}
			if c.Env != "" {
				env = append(env, tokenEnv(c.Env, c.placeholder)...)
			}
			if c.BaseURLEnv != "" {
				u, _ := url.Parse(c.BaseURL)
				env = append(env, c.BaseURLEnv+"="+base+"/"+u.Host+u.Path)
			}
		}
		return env
	}
	s.env = vars(ln.Addr().String(), bundle, "", true)
	// gh goes over its own socket, without the CA. Not in containers: a
	// Unix socket doesn't reach one through Docker Desktop's VM.
	if len(p.credsFor(ghAPIHost)) > 0 {
		if s.gh, s.ghCfg, err = listenGH("run\x00"+p.nonce, http.HandlerFunc(p.serveGH)); err != nil {
			warnf("prfect run: gh goes through HTTPS_PROXY: no socket for it (%v)", err)
		} else {
			s.env = append(s.env, ghSockEnv(s.ghCfg)...)
		}
	}
	if needCA {
		s.env = append(s.env, "NODE_EXTRA_CA_CERTS="+caFile, "PRFECT_RUN_CA="+caFile)
	}

	if docker {
		listen, host, err := dockerHost()
		if err != nil {
			s.close()
			return nil, err
		}
		addr := ln.Addr().String()
		if listen != "" {
			dl, err := serve(listen)
			if err != nil {
				s.close()
				return nil, fmt.Errorf("--docker: %v", err)
			}
			addr = dl.Addr().String()
		}
		_, port, _ := net.SplitHostPort(addr)
		cenv := vars(net.JoinHostPort(host, port), containerBundle, ","+host, false)
		s.docker = &dockerSetup{envFile: filepath.Join(s.dir, "docker.env")}
		if needCA {
			cenv = append(cenv, "NODE_EXTRA_CA_CERTS="+containerBundle)
			s.docker.bundle = bundle
		}
		// --env-file: KEY=VALUE per line, no quoting. It holds the run's proxy
		// password and placeholders, never a secret.
		if err := os.WriteFile(s.docker.envFile, []byte(strings.Join(cenv, "\n")+"\n"), 0o600); err != nil {
			s.close()
			return nil, err
		}
		s.env = append(s.env, "PRFECT_DOCKER_ENV="+s.docker.envFile, "PRFECT_DOCKER_ARGS="+strings.Join(s.docker.args(), " "))
		if needCA {
			s.env = append(s.env, "PRFECT_DOCKER_CA_BUNDLE="+bundle)
		}
	}
	return s, nil
}

func (s *runSession) close() {
	s.report.close()
	s.track.close()
	for _, ln := range s.lns {
		ln.Close()
	}
	if s.gh != nil {
		closeGH(s.gh, s.ghCfg)
	}
	if s.dir != "" {
		os.RemoveAll(s.dir)
	}
}

// withDockerArgs adds the env file and CA mount to `docker run …` (also
// `docker container run`, podman and nerdctl). Anything else is left alone:
// it can use $PRFECT_DOCKER_ENV and $PRFECT_DOCKER_CA_BUNDLE itself.
func withDockerArgs(args []string, d *dockerSetup) ([]string, bool) {
	if len(args) < 2 || !slices.Contains([]string{"docker", "podman", "nerdctl"}, filepath.Base(args[0])) {
		return args, false
	}
	i := 1
	if args[i] == "container" && len(args) > 2 {
		i++
	}
	if args[i] != "run" && args[i] != "create" {
		return args, false
	}
	out := append([]string{}, args[:i+1]...)
	out = append(out, d.args()...)
	return append(out, args[i+1:]...), true
}

// summary says where each secret went, so a surprise shows up.
func (s *runSession) summary() {
	s.proxy.mu.Lock()
	defer s.proxy.mu.Unlock()
	keys := make([]string, 0, len(s.proxy.used))
	for k := range s.proxy.used {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, k := range keys {
		n := s.proxy.used[k]
		notef("%s", dimStyle.Render(fmt.Sprintf("prfect run: %s: %d request%s", k, n, map[bool]string{true: "", false: "s"}[n == 1])))
	}
}

// mergeEnv overrides base with extra, by variable name.
func mergeEnv(base, extra []string) []string {
	set := map[string]bool{}
	for _, kv := range extra {
		k, _, _ := strings.Cut(kv, "=")
		set[k] = true
	}
	out := make([]string, 0, len(base)+len(extra))
	for _, kv := range base {
		if k, _, _ := strings.Cut(kv, "="); !set[k] {
			out = append(out, kv)
		}
	}
	return append(out, extra...)
}

const credentialSetKind = "credential-set"

// parseCredentialSet reads a set's member ids. The tab approves a set and its
// members in one dialog, then hands over each member as it's asked for.
func parseCredentialSet(id int64, content []byte) ([]int64, error) {
	var set struct {
		V       int     `json:"v"`
		Members []int64 `json:"members"`
	}
	if err := json.Unmarshal(content, &set); err != nil || set.V != 1 {
		return nil, fmt.Errorf("#%d: not a valid credential set", id)
	}
	if len(set.Members) == 0 {
		return nil, fmt.Errorf("#%d: the credential set is empty", id)
	}
	return set.Members, nil
}

// serveFor is how long the proxy lasts when nothing else ends it: no command
// to wrap, or a detached container. A wrapped command needs no limit: the
// proxy, CA, password and placeholders all end when it exits.
const serveFor = time.Hour

// parseFor reads --for: anything time.ParseDuration takes (90m, 6h, 1h30m),
// plus whole days (2d).
func parseFor(v string) (time.Duration, error) {
	if v == "" {
		return 0, nil
	}
	if n, ok := strings.CutSuffix(v, "d"); ok {
		if days, err := strconv.Atoi(n); err == nil && days > 0 {
			return time.Duration(days) * 24 * time.Hour, nil
		}
	}
	d, err := time.ParseDuration(v)
	if err != nil || d <= 0 {
		return 0, fmt.Errorf("--for %q: give a length like 30m, 6h, 1h30m or 2d", v)
	}
	return d, nil
}

// dockerValueFlags take a separate value, so the word after them isn't the image.
var dockerValueFlags = map[string]bool{
	"-e": true, "--env": true, "--env-file": true, "-v": true, "--volume": true, "--mount": true, "-p": true, "--publish": true,
	"--name": true, "-w": true, "--workdir": true, "-u": true, "--user": true, "--network": true, "--net": true,
	"--entrypoint": true, "-l": true, "--label": true, "--platform": true, "--add-host": true, "-h": true, "--hostname": true,
	"--cpus": true, "-m": true, "--memory": true, "--restart": true, "--pull": true, "--cap-add": true, "--cap-drop": true,
	"--device": true, "--dns": true, "--expose": true, "--gpus": true, "--ipc": true, "--pid": true, "--runtime": true,
	"--security-opt": true, "--shm-size": true, "--stop-signal": true, "--tmpfs": true, "--ulimit": true,
	"--log-driver": true, "--log-opt": true, "--cidfile": true, "--health-cmd": true, "--init-path": true,
}

// detachedDocker reports whether args is a `docker run` that detaches (-d),
// whose CLI exits while the container keeps running. Only the options before
// the image count: `docker run img ls -d` doesn't detach.
func detachedDocker(args []string) bool {
	if len(args) < 3 || !slices.Contains([]string{"docker", "podman", "nerdctl"}, filepath.Base(args[0])) {
		return false
	}
	i := 1
	if args[i] == "container" {
		i++
	}
	if i >= len(args) || args[i] != "run" {
		return false
	}
	for i++; i < len(args); i++ {
		a := args[i]
		switch {
		case a == "--":
			return false
		case a == "-d" || a == "--detach" || a == "--detach=true":
			return true
		case len(a) > 2 && a[0] == '-' && a[1] != '-' && strings.Trim(a[1:], "ditP") == "" && strings.Contains(a, "d"):
			return true // -dit, -itd
		case dockerValueFlags[a]:
			i++ // its value
		case !strings.HasPrefix(a, "-"):
			return false // the image: the rest is the container's command
		}
	}
	return false
}

func runCommand() *cobra.Command {
	c := &cobra.Command{
		Use:   "run --cred <id> [flags] [--] [command...]",
		Short: "Run a command that can use a vault credential without seeing it",
		Long: `Run a command with a credential from your vault, without giving it the
secret. Your prfect tab approves the credential; the command gets a
placeholder instead (in the credential's env variable) and a proxy on
127.0.0.1 that swaps in the real secret, only on requests to the
credential's hosts, over HTTPS. Anywhere else the placeholder is useless.

--cred takes a credential or a credential set (approved together).

The credentials work until the command exits; --for sets a limit (30m, 6h,
2d). With no command, the proxy prints the variables to use it from another
shell and serves for --for, 1h by default.

--docker lets containers use it too: ` + "`docker run`" + ` gets an env file and the
CA bundle added; other tools can use $PRFECT_DOCKER_ENV and
$PRFECT_DOCKER_CA_BUNDLE. A detached container (docker run -d) keeps the
proxy up for --for, 1h by default.

Make credentials with “+ New credential” in the vault. See
https://github.com/vanpelt/sparky/blob/main/tools/prfect/docs/RUN.md.`,
		Example: `prfect run --cred 12 -- gh api user
prfect run --cred 14 -- python agent.py              # 14: a credential set
prfect run --cred 12 --docker -- docker run --rm my-image
eval "$(prfect run --cred 12 --for 6h)"              # no command: print exports, keep serving`,
		GroupID: "vault",
	}
	f := c.Flags()
	f.SetInterspersed(false) // everything after the command's name is the command's
	server := serverFlag(c)
	ids := f.StringSlice("cred", nil, "credential or credential set id (repeat for more)")
	forFlag := f.String("for", "", "stop after this long: 30m, 6h, 1h30m, 2d (default: when the command exits; 1h with no command)")
	docker := f.Bool("docker", false, "let containers use the proxy too (docker run gets the env file and CA)")
	verbose := f.BoolP("verbose", "v", false, "log each request a credential is added to")
	browser := f.Bool("browser", true, "open prfect in your browser if no tab is open")
	c.Run = func(_ *cobra.Command, args []string) {
		if len(*ids) == 0 {
			log.Fatal("give a credential: `prfect run --cred <id> -- command`")
		}
		limit, err := parseFor(*forFlag)
		if err != nil {
			log.Fatal(err)
		}
		detached := *docker && detachedDocker(args)
		if limit == 0 && (len(args) == 0 || detached) {
			limit = serveFor // nothing else would end it
		}
		credIDs := parseIDs(*ids)
		shown := "prfect run"
		for _, id := range credIDs {
			shown += " --cred " + strconv.FormatInt(id, 10)
		}
		if *forFlag != "" {
			shown += " --for " + *forFlag
		}
		if *docker {
			shown += " --docker"
		}
		if len(args) > 0 {
			shown += " -- " + strings.Join(args, " ")
		}
		if len(shown) > 200 {
			shown = shown[:200] + "…"
		}

		link, err := startPairing(strings.TrimRight(*server, "/"), shown, credIDs, *browser)
		if err != nil {
			log.Fatal(err)
		}
		fatal := func(format string, a ...any) { link.close(); log.Fatalf(format, a...) }
		var creds []*credential
		seen := map[int64]bool{}
		// The tab shows how long the run asks for: limit, or 0 for "until it exits".
		from := map[int64]string{} // where the tab says each item lives
		open := func(id int64) (SealMeta, []byte) {
			meta, content, f, err := link.openFrom(id, limit)
			if err != nil {
				fatal("#%d: %v", id, err)
			}
			from[id] = f
			return meta, content
		}
		addCred := func(id int64, meta SealMeta, content []byte) {
			if seen[id] {
				return
			}
			seen[id] = true
			cr, err := parseCredential(id, meta, content)
			if err != nil {
				fatal("%v", err)
			}
			cr.from = from[id]
			creds = append(creds, cr)
		}
		for _, id := range credIDs {
			meta, content := open(id)
			if meta.Kind != credentialSetKind {
				addCred(id, meta, content)
				continue
			}
			members, err := parseCredentialSet(id, content)
			if err != nil {
				fatal("%v", err)
			}
			notef("%s %s", dimStyle.Render("set"), boldStyle.Render(meta.Name))
			for _, m := range members { // approved with the set: no more prompts
				if !seen[m] {
					mm, mc := open(m)
					addCred(m, mm, mc)
				}
			}
		}
		token, dev := link.c.token, link.dev
		link.close() // the secrets are in memory; the tab is done
		creds, dropped := preferOwn(creds)
		for _, d := range dropped {
			notef("%s %s from %s: your own %s replaces it", dimStyle.Render("skipping"), boldStyle.Render(d[0].name), d[0].from, boldStyle.Render(d[1].name))
		}
		var expires time.Time
		if limit > 0 {
			expires = time.Now().Add(limit)
		}
		s, err := startRunSession(creds, expires, *verbose, *docker)
		if err == nil {
			s.proxy.enableOAuthReseal(strings.TrimRight(*server, "/"), func(f string, a ...any) { log.Printf("prfect run: "+f, a...) })
		}
		if err != nil {
			log.Fatal(err)
		}
		defer s.close()
		rec := runRecord{Expires: expires, Mode: "command", Command: strings.Join(args, " "), Server: strings.TrimRight(*server, "/")}
		switch {
		case len(args) == 0:
			rec.Mode = "serve"
		case detached:
			rec.Mode = "detached"
		}
		if len(rec.Command) > 200 {
			rec.Command = rec.Command[:200] + "…"
		}
		for _, cr := range creds {
			rec.Creds = append(rec.Creds, runCred{ID: cr.id, Name: cr.name, Hosts: cr.Hosts})
		}
		s.track = trackRun(s.proxy, rec)
		rec.PID, rec.Started = os.Getpid(), time.Now().Truncate(time.Second)
		s.report = startReporter(strings.TrimRight(*server, "/"), token, dev, func() runRecord {
			r := rec
			r.Used = s.proxy.usage()
			return r
		})
		for _, cr := range creds {
			notef("%s %s for %s %s", okStyle.Render("✓"), boldStyle.Render(cr.name), strings.Join(cr.Hosts, ", "),
				dimStyle.Render(map[bool]string{true: "as $" + cr.Env, false: "as a header"}[cr.Env != ""]))
		}
		if limit > 0 {
			notef("%s", dimStyle.Render(fmt.Sprintf("usable until %s (%s)", expires.Format("15:04"), shortDur(limit))))
		} else {
			notef("%s", dimStyle.Render("usable until the command exits"))
		}

		sig := make(chan os.Signal, 2)
		signal.Notify(sig, os.Interrupt, syscall.SIGTERM, syscall.SIGHUP)
		go func() { // Stop in the tab: the same as `prfect runs stop`
			<-s.report.stopped
			notef("%s", warnStyle.Render("prfect run: stopped from your prfect tab"))
			select {
			case sig <- syscall.SIGTERM:
			default:
			}
		}()
		hold := func(why string) { // keep serving until the limit or Ctrl-C
			notef("%s Serving until %s (Ctrl-C to stop sooner).", why, expires.Format("15:04"))
			select {
			case <-sig:
			case <-time.After(time.Until(expires)):
			}
			s.summary()
		}
		if len(args) == 0 {
			for _, kv := range s.env {
				k, v, _ := strings.Cut(kv, "=")
				fmt.Printf("export %s=%s\n", k, shellQuote(v))
			}
			hold("Anything with these variables can use the credentials.")
			return
		}

		if *docker {
			if a, ok := withDockerArgs(args, s.docker); ok {
				args = a
			} else {
				notef("%s", dimStyle.Render("--docker: not a `docker run`, so pass $PRFECT_DOCKER_ARGS (or $PRFECT_DOCKER_ENV and $PRFECT_DOCKER_CA_BUNDLE) yourself"))
			}
		}
		cmd := exec.Command(args[0], args[1:]...)
		cmd.Stdin, cmd.Stdout, cmd.Stderr = os.Stdin, os.Stdout, os.Stderr
		cmd.Env = mergeEnv(os.Environ(), s.env)
		if err := cmd.Start(); err != nil {
			s.close()
			log.Fatal(err)
		}
		forward := make(chan struct{})
		go func() {
			for {
				select {
				case v := <-sig:
					cmd.Process.Signal(v)
				case <-forward:
					return
				}
			}
		}()
		var ended *time.Timer
		if limit > 0 {
			hosts := []string{}
			for _, cr := range creds {
				hosts = append(hosts, cr.Hosts...)
			}
			ended = time.AfterFunc(time.Until(expires), func() {
				warnf("prfect run: access ended at %s; requests to %s now get 403", expires.Format("15:04"), strings.Join(hosts, ", "))
			})
		}
		err = cmd.Wait()
		close(forward)
		if detached && err == nil && time.Now().Before(expires) {
			hold("The container runs detached, so the proxy stays up for it.")
		} else {
			s.summary()
		}
		if ended != nil {
			ended.Stop()
		}
		s.close()
		var exit *exec.ExitError
		if errors.As(err, &exit) {
			os.Exit(max(exit.ExitCode(), 1))
		} else if err != nil {
			log.Fatal(err)
		}
	}
	return c
}

// shortDur: 1h, 15m, 1h30m rather than 1h0m0s.
func shortDur(d time.Duration) string {
	// To the minute past one: "11h57m", not "11h56m44s".
	if d >= time.Minute {
		d = d.Round(time.Minute)
	}
	s := d.String()
	if strings.HasSuffix(s, "m0s") {
		s = strings.TrimSuffix(s, "0s")
	}
	if strings.HasSuffix(s, "h0m") {
		s = strings.TrimSuffix(s, "0m")
	}
	return s
}

func shellQuote(s string) string { return "'" + strings.ReplaceAll(s, "'", `'\''`) + "'" }
