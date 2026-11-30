package main

// `prfect run`: use a credential from the vault without handing it to the
// command that needs it. See RUN.md.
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

	id          int64
	name        string
	placeholder string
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
	case c.V != 1:
		return nil, fmt.Errorf("#%d: unknown credential version %d", id, c.V)
	case c.Secret == "":
		return nil, fmt.Errorf("#%d: credential has no secret", id)
	case strings.ContainsAny(c.Secret, "\r\n\x00"):
		return nil, fmt.Errorf("#%d: credential secret contains a line break", id)
	case len(c.Hosts) == 0:
		return nil, fmt.Errorf("#%d: credential has no hosts, so it could never be used", id)
	case c.Env != "" && !envName.MatchString(c.Env):
		return nil, fmt.Errorf("#%d: %q isn't a variable name", id, c.Env)
	case c.BaseURLEnv != "" && !envName.MatchString(c.BaseURLEnv):
		return nil, fmt.Errorf("#%d: %q isn't a variable name", id, c.BaseURLEnv)
	case (c.BaseURL == "") != (c.BaseURLEnv == ""):
		return nil, fmt.Errorf("#%d: base_url and base_url_env go together", id)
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
	if c.Env == "" && c.Header == "" {
		return nil, fmt.Errorf("#%d: credential needs an env variable or a header, or it can't be used", id)
	}
	c.placeholder = newPlaceholder(c.Secret)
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

	mu   sync.Mutex
	used map[string]int // "name → host" -> requests the secret went into
	warn map[string]bool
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
		if creds := p.credsFor(r.Host); len(creds) > 0 {
			p.intercept(w, r.Host, creds)
		} else {
			p.tunnel(w, r.Host)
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
	default: // base URL mode: /<nonce>/<host>/<path>
		rest, ok := strings.CutPrefix(r.URL.Path, "/"+p.nonce+"/")
		if !ok {
			http.NotFound(w, r)
			return
		}
		host, path, _ := strings.Cut(rest, "/")
		creds := p.credsFor(host)
		if len(creds) == 0 {
			http.Error(w, "prfect run: "+host+" isn't one of this run's credential hosts", http.StatusForbidden)
			return
		}
		r2 := r.Clone(r.Context())
		r2.URL.Path = "/" + path
		r2.URL.RawPath = ""
		p.reverse("https", host, creds).ServeHTTP(w, r2)
	}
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
		Transport:     p.upstream,
		FlushInterval: -1, // stream (server-sent events, long polls)
		ModifyResponse: func(resp *http.Response) error {
			for _, c := range creds { // an API that echoes the key back doesn't hand it to the command
				for k, vs := range resp.Header {
					for i, v := range vs {
						resp.Header[k][i] = strings.ReplaceAll(v, c.Secret, c.placeholder)
					}
				}
			}
			return nil
		},
		ErrorHandler: func(w http.ResponseWriter, r *http.Request, err error) {
			if errors.Is(err, errExpired) {
				http.Error(w, "prfect run: "+err.Error(), http.StatusForbidden)
				return
			}
			http.Error(w, "prfect run: "+host+": "+err.Error(), http.StatusBadGateway)
		},
	}
}

var errExpired = errors.New("this run's access to the credential has expired")

// inject swaps each credential's placeholder for its secret in the request's
// headers (Basic auth included) and query, and adds its header if missing.
func (p *credProxy) inject(r *http.Request, creds []*credential) {
	if !p.expires.IsZero() && time.Now().After(p.expires) {
		// The transport refuses a request with this set; see expiredTransport.
		*r = *r.WithContext(context.WithValue(r.Context(), expiredKey{}, true))
		return
	}
	for _, c := range creds {
		used := false
		for k, vs := range r.Header {
			for i, v := range vs {
				if strings.Contains(v, c.placeholder) {
					r.Header[k][i], used = strings.ReplaceAll(v, c.placeholder, c.Secret), true
				} else if k == "Authorization" {
					if u, pw, ok := parseBasic(v); ok && strings.Contains(u+":"+pw, c.placeholder) {
						up := strings.ReplaceAll(u+":"+pw, c.placeholder, c.Secret)
						r.Header[k][i], used = "Basic "+base64.StdEncoding.EncodeToString([]byte(up)), true
					}
				}
			}
		}
		if strings.Contains(r.URL.RawQuery, c.placeholder) {
			r.URL.RawQuery, used = strings.ReplaceAll(r.URL.RawQuery, c.placeholder, url.QueryEscape(c.Secret)), true
		}
		if c.Header != "" {
			name, tmpl, _ := strings.Cut(c.Header, ":")
			if r.Header.Get(name) == "" {
				r.Header.Set(name, strings.TrimSpace(strings.ReplaceAll(tmpl, "{secret}", c.Secret)))
				used = true
			}
		}
		if used {
			p.mu.Lock()
			p.used[c.name+" → "+r.URL.Host]++
			p.mu.Unlock()
			if p.verbose {
				log.Printf("%s %s %s://%s%s", dimStyle.Render("prfect run:"), c.name, r.Method, r.URL.Host, r.URL.Path)
			}
		}
	}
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
	host, port := splitHostPort(hostport)
	cert, err := p.ca.leaf(host)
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
	srv := &http.Server{Handler: p.reverse("https", target, creds), ReadHeaderTimeout: time.Minute, ErrorLog: log.New(io.Discard, "", 0)}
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
// to the credentials' hosts, so even if a command trusted it beyond this run
// it couldn't vouch for any other site.
type localCA struct {
	cert   *x509.Certificate
	key    *ecdsa.PrivateKey
	pem    []byte
	mu     sync.Mutex
	leaves map[string]*tls.Certificate
}

func newLocalCA(creds []*credential, expires time.Time) (*localCA, error) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, err
	}
	var domains []string
	for _, c := range creds {
		for _, h := range c.Hosts {
			h, _ := splitHostPort(h)
			domains = append(domains, strings.TrimPrefix(h, "*."))
		}
	}
	sort.Strings(domains)
	domains = slices.Compact(domains)
	notAfter := time.Now().Add(25 * time.Hour)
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

func (ca *localCA) leaf(host string) (*tls.Certificate, error) {
	ca.mu.Lock()
	defer ca.mu.Unlock()
	if c := ca.leaves[host]; c != nil {
		return c, nil
	}
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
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
	proxy *credProxy
	ln    net.Listener
	dir   string // CA files; removed at the end
	env   []string
}

func startRunSession(creds []*credential, expires time.Time, verbose bool) (*runSession, error) {
	p, err := newCredProxy(creds, expires)
	if err != nil {
		return nil, err
	}
	p.verbose = verbose
	p.upstream = expiredTransport{p.upstream}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return nil, err
	}
	go (&http.Server{Handler: p, ReadHeaderTimeout: time.Minute, ErrorLog: log.New(io.Discard, "", 0)}).Serve(ln)

	dir, err := os.MkdirTemp("", "prfect-run-")
	if err != nil {
		ln.Close()
		return nil, err
	}
	caFile, bundle := filepath.Join(dir, "ca.pem"), filepath.Join(dir, "bundle.pem")
	roots := systemRoots()
	if roots == nil {
		warnf("prfect run: no system CA bundle found, so tools that read SSL_CERT_FILE may reject other hosts")
	}
	os.WriteFile(caFile, p.ca.pem, 0o644)
	os.WriteFile(bundle, append(append(roots, '\n'), p.ca.pem...), 0o644)

	addr := ln.Addr().String()
	proxyURL := fmt.Sprintf("http://prfect:%s@%s", p.nonce, addr)
	base := fmt.Sprintf("http://%s/%s", addr, p.nonce)
	env := []string{
		"HTTPS_PROXY=" + proxyURL, "https_proxy=" + proxyURL, "HTTP_PROXY=" + proxyURL, "http_proxy=" + proxyURL,
		"NO_PROXY=localhost,127.0.0.1,::1", "no_proxy=localhost,127.0.0.1,::1",
		"SSL_CERT_FILE=" + bundle, "CURL_CA_BUNDLE=" + bundle, "REQUESTS_CA_BUNDLE=" + bundle, "GIT_SSL_CAINFO=" + bundle,
		"NODE_EXTRA_CA_CERTS=" + caFile, "NODE_USE_ENV_PROXY=1",
		"PRFECT_RUN_CA=" + caFile, "PRFECT_RUN_BASE=" + base,
	}
	for _, c := range creds {
		if c.Env != "" {
			env = append(env, c.Env+"="+c.placeholder)
		}
		if c.BaseURLEnv != "" {
			u, _ := url.Parse(c.BaseURL)
			env = append(env, c.BaseURLEnv+"="+base+"/"+u.Host+u.Path)
		}
	}
	return &runSession{proxy: p, ln: ln, dir: dir, env: env}, nil
}

func (s *runSession) close() {
	s.ln.Close()
	os.RemoveAll(s.dir)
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

func runCommand() *cobra.Command {
	c := &cobra.Command{
		Use:   "run --cred <id> [flags] [--] [command...]",
		Short: "Run a command that can use a vault credential without seeing it",
		Long: `Run a command with a credential from your vault, without giving it the
secret. Your prfect tab approves the credential; the command gets a
placeholder instead (in the credential's env variable) and a proxy on
127.0.0.1 that swaps in the real secret, only on requests to the
credential's hosts, over HTTPS. Anywhere else the placeholder is useless.

With no command, the proxy keeps running and prints the variables to use it
from another shell (for --for, 1h by default).

Make a credential with “+ New credential” in the vault. See RUN.md.`,
		Example: `prfect run --cred 12 -- gh api user
prfect run --cred 12 --cred 13 -- python agent.py
eval "$(prfect run --cred 12 --for 2h)"   # no command: print exports, keep serving`,
		GroupID: "vault",
	}
	f := c.Flags()
	f.SetInterspersed(false) // everything after the command's name is the command's
	server := serverFlag(c)
	ids := f.StringSlice("cred", nil, "credential item id (repeat for more)")
	ttl := f.Duration("for", 0, "stop adding the credential after this long (default: when the command exits; 1h without one)")
	verbose := f.BoolP("verbose", "v", false, "log each request a credential is added to")
	browser := f.Bool("browser", true, "open prfect in your browser if no tab is open")
	c.Run = func(_ *cobra.Command, args []string) {
		if len(*ids) == 0 {
			log.Fatal("give a credential: `prfect run --cred <id> -- command`")
		}
		credIDs := parseIDs(*ids)
		expires := time.Time{}
		if *ttl > 0 {
			expires = time.Now().Add(*ttl)
		} else if len(args) == 0 {
			expires = time.Now().Add(time.Hour)
		}
		shown := "prfect run"
		for _, id := range credIDs {
			shown += " --cred " + strconv.FormatInt(id, 10)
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
		var creds []*credential
		for _, id := range credIDs {
			meta, content, err := link.open(id)
			if err == nil {
				var cr *credential
				cr, err = parseCredential(id, meta, content)
				creds = append(creds, cr)
			}
			if err != nil {
				link.close()
				log.Fatalf("#%d: %v", id, err)
			}
		}
		link.close() // the secrets are in memory; the tab is done
		s, err := startRunSession(creds, expires, *verbose)
		if err != nil {
			log.Fatal(err)
		}
		defer s.close()
		for _, cr := range creds {
			notef("%s %s for %s %s", okStyle.Render("✓"), boldStyle.Render(cr.name), strings.Join(cr.Hosts, ", "),
				dimStyle.Render(map[bool]string{true: "as $" + cr.Env, false: "as a header"}[cr.Env != ""]))
		}

		sig := make(chan os.Signal, 2)
		signal.Notify(sig, os.Interrupt, syscall.SIGTERM, syscall.SIGHUP)
		if len(args) == 0 {
			for _, kv := range s.env {
				k, v, _ := strings.Cut(kv, "=")
				fmt.Printf("export %s=%s\n", k, shellQuote(v))
			}
			notef("Serving until %s or Ctrl-C. Anything with these variables can use the credential.", expires.Format("15:04"))
			select {
			case <-sig:
			case <-time.After(time.Until(expires)):
			}
			s.summary()
			return
		}

		cmd := exec.Command(args[0], args[1:]...)
		cmd.Stdin, cmd.Stdout, cmd.Stderr = os.Stdin, os.Stdout, os.Stderr
		cmd.Env = mergeEnv(os.Environ(), s.env)
		if err := cmd.Start(); err != nil {
			s.close()
			log.Fatal(err)
		}
		go func() {
			for v := range sig {
				cmd.Process.Signal(v)
			}
		}()
		err = cmd.Wait()
		s.summary()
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

func shellQuote(s string) string { return "'" + strings.ReplaceAll(s, "'", `'\''`) + "'" }
