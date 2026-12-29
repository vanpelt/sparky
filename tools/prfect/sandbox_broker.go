package main

// `prfect broker serve`: one place that lends credentials to remote
// sandboxes, which only ever hold placeholders. See docs/SANDBOXES.md.
//
//	sandbox: prfect connect ──mutual TLS──▶ prfect broker serve ──▶ api.github.com
//	                                              │
//	                                 your prfect tab: you approve
//
//   - A sandbox proves who it is with its platform's OIDC token (sandbox_oidc.go),
//     over a connection made with a key of its own. From then on the
//     connection is the identity: requests carry nothing.
//   - The policy file says which sandboxes may ask for which credentials.
//   - The first request for one asks you, in your tab, for that sandbox. The
//     secret comes back over the pairing channel, sealed to a key made for
//     that one exchange, and lives in this process's memory until its time is up.
//   - Nothing secret is on disk here. What is: the device key, which lets this
//     machine ask you (your tab always asks for a broker), and the TLS key.
//
// Each sandbox gets a session broker (broker.go), the same one a Rex session
// has. This file is what's in front of it: identity, policy and the wire.
// One process serves one prfect account.

import (
	"bytes"
	"cmp"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"net/netip"
	"os"
	"os/signal"
	"path/filepath"
	"reflect"
	"slices"
	"sort"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/spf13/cobra"
)

const (
	sandboxSessionTTL = 15 * time.Minute // how long a connector's key works after each token
	sandboxMaxLease   = 8 * time.Hour    // the longest lease, unless a grant says otherwise
	sandboxLeaseCap   = 24 * time.Hour   // and the most a grant can say
	maxSandboxes      = 1000
	maxSandboxKeys    = 64 // connectors in one sandbox
)

// brokerHeader is on answers that are the broker's own, not a service's:
// "session" means the connector's session is over and it should sign in
// again; "wait", that the broker isn't ready yet.
const brokerHeader = "X-Prfect-Broker"

// ---- policy ----

type brokerPolicy struct {
	// Audience is what a sandbox's token must be for: this broker's URL.
	Audience string            `json:"audience"`
	Issuers  []*identityIssuer `json:"issuers"`
	Grants   []*sandboxGrant   `json:"grants"`
	// AllowPrivate lists private networks credentials may be sent to
	// ("10.20.0.0/16"). None otherwise.
	AllowPrivate []string `json:"allow_private,omitempty"`

	private []netip.Prefix
}

// sandboxGrant lets sandboxes whose token matches ask for these credentials.
type sandboxGrant struct {
	Name        string           `json:"name"`
	Issuer      string           `json:"issuer"`
	Match       map[string]oneOf `json:"match"`       // every claim named must match
	Credentials []string         `json:"credentials"` // names or ids, as in the vault
	MaxLease    string           `json:"max_lease,omitempty"`

	max time.Duration
}

// oneOf is a value or a list of them; one that ends in "*" is a prefix.
type oneOf []string

func (o *oneOf) UnmarshalJSON(b []byte) error {
	var s string
	if json.Unmarshal(b, &s) == nil {
		*o = oneOf{s}
		return nil
	}
	var l []string
	if err := json.Unmarshal(b, &l); err != nil {
		return errors.New("a match is a string or a list of strings")
	}
	*o = l
	return nil
}

func (o oneOf) matches(vals []string) bool {
	for _, v := range vals {
		for _, want := range o {
			if pre, ok := strings.CutSuffix(want, "*"); ok && strings.HasPrefix(v, pre) || v == want {
				return true
			}
		}
	}
	return false
}

func parseBrokerPolicy(b []byte) (*brokerPolicy, error) {
	d := json.NewDecoder(bytes.NewReader(b))
	d.DisallowUnknownFields() // a misspelled rule must not be a missing one
	var p brokerPolicy
	if err := d.Decode(&p); err != nil {
		return nil, err
	}
	if d.More() {
		return nil, errors.New("there's something after the policy")
	}
	if p.Audience == "" {
		return nil, errors.New(`"audience" is missing: what sandboxes' tokens are for, normally this broker's URL`)
	}
	if len(p.Issuers) == 0 || len(p.Grants) == 0 {
		return nil, errors.New("the policy needs at least one issuer and one grant")
	}
	known := map[string]bool{}
	for _, i := range p.Issuers {
		if err := i.check(); err != nil {
			return nil, err
		}
		if known[i.Issuer] {
			return nil, fmt.Errorf("issuer %s is listed twice", i.Issuer)
		}
		known[i.Issuer] = true
	}
	for n, g := range p.Grants {
		g.Name = cmp.Or(g.Name, fmt.Sprintf("grant %d", n+1))
		switch {
		case !known[g.Issuer]:
			return nil, fmt.Errorf("%s: %q isn't one of the issuers", g.Name, g.Issuer)
		case len(g.Match) == 0:
			return nil, fmt.Errorf("%s: it needs \"match\", or every sandbox of that issuer would have it", g.Name)
		case len(g.Credentials) == 0:
			return nil, fmt.Errorf("%s: it lists no credentials", g.Name)
		}
		for claim, want := range g.Match {
			if claim == "" || len(want) == 0 || slices.Contains(want, "") || slices.Contains(want, "*") {
				return nil, fmt.Errorf("%s: %q needs values to match, and not \"*\"", g.Name, claim)
			}
		}
		g.max = sandboxMaxLease
		if g.MaxLease != "" {
			d, err := parseFor(g.MaxLease)
			if err != nil || d < time.Minute || d > sandboxLeaseCap {
				return nil, fmt.Errorf("%s: max_lease is a length from 1m to 24h, like \"8h\"", g.Name)
			}
			g.max = d
		}
	}
	for _, s := range p.AllowPrivate {
		n, err := netip.ParsePrefix(s)
		if err != nil {
			return nil, fmt.Errorf("allow_private: %v", err)
		}
		p.private = append(p.private, n.Masked())
	}
	return &p, nil
}

func (p *brokerPolicy) grantsFor(id *identity) []*sandboxGrant {
	var out []*sandboxGrant
next:
	for _, g := range p.Grants {
		if g.Issuer != id.issuer.Issuer {
			continue
		}
		for claim, want := range g.Match {
			if !want.matches(claimValues(id.claims, claim)) {
				continue next
			}
		}
		out = append(out, g)
	}
	return out
}

// ---- where secrets may go ----

var reservedNets = func() []netip.Prefix {
	var out []netip.Prefix
	for _, s := range []string{
		"0.0.0.0/8", "10.0.0.0/8", "100.64.0.0/10", "127.0.0.0/8", "169.254.0.0/16", "172.16.0.0/12", "192.0.0.0/24",
		"192.0.2.0/24", "192.168.0.0/16", "198.18.0.0/15", "198.51.100.0/24", "203.0.113.0/24", "224.0.0.0/4", "240.0.0.0/4",
		"::/96", "64:ff9b::/96", "64:ff9b:1::/48", "100::/64", "2001:db8::/32", "2002::/16", "fc00::/7", "fe80::/10", "fec0::/10", "ff00::/8",
	} {
		out = append(out, netip.MustParsePrefix(s))
	}
	return out
}()

// dialable refuses addresses inside a network: a name that resolves to one
// would carry a secret somewhere its owner never meant. It sees the address
// being dialed, so a name can't change its answer in between.
func (p *brokerPolicy) dialable(_, address string, _ syscall.RawConn) error {
	ap, err := netip.ParseAddrPort(address)
	if err != nil {
		return err
	}
	a := ap.Addr().Unmap().WithZone("")
	in := func(nets []netip.Prefix) bool {
		return slices.ContainsFunc(nets, func(n netip.Prefix) bool { return n.Contains(a) })
	}
	if in(reservedNets) && !in(p.private) {
		return fmt.Errorf("%s is a private address: list its network in the policy's allow_private to allow it", a)
	}
	return nil
}

// ---- the broker ----

type sandboxBroker struct {
	policy *brokerPolicy
	ask    asker
	proxy  *credProxy
	now    func() time.Time

	fetching sync.Mutex // one catalog question at a time

	mu     sync.Mutex
	known  []*known // the catalog; nil until your tab shares it
	boxes  map[string]*sandbox
	byKey  map[string]*sandbox  // a connector's key -> its sandbox
	tokens map[string]seenToken // by hash
	noted  map[string]bool      // policy mistakes already logged
}

type seenToken struct {
	key     string // the connector that presented it
	expires time.Time
}

// sandbox is one sandbox: its leases are shared by the connectors in it,
// since anything in a sandbox can start one.
type sandbox struct {
	key    string
	label  string
	facts  []clue // what its token says, for the dialog
	b      *broker
	keys   map[string]time.Time // connector key -> when its session ends
	max    map[int64]time.Duration
	grants []*sandboxGrant
	source map[int64]*known // the catalog entry each of b's came from
	absent []string         // credentials the policy names that the vault hasn't
	ctl    http.Handler
}

func newSandboxBroker(policy *brokerPolicy, ask asker) (*sandboxBroker, error) {
	p, err := newCredProxy(nil, time.Time{})
	if err != nil {
		return nil, err
	}
	d := &net.Dialer{Timeout: 30 * time.Second, KeepAlive: 30 * time.Second, Control: policy.dialable}
	p.dial = d.DialContext
	p.upstream = scrubTransport{&http.Transport{
		Proxy: nil, DialContext: d.DialContext, ForceAttemptHTTP2: true,
		TLSHandshakeTimeout: 15 * time.Second, IdleConnTimeout: 90 * time.Second,
	}}
	return &sandboxBroker{policy: policy, ask: ask, proxy: p, now: time.Now,
		boxes: map[string]*sandbox{}, byKey: map[string]*sandbox{}, tokens: map[string]seenToken{}, noted: map[string]bool{}}, nil
}

// lendable says why the broker can't lend k, if it can't.
func lendable(k *known) error {
	switch {
	case k.isApp(), k.Sign == "", k.Sign == signJWT, k.Sign == signAWS:
		return nil
	case k.Sign == signOAuth:
		return errors.New("it's an OAuth login: using one in two places can sign you out of both")
	case k.Sign == signGoogle:
		return errors.New("a Google credential's tokens would have to go into the sandbox")
	}
	return fmt.Errorf("the broker doesn't lend %s credentials", k.Sign)
}

// fetchCatalog asks your tab for the names and hosts of your credentials.
func (s *sandboxBroker) fetchCatalog(online bool) error {
	s.fetching.Lock()
	defer s.fetching.Unlock()
	ask := s.ask
	host, _ := os.Hostname()
	if t, ok := ask.(tabAsker); ok {
		t.online, t.command = online, "prfect broker serve"
		t.purpose = "Share your credentials' names and hosts (never a secret) with the sandbox broker on " + host + "."
		ask = t
	}
	entries, err := ask.catalog(&rexInfo{Session: "sandbox broker on " + host, SessionID: "prfect-broker"})
	if err != nil {
		return err
	}
	return s.setCatalog(entries)
}

func (s *sandboxBroker) setCatalog(entries []catalogEntry) error {
	fresh, err := validCatalog(entries)
	if err != nil {
		return fmt.Errorf("the catalog from your tab: %v", err)
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	for i, k := range fresh {
		for _, o := range s.known {
			if o.ID == k.ID && reflect.DeepEqual(o.catalogEntry, k.catalogEntry) {
				fresh[i] = o
			}
		}
	}
	s.known = append([]*known{}, fresh...) // never nil: the tab answered
	clear(s.noted)
	for _, b := range s.boxes {
		s.equip(b)
	}
	log.Printf("your tab shared %d credential%s", len(fresh), pluralS(len(fresh)))
	return nil
}

// pick finds a credential the policy names: by id, or by its whole name. Two
// with one name are neither: whoever can add to your vault could have added
// the second.
func (s *sandboxBroker) pick(q string) (*known, error) {
	var found []*known
	id, isID := strings.CutPrefix(q, "#")
	for _, k := range s.known {
		if strings.EqualFold(k.Name, q) || isID && strconv.FormatInt(k.ID, 10) == id {
			found = append(found, k)
		}
	}
	switch len(found) {
	case 0:
		return nil, errors.New("your vault has no credential of that name")
	case 1:
		return found[0], lendable(found[0])
	}
	return nil, fmt.Errorf("%d credentials have that name: use an id, like \"#%d\"", len(found), found[0].ID)
}

// equip gives a sandbox the credentials its grants name, and ends its leases
// on any that changed or that it may no longer have. s.mu is held.
func (s *sandboxBroker) equip(x *sandbox) {
	old := map[int64]*known{}
	for _, k := range x.b.catalog() {
		old[k.ID] = k
	}
	var ks []*known
	source, limit := map[int64]*known{}, map[int64]time.Duration{}
	x.absent = nil
	for _, g := range x.grants {
		for _, q := range g.Credentials {
			k, err := s.pick(q)
			if err != nil {
				x.absent = append(x.absent, q)
				if note := g.Name + "\x00" + q; !s.noted[note] {
					s.noted[note] = true
					log.Printf("%s: not offering %q: %v", g.Name, q, err)
				}
				continue
			}
			limit[k.ID] = max(limit[k.ID], g.max)
			if source[k.ID] != nil {
				continue
			}
			source[k.ID] = k
			if o := old[k.ID]; o != nil && x.source[k.ID] == k {
				ks = append(ks, o)
				continue
			}
			shape := *k.shape
			shape.placeholder = sandboxPlaceholder(x.key, k)
			ks = append(ks, &known{catalogEntry: k.catalogEntry, shape: &shape})
		}
	}
	x.source, x.max = source, limit
	x.b.setCatalog(ks)
	x.b.mu.Lock()
	var gone []*lease
	for _, l := range x.b.leases {
		if !slices.Contains(ks, l.known) {
			gone = append(gone, l)
		}
	}
	x.b.mu.Unlock()
	for _, l := range gone {
		go x.b.endLease(l, "ended: it changed, or the policy did")
	}
}

// sandboxPlaceholder is the same each time for a sandbox and a credential, so
// a program started before the broker restarted still holds the right one. It
// opens nothing: only the sandbox's own connection can use it.
func sandboxPlaceholder(box string, k *known) string {
	sum := sha256.Sum256([]byte("prfect/v1/sandbox-placeholder\x00" + box + "\x00" + k.Name + "\x00" + k.Env + "\x00" + k.Header + "\x00" + k.From))
	h := hex.EncodeToString(sum[:16])
	if k.Sign == signAWS {
		return "AKIAPRFECT" + strings.ToUpper(h[:10])
	}
	prefix, _, _ := strings.Cut(k.placeholder(), "prfect_placeholder_")
	return prefix + "prfect_placeholder_" + h
}

// sandboxAsker asks your tab on a sandbox's behalf: it always asks, says
// which sandbox, and holds the answer to the grant's longest lease.
type sandboxAsker struct {
	asker
	s *sandboxBroker
	x *sandbox
}

func (a sandboxAsker) prepare(k *known, req *grantRequest, info *rexInfo) time.Duration {
	a.s.mu.Lock()
	defer a.s.mu.Unlock()
	most := cmp.Or(a.x.max[k.ID], sandboxMaxLease)
	req.TTL = min(cmp.Or(req.TTL, most), most)
	req.Verdict = &verdict{Ask: true, Summary: a.x.label, Why: "it's a remote sandbox", Signals: a.x.facts}
	info.Session, info.Sandbox, info.MaxLease = a.x.label, true, int64(most/time.Second)
	return most
}

func (a sandboxAsker) grant(k *known, req grantRequest, info *rexInfo) (*credential, time.Duration, error) {
	most := a.prepare(k, &req, info)
	log.Printf("asking you: sandbox %q wants %s (%s)", a.x.label, k.label(req.Repo), req.Command)
	c, ttl, err := a.asker.grant(k, req, info)
	return c, a.settle(k, req, ttl, most, err), err
}

func (a sandboxAsker) sign(k *known, req grantRequest, info *rexInfo, renew string) (string, time.Duration, string, error) {
	most := a.prepare(k, &req, info)
	if renew != "" {
		return a.asker.sign(k, req, info, renew)
	}
	log.Printf("asking you: sandbox %q wants %s (%s)", a.x.label, k.label(req.Repo), req.Command)
	jwt, ttl, id, err := a.asker.sign(k, req, info, renew)
	return jwt, a.settle(k, req, ttl, most, err), id, err
}

func (a sandboxAsker) settle(k *known, req grantRequest, ttl, most time.Duration, err error) time.Duration {
	if err != nil {
		log.Printf("sandbox %q didn't get %s: %v", a.x.label, k.label(req.Repo), err)
		return 0
	}
	if ttl <= 0 || ttl > most { // "this session", from an older tab
		ttl = most
	}
	log.Printf("sandbox %q got %s for %s", a.x.label, k.label(req.Repo), shortDur(ttl))
	return ttl
}

// ---- the wire ----

// sandboxSignIn is what a connector sends: over its own connection, so the
// token is tied to the connector's key.
type sandboxSignIn struct {
	Token string `json:"token"`
	// Repo is the GitHub repository it runs in, for requests that don't name
	// one. The sandbox's word: you see it in the dialog.
	Repo string `json:"repo,omitempty"`
}

type sandboxSession struct {
	Sandbox     string        `json:"sandbox"`
	ExpiresIn   int64         `json:"expires_in"` // seconds; sign in again before
	Credentials []sandboxCred `json:"credentials"`
	Absent      []string      `json:"absent,omitempty"`
}

type sandboxCred struct {
	Entry       catalogEntry `json:"entry"`
	Placeholder string       `json:"placeholder"`
}

func connectorKey(cs *tls.ConnectionState) string {
	if cs == nil || len(cs.PeerCertificates) == 0 {
		return ""
	}
	sum := sha256.Sum256(cs.PeerCertificates[0].RawSubjectPublicKeyInfo)
	return hex.EncodeToString(sum[:])
}

func (s *sandboxBroker) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	path := r.URL.EscapedPath() // not a ServeMux: it would tidy the paths of proxied requests
	if path == "/healthz" {
		fmt.Fprintln(w, "ok")
		return
	}
	key := connectorKey(r.TLS)
	if key == "" {
		s.own(w, http.StatusUnauthorized, "", "prfect broker: connect with `prfect connect`, which brings a key of its own")
		return
	}
	if path == "/v1/session" {
		s.serveSession(w, r, key)
		return
	}
	x := s.boxFor(key)
	if x == nil {
		s.own(w, http.StatusUnauthorized, "session", "prfect broker: this connection's session is over; sign in again")
		return
	}
	if rest, ok := strings.CutPrefix(path, "/r/"); ok {
		s.serveRequest(w, r, x, rest)
		return
	}
	switch r.Method + " " + path {
	case "POST /v1/want":
		// Only what a sandbox may say. "block" would have the broker look up
		// a pane on this machine.
		var q struct {
			Query, Why, Repo, Perms string
			For                     int64
		}
		if json.NewDecoder(io.LimitReader(r.Body, 1<<16)).Decode(&q) != nil {
			s.own(w, http.StatusBadRequest, "", "prfect broker: bad request")
			return
		}
		q.For = min(max(q.For, 0), int64(sandboxLeaseCap/time.Second))
		body, _ := json.Marshal(q)
		r2 := r.Clone(r.Context())
		r2.Body, r2.ContentLength = io.NopCloser(bytes.NewReader(body)), int64(len(body))
		x.ctl.ServeHTTP(w, r2)
	case "GET /v1/want/where", "GET /v1/status":
		x.ctl.ServeHTTP(w, r)
	default:
		http.NotFound(w, r)
	}
}

// own answers for the broker itself.
func (s *sandboxBroker) own(w http.ResponseWriter, code int, what, msg string) {
	if what != "" {
		w.Header().Set(brokerHeader, what)
	}
	http.Error(w, msg, code)
}

func (s *sandboxBroker) boxFor(key string) *sandbox {
	s.mu.Lock()
	defer s.mu.Unlock()
	if x := s.byKey[key]; x != nil && s.now().Before(x.keys[key]) {
		return x
	}
	return nil
}

func (s *sandboxBroker) serveSession(w http.ResponseWriter, r *http.Request, key string) {
	if r.Method == http.MethodDelete {
		s.mu.Lock()
		if x := s.byKey[key]; x != nil {
			delete(x.keys, key)
			delete(s.byKey, key)
		}
		s.mu.Unlock()
		return
	}
	var in sandboxSignIn
	if r.Method != http.MethodPost || json.NewDecoder(io.LimitReader(r.Body, 2*maxIdentityToken)).Decode(&in) != nil {
		s.own(w, http.StatusBadRequest, "", "prfect broker: bad request")
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 20*time.Second)
	defer cancel()
	id, err := verifyIdentity(ctx, s.policy.Issuers, s.policy.Audience, strings.TrimSpace(in.Token))
	if err != nil {
		log.Printf("refused a sandbox at %s: %v", r.RemoteAddr, err)
		s.own(w, http.StatusUnauthorized, "", "prfect broker: this sandbox's identity token wasn't accepted: "+err.Error())
		return
	}
	reply, code, what, err := s.signIn(id, key, strings.TrimSpace(in.Token), in.Repo)
	if err != nil {
		if what != "wait" {
			log.Printf("refused sandbox %q at %s: %v", printable(id.id), r.RemoteAddr, err)
		}
		s.own(w, code, what, "prfect broker: "+err.Error())
		return
	}
	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(reply)
}

func (s *sandboxBroker) signIn(id *identity, key, token, repo string) (*sandboxSession, int, string, error) {
	fail := func(code int, what, format string, a ...any) (*sandboxSession, int, string, error) {
		return nil, code, what, fmt.Errorf(format, a...)
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	now := s.now()
	if !id.issuer.SharedToken {
		sum := sha256.Sum256([]byte(token))
		h := string(sum[:])
		if t, ok := s.tokens[h]; ok && t.key != key {
			return fail(http.StatusForbidden, "", "this identity token was already used by another connection. If the platform writes one token to a file that several programs read, set \"shared_token\" for its issuer in the broker's policy")
		}
		s.tokens[h] = seenToken{key, id.expires.Add(2 * tokenLeeway)}
	}
	grants := s.policy.grantsFor(id)
	if len(grants) == 0 {
		if x := s.boxes[id.key()]; x != nil { // it had one
			s.drop(x)
		}
		return fail(http.StatusForbidden, "", "no grant in the broker's policy is for this sandbox")
	}
	if x := s.byKey[key]; x != nil && x.key != id.key() {
		return fail(http.StatusForbidden, "", "this connection belongs to another sandbox")
	}
	if s.known == nil {
		return fail(http.StatusServiceUnavailable, "wait", "waiting for the vault's owner to unlock prfect and share the credential list")
	}
	x := s.boxes[id.key()]
	if x == nil {
		if len(s.boxes) >= maxSandboxes {
			return fail(http.StatusServiceUnavailable, "", "too many sandboxes")
		}
		x = &sandbox{key: id.key(), keys: map[string]time.Time{}}
		x.b = newSessionBroker(rexInfo{}, sandboxAsker{s.ask, s, x}, s.proxy, randHex(16))
		x.ctl = x.b.control()
		s.boxes[x.key] = x
		go x.b.janitor()
		log.Printf("sandbox %q signed in (%s)", printable(id.id), id.issuer.Issuer)
	}
	if _, ok := x.keys[key]; !ok && len(x.keys) >= maxSandboxKeys {
		return fail(http.StatusServiceUnavailable, "", "too many connections from this sandbox")
	}
	x.keys[key], s.byKey[key] = now.Add(sandboxSessionTTL), x
	x.grants = grants
	x.label, x.facts = describeSandbox(id, grants)
	if repo = normRepo(repo); repoRe.MatchString(repo) {
		x.b.mu.Lock()
		x.b.repoHint = repo
		x.b.mu.Unlock()
	}
	s.equip(x)
	out := &sandboxSession{Sandbox: x.label, ExpiresIn: int64(sandboxSessionTTL / time.Second), Absent: x.absent, Credentials: []sandboxCred{}}
	for _, k := range x.b.catalog() {
		out.Credentials = append(out.Credentials, sandboxCred{k.catalogEntry, k.placeholder()})
	}
	return out, 0, "", nil
}

// describeSandbox is what you see when it asks: its id, and what its token
// says about it. Every word is the platform's.
func describeSandbox(id *identity, grants []*sandboxGrant) (string, []clue) {
	names := map[string]bool{}
	for _, g := range grants {
		for claim := range g.Match {
			names[claim] = true
		}
	}
	for _, claim := range []string{"sub", "owner", "sandbox", "repository", "ref", "workflow", "environment"} {
		if len(claimValues(id.claims, claim)) > 0 {
			names[claim] = true
		}
	}
	delete(names, id.issuer.ID)
	list := make([]string, 0, len(names))
	for n := range names {
		list = append(list, n)
	}
	sort.Strings(list)
	facts := []clue{{ID: "sandbox", Level: lvInfo, Text: "vouched for by " + id.issuer.Issuer}}
	for _, n := range list[:min(len(list), 9)] {
		facts = append(facts, clue{ID: "sandbox", Level: lvInfo, Text: printable(n + ": " + strings.Join(claimValues(id.claims, n), ", "))})
	}
	return printable(id.id), facts
}

// printable makes a claim safe to show: one line, no control or
// direction-changing characters, not too long.
func printable(s string) string {
	s = strings.Map(func(r rune) rune {
		if !strconv.IsPrint(r) {
			return '?'
		}
		return r
	}, s)
	if r := []rune(s); len(r) > 120 {
		s = string(r[:120]) + "…"
	}
	return s
}

type statusWriter struct {
	http.ResponseWriter
	code int
}

func (w *statusWriter) WriteHeader(c int) {
	if w.code == 0 || w.code < 200 {
		w.code = c
	}
	w.ResponseWriter.WriteHeader(c)
}

func (w *statusWriter) Unwrap() http.ResponseWriter { return w.ResponseWriter }

func (s *sandboxBroker) serveRequest(w http.ResponseWriter, r *http.Request, x *sandbox, rest string) {
	host, r2, err := baseTarget(r, rest)
	if err != nil {
		s.own(w, http.StatusBadRequest, "", "prfect broker: "+err.Error())
		return
	}
	if len(x.b.knownFor(host)) == 0 {
		s.own(w, http.StatusForbidden, "", "prfect broker: "+host+" isn't a host of any credential this sandbox may use")
		return
	}
	var phs []string
	for _, k := range x.b.catalog() {
		phs = append(phs, k.placeholder())
	}
	r2 = withScrub(r2, phs)
	sw := &statusWriter{ResponseWriter: w}
	x.b.gated(host, host, "prfect", false).ServeHTTP(sw, r2)
	path := r2.URL.Path
	if len(path) > 200 {
		path = path[:200] + "…"
	}
	log.Printf("sandbox %q: %s %s%q %d", x.label, r.Method, host, path, cmp.Or(sw.code, 200))
}

// drop ends a sandbox: its connections and its leases. s.mu is held.
func (s *sandboxBroker) drop(x *sandbox) {
	for k := range x.keys {
		delete(s.byKey, k)
	}
	delete(s.boxes, x.key)
	close(x.b.done)
	go x.b.revoke(nil) // may call GitHub, to revoke an App's token
}

// sweep forgets what's over. A sandbox with a lease left is kept, so one that
// pauses and comes back within the time you gave it isn't asked about again.
func (s *sandboxBroker) sweep() {
	s.mu.Lock()
	defer s.mu.Unlock()
	now := s.now()
	for h, t := range s.tokens {
		if now.After(t.expires) {
			delete(s.tokens, h)
		}
	}
	for _, x := range s.boxes {
		for k, until := range x.keys {
			if now.After(until) {
				delete(x.keys, k)
				delete(s.byKey, k)
			}
		}
		x.b.mu.Lock()
		busy := len(x.keys) > 0 || len(x.b.leases) > 0 || len(x.b.pending) > 0
		x.b.mu.Unlock()
		if !busy {
			s.drop(x)
			log.Printf("sandbox %q is gone", x.label)
		}
	}
}

// ---- the operator's socket: prfect broker status | revoke | refresh ----

func brokerControlSock() string {
	return cmp.Or(os.Getenv("PRFECT_BROKER_CONTROL"), filepath.Join(configDir(), "sandbox-broker.sock"))
}

type sandboxStatus struct {
	Ready     bool         `json:"ready"` // your tab shared the credential list
	Sandboxes []sandboxRow `json:"sandboxes"`
}

type sandboxRow struct {
	Sandbox     string       `json:"sandbox"`
	Connections int          `json:"connections"`
	Status      brokerStatus `json:"status"`
}

func (s *sandboxBroker) operator() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /v1/sandboxes", func(w http.ResponseWriter, r *http.Request) {
		s.mu.Lock()
		out := sandboxStatus{Ready: s.known != nil, Sandboxes: []sandboxRow{}}
		for _, x := range s.boxes {
			out.Sandboxes = append(out.Sandboxes, sandboxRow{x.label, len(x.keys), x.b.status()})
		}
		s.mu.Unlock()
		sort.Slice(out.Sandboxes, func(i, j int) bool { return out.Sandboxes[i].Sandbox < out.Sandboxes[j].Sandbox })
		json.NewEncoder(w).Encode(out)
	})
	mux.HandleFunc("POST /v1/revoke", func(w http.ResponseWriter, r *http.Request) {
		q := r.URL.Query().Get("sandbox")
		s.mu.Lock()
		var hit []*sandbox
		for _, x := range s.boxes {
			if q == "" || x.label == q {
				hit = append(hit, x)
			}
		}
		s.mu.Unlock()
		if q != "" && len(hit) == 0 {
			http.Error(w, "no such sandbox", http.StatusNotFound)
			return
		}
		n := 0
		for _, x := range hit {
			n += x.b.revoke(nil)
		}
		log.Printf("revoked %d credential%s", n, pluralS(n))
		fmt.Fprintf(w, "%d\n", n)
	})
	mux.HandleFunc("POST /v1/refresh", func(w http.ResponseWriter, r *http.Request) {
		if err := s.fetchCatalog(false); err != nil {
			http.Error(w, err.Error(), http.StatusBadGateway)
		}
	})
	return mux
}

// ---- TLS ----

// brokerCert is the broker's own certificate, made once and kept: sandboxes
// check its fingerprint (prfect connect --pin).
func brokerCert(path string) (tls.Certificate, error) {
	b, err := os.ReadFile(path)
	if err == nil {
		return tls.X509KeyPair(b, b)
	}
	if !errors.Is(err, os.ErrNotExist) {
		return tls.Certificate{}, err
	}
	b, err = selfSigned("prfect broker", 10*365*24*time.Hour)
	if err != nil {
		return tls.Certificate{}, err
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return tls.Certificate{}, err
	}
	if err := writeAtomic(path, b, 0o600); err != nil {
		return tls.Certificate{}, err
	}
	return tls.X509KeyPair(b, b)
}

// selfSigned is a new key and a certificate for it, both PEM. Whoever checks
// it goes by the key, so what it says doesn't matter.
func selfSigned(name string, life time.Duration) ([]byte, error) {
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, err
	}
	t := &x509.Certificate{SerialNumber: serial(), Subject: pkix.Name{CommonName: name},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(life), KeyUsage: x509.KeyUsageDigitalSignature,
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth, x509.ExtKeyUsageClientAuth}, DNSNames: []string{"prfect-broker"}}
	der, err := x509.CreateCertificate(rand.Reader, t, t, &k.PublicKey, k)
	if err != nil {
		return nil, err
	}
	kd, err := x509.MarshalPKCS8PrivateKey(k)
	if err != nil {
		return nil, err
	}
	return append(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: kd})...), nil
}

func certPin(c *x509.Certificate) string {
	sum := sha256.Sum256(c.RawSubjectPublicKeyInfo)
	return "sha256:" + hex.EncodeToString(sum[:])
}

// certFiles serves a certificate from files, read again when they change.
func certFiles(cert, key string) (func(*tls.ClientHelloInfo) (*tls.Certificate, error), error) {
	var mu sync.Mutex
	var cur *tls.Certificate
	var stamp string
	load := func() (*tls.Certificate, error) {
		mu.Lock()
		defer mu.Unlock()
		now := ""
		for _, f := range []string{cert, key} {
			if st, err := os.Stat(f); err == nil {
				now += st.ModTime().String()
			}
		}
		if cur != nil && now == stamp {
			return cur, nil
		}
		c, err := tls.LoadX509KeyPair(cert, key)
		if err != nil {
			if cur != nil { // half-written: keep the one we have
				return cur, nil
			}
			return nil, err
		}
		cur, stamp = &c, now
		return cur, nil
	}
	_, err := load()
	return func(*tls.ClientHelloInfo) (*tls.Certificate, error) { return load() }, err
}

func (s *sandboxBroker) server(get func(*tls.ClientHelloInfo) (*tls.Certificate, error)) *http.Server {
	return &http.Server{
		Handler: s, ReadHeaderTimeout: 20 * time.Second, IdleTimeout: 5 * time.Minute, ErrorLog: log.New(io.Discard, "", 0),
		// Any certificate will do: TLS proves the connector holds its key,
		// and its token says whose it is (serveSession).
		TLSConfig: &tls.Config{MinVersion: tls.VersionTLS13, GetCertificate: get, ClientAuth: tls.RequestClientCert, NextProtos: []string{"h2", "http/1.1"}},
	}
}

// ---- the commands ----

func brokerCommand() *cobra.Command {
	c := &cobra.Command{
		Use:   "broker",
		Short: "Lend credentials to remote sandboxes from one place",
		Long: `Run a broker for remote sandboxes. A sandbox runs prfect connect and only
ever holds placeholders; the broker adds the secrets to its requests.

Sandboxes prove who they are with their platform's OIDC token. A policy file
says which ones may ask for which credentials, and your prfect tab asks you
the first time a sandbox needs one. Secrets are only in the broker's memory,
until the time you picked is up.`,
		GroupID: "host",
	}
	c.AddCommand(brokerServeCommand(), brokerStatusCommand(), brokerRevokeCommand(), brokerRefreshCommand())
	return c
}

func brokerServeCommand() *cobra.Command {
	c := &cobra.Command{
		Use:   "serve",
		Short: "Run the broker",
		Long: `Run the broker, on a machine enrolled with prfect login --broker.

It terminates TLS itself, so put it behind a TCP load balancer, not an HTTP
one: a sandbox's key is part of the connection. Without --cert it makes its
own certificate and prints a pin for prfect connect --pin.

The policy file:

  {
    "audience": "https://broker.example.com",
    "issuers": [
      {"issuer": "https://token.actions.githubusercontent.com", "id": "run_id"}
    ],
    "grants": [
      {
        "name": "sparky CI",
        "issuer": "https://token.actions.githubusercontent.com",
        "match": {"repository": "vanpelt/sparky", "ref": "refs/heads/main"},
        "credentials": ["Cloudflare", "#12"],
        "max_lease": "1h"
      }
    ]
  }`,
		Example: `prfect login --broker
prfect broker serve --config broker.json --cert tls.crt --key tls.key`,
		Args: cobra.NoArgs,
	}
	server := serverFlag(c)
	config := c.Flags().String("config", "", "the policy file")
	addr := c.Flags().String("addr", ":8443", "where to listen")
	cert := c.Flags().String("cert", "", "TLS certificate, PEM (default: its own, checked by pin)")
	key := c.Flags().String("key", "", "its private key, PEM")
	c.MarkFlagRequired("config")
	c.Run = func(*cobra.Command, []string) {
		srv := strings.TrimRight(*server, "/")
		b, err := os.ReadFile(*config)
		if err != nil {
			log.Fatal(err)
		}
		policy, err := parseBrokerPolicy(b)
		if err != nil {
			log.Fatalf("%s: %v", *config, err)
		}
		if d := loadDevices()[srv]; d == nil || d.Storage != storageBroker {
			log.Fatalf("this machine isn't enrolled as a broker with %s: run `prfect login --broker` first, so your tab asks about everything it wants", srv)
		}
		if (*cert == "") != (*key == "") {
			log.Fatal("--cert and --key go together")
		}
		get := func(*tls.ClientHelloInfo) (*tls.Certificate, error) { return nil, nil }
		pin := ""
		if *cert != "" {
			if get, err = certFiles(*cert, *key); err != nil {
				log.Fatal(err)
			}
		} else {
			own, err := brokerCert(filepath.Join(configDir(), "sandbox-broker.pem"))
			if err != nil {
				log.Fatal(err)
			}
			pin = certPin(own.Leaf)
			get = func(*tls.ClientHelloInfo) (*tls.Certificate, error) { return &own, nil }
		}
		for _, w := range hardenProcess() {
			warnf("%s", w)
		}
		s, err := newSandboxBroker(policy, tabAsker{srv: srv})
		if err != nil {
			log.Fatal(err)
		}
		sock := brokerControlSock()
		if brokerUp(sock) {
			log.Fatalf("a broker is already running (%s)", sock)
		}
		os.Remove(sock)
		if err := os.MkdirAll(filepath.Dir(sock), 0o700); err != nil {
			log.Fatal(err)
		}
		old := syscall.Umask(0o077)
		cl, err := net.Listen("unix", sock)
		syscall.Umask(old)
		if err != nil {
			log.Fatal(err)
		}
		defer os.Remove(sock)
		go http.Serve(cl, s.operator())
		ln, err := net.Listen("tcp", *addr)
		if err != nil {
			os.Remove(sock)
			log.Fatal(err)
		}
		okf("the sandbox broker is listening on %s, for tokens made for %s", boldStyle.Render(ln.Addr().String()), policy.Audience)
		if pin != "" {
			notef("Its certificate is its own. In sandboxes: %s", cmdStyle.Render("prfect connect --pin "+pin))
		}
		log.SetPrefix("")
		log.SetFlags(log.LstdFlags)
		hs := s.server(get)
		go func() {
			if err := hs.ServeTLS(ln, "", ""); !errors.Is(err, http.ErrServerClosed) {
				log.Fatal(err)
			}
		}()
		go s.keepCatalog()
		sig := make(chan os.Signal, 1)
		signal.Notify(sig, os.Interrupt, syscall.SIGTERM)
		tick := time.NewTicker(30 * time.Second)
		for {
			select {
			case <-tick.C:
				s.sweep()
			case <-sig:
				hs.Close()
				s.mu.Lock()
				boxes := make([]*sandbox, 0, len(s.boxes))
				for _, x := range s.boxes {
					boxes = append(boxes, x)
				}
				s.mu.Unlock()
				for _, x := range boxes {
					x.b.revoke(nil)
				}
				return
			}
		}
	}
	return c
}

// keepCatalog gets the credential list from your tab, once one is open. It
// asks until you've answered; after that, prfect broker refresh asks again.
func (s *sandboxBroker) keepCatalog() {
	said := ""
	for {
		err := s.fetchCatalog(true)
		if err == nil {
			return
		}
		if err.Error() != said {
			said = err.Error()
			log.Printf("no credential list yet (%v): open prfect and unlock it", err)
		}
		wait := 3 * time.Second
		if isDenied(err) {
			wait = 10 * time.Minute // you said no: don't nag
		}
		time.Sleep(wait)
	}
}

func brokerCall(method, path string) []byte {
	req, _ := http.NewRequest(method, "http://broker"+path, nil)
	resp, err := brokerClient(brokerControlSock()).Do(req)
	if err != nil {
		log.Fatal("no sandbox broker is running here: start one with `prfect broker serve`")
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(resp.Body)
	if resp.StatusCode != http.StatusOK {
		log.Fatal(strings.TrimSpace(string(b)))
	}
	return b
}

func brokerStatusCommand() *cobra.Command {
	c := &cobra.Command{Use: "status", Short: "Which sandboxes are connected, and what each holds", Args: cobra.NoArgs}
	asJSON := c.Flags().Bool("json", false, "print JSON")
	c.Run = func(*cobra.Command, []string) {
		b := brokerCall("GET", "/v1/sandboxes")
		if *asJSON {
			os.Stdout.Write(b)
			return
		}
		var st sandboxStatus
		json.Unmarshal(b, &st)
		if !st.Ready {
			fmt.Fprintln(stdout, warnStyle.Render("waiting for your prfect tab to share the credential list"))
		}
		if len(st.Sandboxes) == 0 {
			fmt.Fprintln(stdout, dimStyle.Render("no sandboxes connected"))
		}
		for _, x := range st.Sandboxes {
			fmt.Fprintf(stdout, "%s %s\n", boldStyle.Render(x.Sandbox), dimStyle.Render(fmt.Sprintf("%d connection%s", x.Connections, pluralS(x.Connections))))
			for _, l := range x.Status.Waiting {
				fmt.Fprintf(stdout, "  %s %s waits for you\n", warnStyle.Render("◌"), l.Name)
			}
			for _, l := range x.Status.Leases {
				until := l.Until
				if t, err := time.Parse(time.RFC3339, until); err == nil {
					until = t.Local().Format("15:04")
				}
				fmt.Fprintf(stdout, "  %s %s until %s, %d request%s\n", okStyle.Render("●"), l.Name, until, l.Requests, pluralS(l.Requests))
			}
		}
	}
	return c
}

func brokerRevokeCommand() *cobra.Command {
	return &cobra.Command{Use: "revoke [sandbox]", Short: "Take back what a sandbox holds, or what they all do", Args: cobra.MaximumNArgs(1),
		Run: func(_ *cobra.Command, args []string) {
			q := ""
			if len(args) > 0 {
				q = "?" + urlQuery("sandbox", args[0])
			}
			n := strings.TrimSpace(string(brokerCall("POST", "/v1/revoke"+q)))
			okf("revoked %s. A sandbox that needs one again has to ask you", n)
		}}
}

func brokerRefreshCommand() *cobra.Command {
	return &cobra.Command{Use: "refresh", Short: "Get the credential list from your tab again, after adding or changing one", Args: cobra.NoArgs,
		Run: func(*cobra.Command, []string) {
			brokerCall("POST", "/v1/refresh")
			okf("got the credential list")
		}}
}
