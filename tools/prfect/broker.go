package main

// The session broker: `prfect run`'s proxy, stretched over a whole Rex
// session, starting with no secrets at all.
//
//	prfect rex up      opens a "prfect" pane in this Rex session; your tab shares
//	                   the *catalog* of your credentials (names, hosts, env
//	                   variables; never a secret)
//	eval "$(prfect rex env)"
//	                   gives a shell (and any agent started from it) the proxy,
//	                   the CA, and a placeholder for every credential
//	gh pr create       the first request that needs GitHub's secret is held;
//	                   the pane that made it shows "blocked: auth" in Rex, and
//	                   your tab asks: deny, 15 min, 1 hour, or this session
//	prfect want github --why "open the PR"
//	                   the same, ahead of time, in the agent's own words
//
// A lease ends when its time is up, when you revoke it, or when the broker
// stops, and the broker is a pane in the session: closing the session closes
// it, so nothing outlives the work it was granted for.
//
// What's held to the same rules as `prfect run` (RUN.md): secrets live only in
// this process's memory; the per-session CA is name-constrained to the
// catalog's hosts; a secret is only added on HTTPS to its own hosts; any other
// host is tunnelled untouched. What's new is the gate: a request is only held
// for approval when it would carry a secret (it holds a placeholder, or the
// credential adds a header it lacks). An agent's own traffic, with its own
// keys, passes straight through.

import (
	"cmp"
	"context"
	"crypto/subtle"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/signal"
	"path/filepath"
	"regexp"
	"slices"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/spf13/cobra"
)

// catalogEntry describes one credential without its secret: what the tab
// shares when a broker starts (pairMsg.Catalog).
type catalogEntry struct {
	ID         int64      `json:"id"`
	Name       string     `json:"name"`
	Hosts      []string   `json:"hosts"`
	Env        string     `json:"env,omitempty"`
	Header     string     `json:"header,omitempty"`
	BaseURL    string     `json:"base_url,omitempty"`
	BaseURLEnv string     `json:"base_url_env,omitempty"`
	Intercept  *bool      `json:"intercept,omitempty"` // credential.Intercept
	Sign       string     `json:"sign,omitempty"`      // credential.Sign: "aws-sigv4", "google"
	Project    string     `json:"project,omitempty"`   // google: the default project (not secret)
	JWT        *jwtSpec   `json:"jwt,omitempty"`       // jwt: how its tokens are made (no key)
	OAuth      *oauthSpec `json:"oauth,omitempty"`     // oauth: where it signs in (no tokens, no client secret)
	Prefix     string     `json:"prefix,omitempty"`    // the secret's well-known prefix (ghp_, sk-ant-…), for the placeholder
	From       string     `json:"from,omitempty"`      // "" for your own vault, else e.g. team “infra”
	Kind       string     `json:"kind,omitempty"`      // "" for a credential; "github-app": a lease mints a token for one repository (github.go)
	AppID      int64      `json:"app_id,omitempty"`    // github-app
	// RequireApproval: a Rex session asks you before it gets this one. Off,
	// your tab lends it for the session while it's unlocked, without a
	// dialog (web/app.js pairOpen); this only says whether to show the pane
	// as waiting. The tab decides, from the credential it opens.
	RequireApproval bool `json:"require_approval,omitempty"`
}

// asks says whether a request for k may wait on you: it requires approval,
// or it's lent by something that asks anyway (an App's token, the Mac
// app's vault, an SSH key you said to ask for).
func (k *known) asks(p *pendingGrant) bool {
	return k.RequireApproval || k.isApp() || p.vault
}

// known is a catalog entry the broker can ask for: validated like a real
// credential, with the placeholder every pane gets for it.
type known struct {
	catalogEntry
	shape *credential // hosts, header and env, validated; no secret
}

func (k *known) placeholder() string { return k.shape.placeholder }

func (k *known) isApp() bool { return k.Kind == githubAppKind }

// isGitHubToken is a plain GitHub token (yours: gh's login, a PAT): lent one
// repository at a time, with the proxy, not GitHub, holding it to that
// repository (perRepo).
func (k *known) isGitHubToken() bool {
	if k.isApp() {
		return false
	}
	for _, h := range k.Hosts {
		if h, _ := splitHostPort(h); h == "api.github.com" || h == "github.com" {
			return true
		}
	}
	return false
}

// perRepo says whether a lease is for one repository: an App's token, or
// a GitHub token the proxy pins. Each repository is its own approval.
// An SSH key's lease is per destination the same way (sshagent.go).
func (k *known) perRepo() bool { return k.isApp() || k.isGitHubToken() || k.isSSH() }

// needs says whether a request would carry this credential's secret: it
// holds the placeholder, or the credential adds a header it doesn't have.
func (k *known) needs(r *http.Request) bool {
	return needsCredential(r, k.placeholder(), k.Header)
}
func needsCredential(r *http.Request, ph, header string) bool {
	for name, vs := range r.Header {
		for _, v := range vs {
			if strings.Contains(v, ph) {
				return true
			}
			if name == "Authorization" {
				if u, pw, ok := parseBasic(v); ok && strings.Contains(u+":"+pw, ph) {
					return true
				}
			}
		}
	}
	if strings.Contains(r.URL.RawQuery, ph) {
		return true
	}
	if header != "" {
		name, _, _ := strings.Cut(header, ":")
		v := r.Header.Get(name)
		return v == "" || holdsStandIn(v)
	}
	return false
}

// validCatalog checks what the tab sent the way parseCredential checks an
// item, and gives each entry its placeholder.
func validCatalog(entries []catalogEntry) ([]*known, error) {
	var out []*known
	seen := map[int64]bool{}
	for _, e := range entries {
		if seen[e.ID] {
			continue
		}
		seen[e.ID] = true
		switch e.Kind {
		case "":
		case githubAppKind:
			// Its token only ever goes to GitHub, whatever the entry says.
			e.Hosts, e.Header, e.BaseURL, e.BaseURLEnv, e.Intercept, e.Prefix = githubAppHosts, "", "", "", nil, "ghs_"
			if e.Env == "" {
				e.Env = "GH_TOKEN"
			}
		default:
			continue // a kind this prfect doesn't know
		}
		body, _ := json.Marshal(map[string]any{"v": 1, "secret": "catalog", "hosts": e.Hosts, "env": e.Env, "header": e.Header, "base_url": e.BaseURL, "base_url_env": e.BaseURLEnv, "intercept": e.Intercept, "sign": e.Sign, "google_project": e.Project, "jwt": e.JWT, "oauth": e.OAuth})
		c, err := parseCredential(e.ID, SealMeta{Kind: credentialKind, Name: e.Name}, body)
		if err != nil {
			return nil, err
		}
		prefix := ""
		if slices.Contains(keyPrefixes, e.Prefix) {
			prefix = e.Prefix
		}
		c.placeholder = prefix + "prfect_placeholder_" + randHex(16)
		if c.Sign == signAWS {
			c.placeholder = awsPlaceholder()
		}
		e.Hosts, e.Env = c.Hosts, c.Env // parseCredential's defaults (AWS: AWS_SECRET_ACCESS_KEY)
		out = append(out, &known{catalogEntry: e, shape: c})
	}
	return legacyWranglerCatalog(out), nil
}

// grantRequest is one ask for a credential.
type grantRequest struct {
	Requester string            // the proxy user: rex-<block uuid>, or "prfect" outside Rex
	Pane      *paneInfo         // Rex's view of that pane (nil outside Rex)
	Command   string            // what's asking: "GET api.github.com/user" or "prfect want github"
	Why       string            // the requester's reason, if it gave one
	TTL       time.Duration     // what it asked for (0: no preference)
	Repo      string            // github-app, GitHub token: the one repository (owner/name)
	Unpinned  bool              // a GitHub token's request the repository can't be told from (GraphQL)
	Perms     map[string]string // github-app: the permissions (nil: leasePerms)
	Peer      peerRef           // the connection it came on: who's asking (proc.go)
	Verdict   *verdict          // what the classifiers made of it (classify.go), once they've looked

	decide   <-chan paneChoice // the pane's keypresses for this request (approve.go)
	approver approverKey       // who signs the pane's approvals for it, if anyone
}

// asker is your prfect tab, as the broker sees it. Tests swap in a fake.
type asker interface {
	catalog(info *rexInfo) ([]catalogEntry, error)
	// grant returns the credential and how long you allowed it: 0 for the
	// rest of the session.
	grant(k *known, req grantRequest, info *rexInfo) (*credential, time.Duration, error)
	// sign asks for a GitHub App JWT for req's repository and permissions.
	// renew names a lease the tab approved already, so it signs without
	// asking; it returns the lease's id (to renew with) and its length.
	sign(k *known, req grantRequest, info *rexInfo, renew string) (jwt string, ttl time.Duration, lease string, err error)
	// allowApprover asks whether info's approver (approver.go) may approve
	// this session's requests: one turned up after the catalog.
	allowApprover(info *rexInfo) error
}

type lease struct {
	key       string
	known     *known
	cred      *credential
	until     time.Time // zero: until the session ends
	grantedAt time.Time
	for_      string         // who it was granted to first
	verdict   *verdict       // the classifiers', for the request that got it
	panes     map[string]int // requester -> requests it went into

	// github-app leases: a token for one repository, renewed before GitHub
	// expires it, revoked when the lease ends.
	repo     string
	unpinned int // GitHub token: requests that named no repository (GraphQL, /user)
	perms    map[string]string
	tokenExp time.Time
	renewID  string
	req      grantRequest
}

func (l *lease) live(now time.Time) bool { return l.until.IsZero() || now.Before(l.until) }

type pendingGrant struct {
	k     *known
	done  chan struct{}
	cred  *credential
	err   error
	req   grantRequest
	since time.Time
	from  map[string]bool // requesters waiting on it

	decide chan paneChoice // the pane's keypress, to the tab (approve.go)
	touch  string          // what the pane is doing about it: "Touch ID…", or why that failed

	// The Mac app's vault holds it (vault.go): the app answers, not the tab.
	vault  bool
	supply chan vaultAnswer
}

type brokerEvent struct {
	at   time.Time
	ok   bool
	text string
}

const (
	askTimeout   = 3 * time.Minute  // how long a request is held for your answer
	denyCooldown = 90 * time.Second // after a denial, asks for the same credential fail at once
)

type broker struct {
	session rexInfo
	ask     asker
	known   atomic.Pointer[[]*known] // the catalog: catalog() reads it; prfectd swaps it on a refresh
	proxy   *credProxy
	pass    string              // the proxy's password for this session (prfectd: one per session)
	vault   func(id int64) bool // prfectd: whether the Mac app's vault holds a credential (vault.go)
	addr    string              // the proxy's 127.0.0.1:port
	dir     string              // CA files; removed at the end
	sock    string              // the control socket
	caFile  string
	bundle  string

	// caMu serializes writing the CA files with removing them: close()
	// sets caClosed under it, so a repair (keepCAFiles) already under way
	// can't make the folder again after it's gone.
	caMu     sync.Mutex
	caClosed bool

	mu       sync.Mutex
	ghSocks  map[string]ghSock // block -> gh's socket (ghsock.go)
	ghClosed bool
	leases   map[string]*lease // leaseKey
	pending  map[string]*pendingGrant
	denied   map[string]time.Time
	events   []brokerEvent
	changed  chan struct{}
	now      func() time.Time

	// strict: a credential's hosts get prfect's placeholder or nothing; a
	// request carrying some other token (gh's keychain login, say) is
	// refused, so a session's access to them goes through you.
	strict bool

	// daemon: this session lives in prfectd (daemon.go), which owns the
	// proxy's listener, the CA files and the control socket.
	daemon bool
	done   chan struct{} // closed when the session ends: stops its janitor

	// The approver (approver.go): who signs the pane's approvals now, and
	// which approver keys the tab has allowed or refused.
	approver      approverKey
	localApprover approverKey
	localID       approverIdentity
	allowed       map[string]bool
	refused       map[string]bool
	askAgain      map[string]time.Time // approvers to ask the tab about again, and when (refusedApprover)

	// ssh is the session's SSH agent (sshagent.go), in front of where
	// your keys live; nil when there's nowhere.
	ssh *sshGate

	// The classifiers (classify.go): on in prfectd, which remembers.
	mem     *memory
	source  string // the repository the session started in
	suggest []clue // what the session will likely want

}

func newBroker(session rexInfo, ask asker, entries []catalogEntry) (*broker, error) {
	ks, err := validCatalog(entries)
	if err != nil {
		return nil, fmt.Errorf("the catalog from your tab: %v", err)
	}
	if len(ks) == 0 {
		return nil, errors.New("your vault has no credentials yet: make one with “+ New credential”")
	}
	shapes := make([]*credential, len(ks))
	for i, k := range ks {
		shapes[i] = k.shape
	}
	// The CA covers every catalog host (and only those): which ones get a
	// secret is decided per request, below.
	p, err := newCredProxy(nil, time.Time{})
	if err != nil {
		return nil, err
	}
	if p.ca, err = newLocalCA(shapes, time.Time{}); err != nil {
		return nil, err
	}
	b := newSessionBroker(session, ask, p, p.nonce)
	b.setCatalog(ks)
	return b, nil
}

// newSessionBroker is a broker's per-session state around a proxy it may
// share with other sessions (prfectd), told apart by its password.
func newSessionBroker(session rexInfo, ask asker, p *credProxy, pass string) *broker {
	return &broker{
		session: session, ask: ask, proxy: p, pass: pass,
		leases: map[string]*lease{}, pending: map[string]*pendingGrant{}, denied: map[string]time.Time{},
		changed: make(chan struct{}, 1), now: time.Now, done: make(chan struct{}),
		allowed: map[string]bool{}, refused: map[string]bool{}, askAgain: map[string]time.Time{},
	}
}

// catalog is the credentials this session can ask for.
func (b *broker) catalog() []*known {
	if ks := b.known.Load(); ks != nil {
		return *ks
	}
	return nil
}

func (b *broker) setCatalog(ks []*known) { b.known.Store(&ks) }

func (b *broker) poke() {
	select {
	case b.changed <- struct{}{}:
	default:
	}
}

func (b *broker) logf(ok bool, format string, a ...any) {
	b.mu.Lock()
	b.events = append(b.events, brokerEvent{b.now(), ok, fmt.Sprintf(format, a...)})
	if len(b.events) > 500 {
		b.events = b.events[len(b.events)-500:]
	}
	b.mu.Unlock()
	b.poke()
}

// knownFor lists the catalog credentials for a host.
func (b *broker) knownFor(hostport string) []*known {
	var out []*known
	for _, k := range b.catalog() {
		if k.shape.matches(hostport) {
			out = append(out, k)
		}
	}
	return out
}

// wantWhere asks the broker where a want for q would wait; an older
// broker doesn't say (an error).
func wantWhere(sock, q string, session any) (string, error) {
	v := url.Values{"q": {q}}
	if s, ok := session.(string); ok && s != "" {
		v.Set("session", s)
	}
	resp, err := brokerClient(sock).Get("http://broker/v1/want/where?" + v.Encode())
	if err != nil {
		return "", err
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(io.LimitReader(resp.Body, 512))
	if resp.StatusCode != http.StatusOK {
		return "", errors.New(resp.Status)
	}
	return strings.TrimSpace(string(b)), nil
}

// waitsOn says where a request for k waits for you: this Mac's vault
// (the prfect app asks for Touch ID), a pane's Touch ID approver, or the tab.
func (b *broker) waitsOn(k *known) string {
	b.mu.Lock()
	vault, approver, label := b.vault, b.approver, b.session.ApproverLabel
	b.mu.Unlock()
	switch {
	case k.isApp():
		return "in the prfect tab"
	case vault != nil && vault(k.ID):
		return "with Touch ID on this Mac (the prfect app asks)"
	case approver != nil && label != "":
		return "in the prfect pane, with Touch ID on " + label
	}
	return "in the prfect tab"
}

// find resolves what an agent typed: an id, a name (any case, or a unique
// prefix), or a host.
func (b *broker) find(q string) (*known, error) {
	q = strings.TrimSpace(strings.TrimPrefix(q, "#"))
	if id, err := strconv.ParseInt(q, 10, 64); err == nil {
		for _, k := range b.catalog() {
			if k.ID == id {
				return k, nil
			}
		}
	}
	lq := strings.ToLower(q)
	var exact, prefix []*known
	for _, k := range b.catalog() {
		n := strings.ToLower(k.Name)
		if n == lq {
			exact = append(exact, k)
		}
		if strings.Contains(n, lq) {
			prefix = append(prefix, k)
		}
	}
	// "github" with both a token and an App: the App, whose tokens are narrower.
	var apps []*known
	for _, k := range prefix {
		if k.isApp() {
			apps = append(apps, k)
		}
	}
	switch {
	case len(apps) == 1:
		return apps[0], nil
	case len(exact) == 1:
		return exact[0], nil
	case len(prefix) == 1:
		return prefix[0], nil
	}
	if host := strings.TrimPrefix(strings.TrimPrefix(lq, "https://"), "http://"); host != "" {
		host, _, _ = strings.Cut(host, "/")
		if ks := b.knownFor(host); len(ks) == 1 {
			return ks[0], nil
		}
	}
	var names []string
	for _, k := range b.catalog() {
		names = append(names, k.Name)
	}
	if len(prefix) > 1 {
		return nil, fmt.Errorf("%q matches more than one credential; use one of: %s", q, strings.Join(names, ", "))
	}
	return nil, fmt.Errorf("no credential matches %q; this session can ask for: %s", q, strings.Join(names, ", "))
}

var errDeniedRecently = errors.New("denied")

// acquire returns the credential's live lease, or asks your tab for one and
// waits. Requests for the same credential share one question.
func (b *broker) acquire(ctx context.Context, k *known, req grantRequest) (*credential, error) {
	if k.perRepo() && req.Repo == "" {
		return nil, errNoRepo
	}
	key := leaseKey(k, req.Repo)
	b.mu.Lock()
	if l := b.leases[key]; l != nil {
		if l.live(b.now()) {
			l.panes[req.Requester]++
			if req.Unpinned {
				l.unpinned++
			}
			c := l.cred
			b.mu.Unlock()
			return c, nil
		}
		b.mu.Unlock()
		b.endLease(l, "expired")
		b.mu.Lock()
	}
	if t, ok := b.denied[key]; ok && b.now().Sub(t) < denyCooldown {
		b.mu.Unlock()
		return nil, errDeniedRecently
	}
	p := b.pending[key]
	if p == nil && req.Verdict == nil && b.mem != nil && !k.isSSH() {
		// A new lease: who's asking is looked at first (it runs a process
		// or two, so not under the lock), then the request starts over.
		b.mu.Unlock()
		v := b.classifyRequest(k, &req)
		req.Verdict = &v
		return b.acquire(ctx, k, req)
	}
	if p == nil {
		p = &pendingGrant{k: k, done: make(chan struct{}), req: req, since: b.now(), from: map[string]bool{}, decide: make(chan paneChoice, 1)}
		p.req.decide, p.req.approver = p.decide, b.approver
		if !k.isApp() && b.vault != nil && b.vault(k.ID) {
			p.vault, p.supply = true, make(chan vaultAnswer, 1)
		}
		b.pending[key] = p
		go b.resolve(k, key, p)
	}
	p.from[req.Requester] = true
	b.mu.Unlock()
	b.poke()

	t := time.NewTimer(askTimeout)
	defer t.Stop()
	select {
	case <-p.done:
		if p.err != nil {
			return nil, p.err
		}
		b.mu.Lock()
		if l := b.leases[key]; l != nil {
			l.panes[req.Requester]++
		}
		b.mu.Unlock()
		return p.cred, nil
	case <-ctx.Done():
		return nil, ctx.Err()
	case <-t.C:
		return nil, errAskTimeout
	}
}

var (
	errAskTimeout = errors.New("no answer in prfect yet")
	errNoRepo     = errors.New("which repository? A GitHub App token is for one repository")
)

// leaseKey: one lease per credential, or per credential and repository.
func leaseKey(k *known, repo string) string {
	if k.perRepo() {
		return fmt.Sprintf("%d:%s", k.ID, repo)
	}
	return strconv.FormatInt(k.ID, 10)
}

func (k *known) label(repo string) string {
	if k.perRepo() && repo != "" {
		return k.Name + " · " + repo
	}
	return k.Name
}

// resolve asks the tab, while the waiting pane shows it's blocked on you.
func (b *broker) resolve(k *known, key string, p *pendingGrant) {
	who := describeRequester(p.req)
	name := k.label(p.req.Repo)
	// The pane shows it waits on you. A credential that doesn't require
	// approval normally comes back at once, so the pane is only flagged if
	// it hasn't after a moment (an older tab, or one that's locked, asks).
	// That slow one may not be waiting on you at all (a slow connection to
	// an unlocked tab), so it says it's waiting, not "approve".
	var flagMu sync.Mutex
	flagged, settled := false, false
	flag := func(msg string) {
		flagMu.Lock()
		defer flagMu.Unlock()
		if !settled {
			flagged = true
			flagPane(p.req.Pane, key, "blocked", "auth", "prfect: "+name, msg)
		}
	}
	v := p.req.Verdict
	if k.asks(p) || v != nil && v.Ask {
		if v != nil && v.Ask && !k.asks(p) {
			flag(fmt.Sprintf("Approve %s in prfect (%s): %s", name, v.Why, p.req.Command))
			b.logf(false, "asking for %s, because %s ← %s", name, v.Why, who)
		} else {
			flag(fmt.Sprintf("Approve %s in prfect: %s", name, p.req.Command))
			b.logf(false, "asking for %s ← %s", name, who)
		}
	} else {
		t := time.AfterFunc(2*time.Second, func() {
			flag(fmt.Sprintf("Waiting for prfect to lend %s (if your tab asks, answer it there): %s", name, p.req.Command))
		})
		defer t.Stop()
		b.logf(false, "getting %s ← %s", name, who)
	}
	settle := func() bool {
		flagMu.Lock()
		defer flagMu.Unlock()
		settled = true
		return flagged
	}

	b.mu.Lock()
	info := b.session
	b.mu.Unlock()
	if p.req.Pane != nil {
		info.Pane, info.App, info.Doing = p.req.Pane.Label, p.req.Pane.App, p.req.Pane.Doing
	}
	l := &lease{key: key, known: k, grantedAt: b.now(), for_: who, panes: map[string]int{}, repo: p.req.Repo, req: p.req, verdict: v}
	if p.req.Unpinned {
		l.unpinned = 1
	}
	var c *credential
	var ttl time.Duration
	var err error
	from := "from your prfect tab" // where the secret came from: in the log
	switch {
	case k.isApp():
		from = "minted by prfect, signed by your tab"
		c, ttl, err = b.mintLease(k, l, &info, "")
	case k.isSSH():
		// Nothing to fetch: the key stays where it lives. Your OK is the
		// approver's signature, checked here (sshagent.go).
		from = "signed by " + info.ApproverLabel + "'s Touch ID; the key stays in " + b.sshBackendName()
		ttl, err = b.decideSSH(k, p)
		c = k.shape
	case p.vault:
		// The prfect app opens its box for it, after Touch ID or under an
		// unlock you gave this session (vault.go).
		t := time.NewTimer(askTimeout)
		select {
		case a := <-p.supply:
			if err = a.err; err == nil {
				c, err = vaultCredential(k.ID, a.plain)
				ttl = a.ttl
			}
			from = "from this Mac's vault, after Touch ID"
			if a.unlocked {
				from = "from this Mac's vault, under the unlock you gave this session"
			}
		case <-t.C:
			err = errAskTimeout
		}
		t.Stop()
		if err == nil && !sameHosts(c.Hosts, k.Hosts) {
			err = fmt.Errorf("%s changed since this session started (its hosts differ): restart the broker", k.Name)
		}
	default:
		c, ttl, err = b.ask.grant(k, p.req, &info)
		if err == nil && !sameHosts(c.Hosts, k.Hosts) {
			err = fmt.Errorf("%s changed since this session started (its hosts differ): restart the broker", k.Name)
		}
	}
	b.mu.Lock()
	delete(b.pending, key)
	if err != nil {
		b.denied[key] = b.now()
	} else {
		c.placeholder = k.placeholder()
		l.cred = c
		if ttl > 0 {
			l.until = b.now().Add(ttl)
		}
		b.leases[key] = l
		delete(b.denied, key)
	}
	p.cred, p.err = c, err
	close(p.done)
	b.mu.Unlock()

	wasFlagged := settle()
	if err != nil {
		// error lasts until you've seen it (Rex decides when): the agent
		// was refused, and may say why in its own words.
		flagPane(p.req.Pane, key, "error", "", "prfect: "+name, name+" was not approved")
		b.logf(false, "%s not approved (%v) ← %s", name, err, who)
	} else {
		// Approved: nothing left to show; the program carries on and
		// reports its own status.
		if wasFlagged {
			flagPane(p.req.Pane, key, "clear", "", "", "")
		}
		extra := ""
		if k.isApp() {
			extra = " (" + permsText(l.perms) + ")"
		}
		b.logf(true, "%s approved %s%s, %s ← %s", name, untilText(ttl), extra, from, who)
		b.learn(k, p.req)
		if k.isApp() {
			go b.renewLoop(l)
		}
	}
}

func sameHosts(a, b []string) bool {
	a, b = slices.Clone(a), slices.Clone(b)
	sort.Strings(a)
	sort.Strings(b)
	return slices.Equal(a, b)
}

func untilText(ttl time.Duration) string {
	if ttl <= 0 {
		return "for this session"
	}
	return "for " + shortDur(ttl)
}

func describeRequester(r grantRequest) string {
	if r.Verdict != nil && r.Verdict.PID != 0 {
		who := r.Verdict.Summary
		if r.Pane != nil && r.Pane.Label != "" {
			who += " in “" + r.Pane.Label + "”"
		}
		return who
	}
	if r.Pane == nil {
		return r.Command
	}
	who := r.Pane.App
	if who == "" {
		who = "a program"
	}
	if r.Pane.Label != "" {
		who += " in “" + r.Pane.Label + "”"
	}
	return who
}

// revoke ends leases: one credential, or all of them (k nil).
func (b *broker) revoke(k *known) int {
	b.mu.Lock()
	var ended []*lease
	for _, l := range b.leases {
		if k == nil || l.known.ID == k.ID {
			ended = append(ended, l)
		}
	}
	b.mu.Unlock()
	n := 0
	for _, l := range ended {
		if b.dropLease(l) {
			n++
		}
	}
	if n > 0 {
		what := "every credential"
		if k != nil {
			what = k.Name
		}
		b.logf(false, "revoked %s", what)
	}
	return n
}

// ---- the proxy ----

func (b *broker) authorized(r *http.Request) (string, bool) {
	user, pass, ok := parseBasic(r.Header.Get("Proxy-Authorization"))
	if !ok || subtle.ConstantTimeCompare([]byte(pass), []byte(b.pass)) != 1 {
		return "", false
	}
	return user, true
}

func (b *broker) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if pass, user, ok := gceHost(r.Host); ok && r.Method != http.MethodConnect && !r.URL.IsAbs() {
		if !samePass(pass, b.pass) {
			http.NotFound(w, r)
			return
		}
		b.serveGCE(w, r, r.URL.Path, cmp.Or(user, "prfect"))
		return
	}
	if r.Method == http.MethodConnect || r.URL.IsAbs() {
		user, ok := b.authorized(r)
		if !ok {
			proxyAuthRequired(w)
			return
		}
		b.serveProxy(w, r, user)
		return
	}
	// base URL mode: /<password>/<host>/<path>
	rest, ok := strings.CutPrefix(r.URL.EscapedPath(), "/"+b.pass+"/")
	if !ok {
		http.NotFound(w, r)
		return
	}
	b.serveBase(w, r, rest)
}

func proxyAuthRequired(w http.ResponseWriter) {
	w.Header().Set("Proxy-Authenticate", `Basic realm="prfect"`)
	http.Error(w, "prfect: proxy password required", http.StatusProxyAuthRequired)
}

// serveProxy handles a proxy request whose password named this session.
func (b *broker) serveProxy(w http.ResponseWriter, r *http.Request, user string) {
	if r.Method != http.MethodConnect { // plain http://: passed on, never given a secret
		b.proxy.reverse(r.URL.Scheme, r.URL.Host, nil).ServeHTTP(w, r)
		return
	}
	ks := b.knownFor(r.Host)
	if len(ks) == 0 {
		b.proxy.tunnel(w, r.Host)
		return
	}
	shapes, ours := make([]*credential, len(ks)), false
	for i, k := range ks {
		shapes[i] = k.shape
		ours = ours || !agentOwned(k.Env)
	}
	// The agent's own API (ANTHROPIC_*) goes through HTTPS_PROXY with its
	// own key, as it should: no note for that.
	if !anyIntercepted(shapes) {
		if ours {
			b.proxy.bypassed(r.Host, shapes, true)
		}
		b.proxy.tunnel(w, r.Host)
		return
	}
	if ours {
		b.proxy.bypassed(r.Host, shapes, false)
	}
	hostport := r.Host
	b.proxy.interceptWith(w, hostport, func(target string) http.Handler { return b.gated(target, hostport, user, true) })
}

// serveBase handles a base-URL request, rest being what follows the
// password: [@<pane user>/]<host>/<path>. A pane's base URLs name it (env),
// the way its HTTPS_PROXY user does, so what it asks for says which pane.
func (b *broker) serveBase(w http.ResponseWriter, r *http.Request, rest string) {
	requester := "prfect"
	if u, after, ok := strings.Cut(rest, "/"); ok && strings.HasPrefix(u, "@") {
		if !paneUser.MatchString(u[1:]) {
			http.NotFound(w, r)
			return
		}
		requester, rest = u[1:], after
	}
	if after, ok := strings.CutPrefix(rest, "gce"); ok && (after == "" || after[0] == '/') {
		b.serveGCE(w, r, after, requester)
		return
	}
	host, r2, err := baseTarget(r, rest)
	if err != nil {
		http.Error(w, "prfect: "+err.Error(), http.StatusBadRequest)
		return
	}
	if len(b.knownFor(host)) == 0 {
		http.Error(w, "prfect: "+host+" isn't a host of any credential in this session", http.StatusForbidden)
		return
	}
	b.gated(host, host, requester, false).ServeHTTP(w, r2)
}

var paneUser = regexp.MustCompile(`^rex-[A-Za-z0-9-]{1,80}$`)

// serveGCE is the metadata server for the session's Google credential: a
// token request leases it like any other request that needs a secret.
func (b *broker) serveGCE(w http.ResponseWriter, r *http.Request, path, requester string) {
	var k *known
	for _, c := range b.catalog() {
		if c.Sign == signGoogle {
			k = c
			break
		}
	}
	if k == nil {
		http.Error(w, "prfect: no Google credential in this session", http.StatusNotFound)
		return
	}
	b.proxy.serveGCE(w, r, path, k.Project, func() (*credential, error) {
		return b.acquire(r.Context(), k, grantRequest{Requester: requester, Pane: rexPane(blockFromUser(requester)), Command: "Google token (GCE metadata) for " + k.Name, Peer: peerOf(r)})
	})
}

// gated serves the requests inside a credential host's TLS: each one that
// needs a secret waits for its lease. intercepted: this came through
// HTTPS_PROXY, so a credential that's only lent at its base URL
// (intercept: false) isn't added here, even when another credential for
// the same host is.
func (b *broker) gated(target, hostport, requester string, intercepted bool) http.Handler {
	pane := (*paneInfo)(nil)
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		host, _ := splitHostPort(hostport)
		var creds []*credential
		ks := b.knownFor(hostport)
		if intercepted {
			ks = slices.DeleteFunc(ks, func(k *known) bool { return !k.shape.intercepted() })
		}
		if b.strict {
			// Not for the agent's own API (ANTHROPIC_*, CLAUDE_*): rex env
			// leaves its key alone, so it calls with that key, as it should.
			var lent []*known
			for _, k := range ks {
				if !agentOwned(k.Env) {
					lent = append(lent, k)
				}
			}
			if h := foreignAuth(r, lent); h != "" {
				b.refuseForeign(w, lent, h, host)
				return
			}
		}
		for _, k := range ks {
			if !k.needs(r) {
				continue
			}
			if pane == nil {
				pane = rexPane(blockFromUser(requester))
			}
			path := r.URL.Path
			if len(path) > 60 {
				path = path[:60] + "…"
			}
			req := grantRequest{Requester: requester, Pane: pane, Command: r.Method + " " + host + path, Peer: peerOf(r)}
			if k.perRepo() {
				req.Repo = b.repoFor(k, hostport, r.URL.Path, pane)
				// GraphQL, /user, search: the path names no repository, so
				// a plain token's lease can't hold them to one.
				req.Unpinned = k.isGitHubToken() && repoOfRequest(hostport, r.URL.Path) == ""
			}
			c, err := b.acquire(r.Context(), k, req)
			if err != nil {
				b.refuse(w, k, err)
				return
			}
			creds = append(creds, c)
		}
		b.proxy.reverse("https", target, creds).ServeHTTP(w, r)
	})
}

// foreignAuth names a header that carries a credential prfect didn't lend:
// Authorization, or a credential's own header, holding no placeholder.
func foreignAuth(r *http.Request, ks []*known) string {
	names := []string{"Authorization"}
	for _, k := range ks {
		if k.Header != "" {
			name, _, _ := strings.Cut(k.Header, ":")
			names = append(names, http.CanonicalHeaderKey(strings.TrimSpace(name)))
		}
	}
	for _, name := range names {
		v := r.Header.Get(name)
		if v == "" {
			continue
		}
		ours := false
		for _, k := range ks {
			if k.needs(r) && (strings.Contains(v, k.placeholder()) || name == "Authorization" && basicHolds(v, k.placeholder()) || k.headerName() == name && holdsStandIn(v)) {
				ours = true
			}
		}
		if !ours {
			return name
		}
	}
	return ""
}

// headerName is the header the credential adds, canonical ("" if none).
func (k *known) headerName() string {
	name, _, _ := strings.Cut(k.Header, ":")
	return http.CanonicalHeaderKey(strings.TrimSpace(name))
}

func basicHolds(v, ph string) bool {
	u, pw, ok := parseBasic(v)
	return ok && strings.Contains(u+":"+pw, ph)
}

func (b *broker) refuseForeign(w http.ResponseWriter, ks []*known, header, host string) {
	b.logf(false, "refused a request to %s with a token prfect didn't lend (%s)", host, header)
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	w.Header().Set("X-Prfect", "foreign-credential")
	w.WriteHeader(http.StatusForbidden)
	env := ""
	for _, k := range ks {
		if k.Env != "" {
			env = "$" + k.Env
			break
		}
	}
	fmt.Fprintf(w, "prfect: this request to %s carries a credential prfect didn't lend (in its %s header).\n"+
		"In this session, access to %s goes through prfect, with the user's approval each time. Use %s, which prfect fills in;\n"+
		"don't switch to another account or token (no `gh auth token`, `gh auth switch`, or keychain logins).\n"+
		"  prfect want %q --why \"<what you're doing>\"\n", host, header, host, cmp.Or(env, "the placeholder from `prfect rex env`"), ks[0].Name)
}

// refuse answers in words an agent can act on.
func (b *broker) refuse(w http.ResponseWriter, k *known, err error) {
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	w.Header().Set("X-Prfect", "not-approved")
	w.WriteHeader(http.StatusForbidden)
	switch {
	case errors.Is(err, errNoRepo):
		fmt.Fprintf(w, "prfect: %q is lent for one repository at a time, and this request doesn't say which.\n"+
			"Run it from the repository's folder, or ask for the repository first:\n"+
			"  prfect want %q --repo owner/name --why \"<what you're doing>\"\n", k.Name, k.Name)
	case errors.Is(err, errAskTimeout):
		fmt.Fprintf(w, "prfect: this request needs the user's approval to use the credential %q (%s), and they haven't answered yet.\n"+
			"Tell the user you're waiting for them to approve %q in prfect, then retry. Or ask ahead, with a reason:\n"+
			"  prfect want %q --why \"<what you're doing>\"\n", k.Name, strings.Join(k.Hosts, ", "), k.Name, k.Name)
	case errors.Is(err, errDeniedRecently), isDenied(err):
		fmt.Fprintf(w, "prfect: the user did not approve the credential %q (%s) for this session.\n"+
			"Don't retry or look for another way in. Tell the user what you were trying to do and why you need %q;\n"+
			"if they agree, they'll approve it, or you can ask with a reason:\n"+
			"  prfect want %q --why \"<what you're doing>\"\n", k.Name, strings.Join(k.Hosts, ", "), k.Name, k.Name)
	default:
		fmt.Fprintf(w, "prfect: couldn't get the credential %q: %v\n", k.Name, err)
	}
}

func isDenied(err error) bool {
	var d errDenied
	return errors.As(err, &d)
}

// ---- the control socket: prfect rex env | want | status | revoke ----

type wantReply struct {
	OK      bool     `json:"ok"`
	Name    string   `json:"name,omitempty"`
	Hosts   []string `json:"hosts,omitempty"`
	Env     string   `json:"env,omitempty"`
	Until   string   `json:"until,omitempty"`
	Error   string   `json:"error,omitempty"`
	Already bool     `json:"already,omitempty"`
	Repo    string   `json:"repo,omitempty"`
	Perms   string   `json:"perms,omitempty"`
}

func (b *broker) control() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /v1/env", func(w http.ResponseWriter, r *http.Request) {
		all := r.URL.Query().Get("all") == "1"
		if cwd := r.URL.Query().Get("cwd"); cwd != "" && b.mem != nil {
			b.mu.Lock()
			known := b.source != ""
			b.mu.Unlock()
			if !known {
				go func() {
					if repo := repoOfDirCached(cwd); repo != "" {
						b.setSource(repo)
					}
				}()
			}
		}
		for _, kv := range b.env(r.URL.Query().Get("block"), all) {
			k, v, _ := strings.Cut(kv, "=")
			fmt.Fprintf(w, "export %s=%s\n", k, shellQuote(v))
		}
	})
	mux.HandleFunc("GET /v1/status", func(w http.ResponseWriter, r *http.Request) {
		json.NewEncoder(w).Encode(b.status())
	})
	// Where a want for the query will wait, so prfect want can say so
	// before it blocks.
	mux.HandleFunc("GET /v1/want/where", func(w http.ResponseWriter, r *http.Request) {
		k, err := b.find(r.URL.Query().Get("q"))
		if err != nil {
			http.Error(w, err.Error(), http.StatusNotFound)
			return
		}
		fmt.Fprint(w, b.waitsOn(k))
	})
	mux.HandleFunc("POST /v1/want", func(w http.ResponseWriter, r *http.Request) {
		var q struct {
			Query, Why, Block, Repo, Perms string
			For                            int64
		}
		json.NewDecoder(io.LimitReader(r.Body, 1<<16)).Decode(&q)
		reply := func(v wantReply) { json.NewEncoder(w).Encode(v) }
		k, err := b.find(q.Query)
		if err != nil {
			reply(wantReply{Error: err.Error()})
			return
		}
		pane := rexPane(q.Block)
		req := grantRequest{Requester: userForBlock(q.Block), Pane: pane, Command: "prfect want " + k.Name, Why: q.Why, TTL: time.Duration(q.For) * time.Second, Peer: peerOf(r)}
		if k.perRepo() {
			req.Repo = normRepo(q.Repo)
			if req.Repo == "" && pane != nil {
				req.Repo = repoOfDir(pane.Cwd)
			}
			if !repoRe.MatchString(req.Repo) {
				reply(wantReply{Name: k.Name, Error: "which repository? Run it in the repository's folder, or pass --repo owner/name"})
				return
			}
			req.Command = "prfect want " + k.Name + " --repo " + req.Repo
		}
		if k.isApp() {
			perms, err := parsePerms(q.Perms)
			if err != nil {
				reply(wantReply{Name: k.Name, Error: err.Error()})
				return
			}
			req.Perms = perms
		}
		b.mu.Lock()
		l := b.leases[leaseKey(k, req.Repo)]
		already := l != nil && l.live(b.now())
		b.mu.Unlock()
		if pane != nil && q.Why == "" {
			req.Why = pane.Doing
		}
		if _, err := b.acquire(r.Context(), k, req); err != nil {
			msg := err.Error()
			if errors.Is(err, errDeniedRecently) || isDenied(err) {
				msg = "not approved: tell the user why you need " + k.Name + " instead of retrying"
			}
			reply(wantReply{Name: k.Name, Error: msg})
			return
		}
		b.mu.Lock()
		until, perms := "the end of this session", ""
		if l := b.leases[leaseKey(k, req.Repo)]; l != nil {
			if !l.until.IsZero() {
				until = l.until.Format("15:04")
			}
			if l.perms != nil {
				perms = permsText(l.perms)
			}
		}
		b.mu.Unlock()
		reply(wantReply{OK: true, Name: k.Name, Hosts: k.Hosts, Env: k.Env, Until: until, Already: already, Repo: req.Repo, Perms: perms})
	})
	mux.HandleFunc("POST /v1/revoke", func(w http.ResponseWriter, r *http.Request) {
		var q struct{ Query string }
		json.NewDecoder(io.LimitReader(r.Body, 1<<16)).Decode(&q)
		var k *known
		if q.Query != "" {
			var err error
			if k, err = b.find(q.Query); err != nil {
				http.Error(w, err.Error(), http.StatusNotFound)
				return
			}
		}
		fmt.Fprintf(w, "%d\n", b.revoke(k))
	})
	return mux
}

// env is what a pane needs: the proxy (its user names the pane), the CA,
// and a placeholder per credential. Variables that steer the agent's own
// model API (ANTHROPIC_*, by default) are left out, so the agent keeps using
// its own account; `all` includes them.
func (b *broker) env(block string, all bool) []string {
	proxyURL := fmt.Sprintf("http://%s:%s@%s", userForBlock(block), b.pass, b.addr)
	base := fmt.Sprintf("http://%s/%s", b.addr, b.pass)
	if u := userForBlock(block); u != "prfect" {
		base += "/@" + u // serveBase: which pane asks
	}
	noProxy := "localhost,.localhost,127.0.0.1,::1"
	env := []string{
		"HTTPS_PROXY=" + proxyURL, "https_proxy=" + proxyURL, "HTTP_PROXY=" + proxyURL, "http_proxy=" + proxyURL,
		"NO_PROXY=" + noProxy, "no_proxy=" + noProxy,
		"SSL_CERT_FILE=" + b.bundle, "CURL_CA_BUNDLE=" + b.bundle, "REQUESTS_CA_BUNDLE=" + b.bundle, "GIT_SSL_CAINFO=" + b.bundle, "AWS_CA_BUNDLE=" + b.bundle,
		"NODE_EXTRA_CA_CERTS=" + b.caFile, "NODE_USE_ENV_PROXY=1",
		"PRFECT_RUN_BASE=" + base, "PRFECT_RUN_CA=" + b.caFile, "PRFECT_BROKER=" + b.sock,
	}
	if b.daemon {
		// prfect want and friends say which of prfectd's sessions they're in.
		env = append(env, "PRFECT_SESSION="+b.session.SessionID)
	}
	env = append(env, b.sshEnv(block)...)
	env = append(env, b.ghEnv(block)...)
	// Two credentials for one variable (a GitHub token and a GitHub App):
	// the App wins, since its tokens are the narrower ones.
	owner := map[string]*known{}
	for _, k := range b.catalog() {
		if o := owner[k.Env]; k.Env != "" && (o == nil || k.isApp() && !o.isApp()) {
			owner[k.Env] = k
		}
	}
	gce := false
	for _, k := range b.catalog() {
		if k.Sign == signAWS {
			if owner[k.Env] == k {
				env = append(env, awsEnv(k.shape, base)...)
			}
			continue
		}
		if k.Sign == signGoogle {
			if !gce { // one metadata server: the first Google credential
				gce = true
				dir := filepath.Join(filepath.Dir(b.caFile), "gcloud")
				os.Mkdir(dir, 0o700) // empty: your own gcloud login isn't found first
				env = append(env, gceEnv(k.Project, b.addr, b.pass, userForBlock(block), true, dir)...)
			}
			continue
		}
		if k.Env != "" && owner[k.Env] == k && (all || !agentOwned(k.Env)) {
			env = append(env, tokenEnv(k.Env, k.placeholder())...)
			if k.Env == "GH_TOKEN" {
				// gh checks its own releases (cli/cli) in the background,
				// with the placeholder: that would ask you for a cli/cli
				// token, from a pane that never asked for one.
				env = append(env, "GH_NO_UPDATE_NOTIFIER=1")
			}
		}
		if k.BaseURLEnv != "" && (all || !agentOwned(k.BaseURLEnv)) {
			u, _ := url.Parse(k.BaseURL)
			env = append(env, k.BaseURLEnv+"="+base+"/"+u.Host+u.Path)
		}
	}
	return env
}

func agentOwned(v string) bool {
	return strings.HasPrefix(v, "ANTHROPIC_") || strings.HasPrefix(v, "CLAUDE_")
}

type brokerStatus struct {
	Session string        `json:"session"`
	Leases  []leaseStatus `json:"leases"`
	Waiting []leaseStatus `json:"waiting"`
	Known   []leaseStatus `json:"available"`
}

type leaseStatus struct {
	ID       int64    `json:"id"`
	Name     string   `json:"name"`
	Hosts    []string `json:"hosts"`
	Env      string   `json:"env,omitempty"`
	Until    string   `json:"until,omitempty"`
	Requests int      `json:"requests,omitempty"`
	For      string   `json:"for,omitempty"`
	Since    string   `json:"since,omitempty"`
	Repo     string   `json:"repo,omitempty"`
	Perms    string   `json:"perms,omitempty"`
	Kind     string   `json:"kind,omitempty"`
}

func (b *broker) status() brokerStatus {
	b.mu.Lock()
	defer b.mu.Unlock()
	now := b.now()
	st := brokerStatus{Session: b.session.Session}
	busy := map[int64]bool{}
	keys := make([]string, 0, len(b.leases))
	for key := range b.leases {
		keys = append(keys, key)
	}
	sort.Strings(keys)
	for _, key := range keys {
		l := b.leases[key]
		if !l.live(now) {
			continue
		}
		ls := leaseStatus{ID: l.known.ID, Name: l.known.label(l.repo), Hosts: l.known.Hosts, Env: l.known.Env, Repo: l.repo, Until: "session", For: l.for_}
		if !l.until.IsZero() {
			ls.Until = l.until.Format(time.RFC3339)
		}
		if l.perms != nil {
			ls.Perms = permsText(l.perms)
		}
		for _, n := range l.panes {
			ls.Requests += n
		}
		st.Leases = append(st.Leases, ls)
		busy[l.known.ID] = true
	}
	for _, p := range b.pending {
		k := p.k
		st.Waiting = append(st.Waiting, leaseStatus{ID: k.ID, Name: k.label(p.req.Repo), Hosts: k.Hosts, Repo: p.req.Repo,
			For: describeRequester(p.req) + " · " + p.req.Command, Since: p.since.Format(time.RFC3339)})
		busy[k.ID] = true
	}
	for _, k := range b.catalog() {
		if !busy[k.ID] || k.isApp() { // an App can always lend to another repository
			st.Known = append(st.Known, leaseStatus{ID: k.ID, Name: k.Name, Hosts: k.Hosts, Env: k.Env, Kind: k.Kind})
		}
	}
	return st
}

// ---- running it ----

// brokerSock is where a session's broker listens: one per Rex session.
func brokerSock(session string) (string, error) {
	base, err := os.UserCacheDir()
	if err != nil {
		return "", err
	}
	dir := filepath.Join(base, "prfect", "rex")
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return "", err
	}
	os.Chmod(dir, 0o700)
	name := strings.TrimPrefix(session, "session:")
	name = strings.Map(func(r rune) rune {
		if r == '-' || r == '_' || r == '.' || r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' {
			return r
		}
		return '_'
	}, name)
	sock := filepath.Join(dir, name+".sock")
	if len(sock) > 100 { // a Unix socket's path is limited to ~104 bytes
		short := filepath.Join(os.TempDir(), fmt.Sprintf("prfect-%d", os.Getuid()))
		if err := os.MkdirAll(short, 0o700); err != nil {
			return "", err
		}
		if fi, err := os.Lstat(short); err != nil || !fi.IsDir() || fi.Mode().Perm() != 0o700 {
			return "", fmt.Errorf("%s isn't a private folder", short)
		}
		sock = filepath.Join(short, name+".sock")
	}
	return sock, nil
}

func (b *broker) start(sock string) error {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return err
	}
	b.addr = ln.Addr().String()
	go (&http.Server{Handler: b, ReadHeaderTimeout: time.Minute, ErrorLog: log.New(io.Discard, "", 0)}).Serve(ln)

	if b.dir, err = newCADir("rex"); err != nil {
		return err
	}
	b.caFile, b.bundle = filepath.Join(b.dir, "ca.pem"), filepath.Join(b.dir, "bundle.pem")
	b.writeCAs()
	go keepCAFiles(b.done, time.Minute, b.writeCAs, b.caFile, b.bundle)

	if c, err := net.DialTimeout("unix", sock, time.Second); err == nil {
		c.Close()
		return fmt.Errorf("a broker is already running for this session (%s)", sock)
	}
	os.Remove(sock)
	cl, err := net.Listen("unix", sock)
	if err != nil {
		return err
	}
	os.Chmod(sock, 0o600)
	b.sock = sock
	// Which broker this is, for the shell hooks: a pane whose environment
	// came from an earlier broker of the session reloads it.
	os.WriteFile(sock+".gen", []byte(newNonce()+"\n"), 0o600)
	go (&http.Server{Handler: b.control(), ErrorLog: log.New(io.Discard, "", 0)}).Serve(cl)
	go b.janitor()
	return nil
}

// writeCAs writes this broker's own CA files (one not in prfectd).
func (b *broker) writeCAs() {
	b.caMu.Lock()
	defer b.caMu.Unlock()
	if b.caClosed {
		return
	}
	os.MkdirAll(b.dir, 0o700) // a cleaner may have taken the folder
	writeAtomic(b.caFile, b.proxy.ca.pem, 0o644)
	writeAtomic(b.bundle, append(append(systemRoots(), '\n'), b.proxy.ca.pem...), 0o644)
}

func (b *broker) close() {
	select {
	case <-b.done:
	default:
		close(b.done) // stops keepCAFiles
	}
	b.revoke(nil)
	if b.sock != "" {
		os.Remove(b.sock)
		os.Remove(b.sock + ".gen")
	}
	b.caMu.Lock()
	b.caClosed = true // and a repair it was in the middle of
	if b.dir != "" {
		os.RemoveAll(b.dir)
	}
	b.caMu.Unlock()
	b.mu.Lock()
	g := b.ssh
	b.mu.Unlock()
	if g != nil {
		g.close()
	}
	b.closeGH()
}

// tabAsker is the real thing: a pairing with your tab per question.
type tabAsker struct {
	srv     string
	browser bool // open prfect in the browser when no tab is listening

	// For the catalog: only ask a tab that's already open (prfectd's
	// background fetch), and what the dialog says it's for.
	online  bool
	command string
	purpose string

	// onHello hears which browser the tab that answered is in (prfectd
	// tells the app, which can bring that tab forward).
	onHello func(browser string)
}

func (t tabAsker) catalog(info *rexInfo) ([]catalogEntry, error) {
	link, err := startPairingWith(t.srv, cmp.Or(t.command, "prfect rex up"), nil, pairOpts{onHello: t.onHello, browser: t.browser && !t.online, online: t.online, wait: 5 * time.Minute, rex: info,
		purpose: cmp.Or(t.purpose, "Share your credentials' names and hosts (never a secret) with this Rex session, so its agents can ask for one when they need it.")})
	if err != nil {
		return nil, err
	}
	defer link.close()
	if err := link.send(pairMsg{Type: "catalog"}); err != nil {
		return nil, err
	}
	w, err := link.c.next(time.Now().Add(5 * time.Minute))
	if err != nil {
		return nil, err
	}
	var reply pairMsg
	if err := link.in.open(w, &reply); err != nil {
		return nil, err
	}
	switch reply.Type {
	case "catalog":
		// The tab echoes the approver key if you let the pane approve with it.
		if reply.Rex == nil || reply.Rex.Approver != info.Approver {
			info.Approver = ""
		}
		return reply.Catalog, nil
	case "deny":
		return nil, errDenied{reply.Reason}
	default:
		return nil, fmt.Errorf("your prfect tab doesn't know this request (%q): reload it to get the newest version", reply.Type)
	}
}

func (t tabAsker) grant(k *known, req grantRequest, info *rexInfo) (*credential, time.Duration, error) {
	purpose := req.Why
	if purpose == "" && req.Pane != nil && req.Pane.Doing != "" {
		purpose = req.Pane.Doing
	}
	link, err := startPairingWith(t.srv, req.Command, []int64{k.ID}, pairOpts{onHello: t.onHello, browser: t.browser, wait: askTimeout, purpose: purpose, rex: info})
	if err != nil {
		return nil, 0, err
	}
	defer link.close()
	nonce, stop := newNonce(), make(chan struct{})
	defer close(stop) // before link.close: deferred calls run last-first
	if req.decide != nil {
		go relayDecisions(link, req.approver, req.decide, stop, k.ID, req.Repo, nonce)
	}
	m := pairMsg{Type: "open", ID: k.ID, TTL: int64(req.TTL / time.Second), Nonce: nonce}
	if req.Repo != "" {
		m.Repos = []string{req.Repo}
	}
	if v := req.Verdict; v != nil {
		m.Ask, m.Who, m.Reasons = v.Ask, v.Summary, v.reasons()
	}
	meta, content, reply, err := link.openWith(m)
	if err != nil {
		return nil, 0, err
	}
	c, err := parseCredential(k.ID, meta, content)
	if err != nil {
		return nil, 0, err
	}
	var ttl time.Duration
	switch {
	case reply.TTL > 0:
		ttl = time.Duration(reply.TTL) * time.Second
	case reply.TTL == 0 && req.TTL > 0: // a tab that doesn't offer a choice: what was asked
		ttl = req.TTL
	}
	return c, ttl, nil
}

func (t tabAsker) allowApprover(info *rexInfo) error {
	link, err := startPairingWith(t.srv, "prfect rex approve", nil, pairOpts{onHello: t.onHello, browser: t.browser, wait: askTimeout, rex: info,
		purpose: "Let Touch ID on " + info.ApproverLabel + " approve this Rex session's requests from its prfect pane."})
	if err != nil {
		return err
	}
	defer link.close()
	if err := link.send(pairMsg{Type: "approver"}); err != nil {
		return err
	}
	w, err := link.c.next(time.Now().Add(askTimeout))
	if err != nil {
		return err
	}
	var reply pairMsg
	if err := link.in.open(w, &reply); err != nil {
		return err
	}
	switch reply.Type {
	case "approver":
		return nil
	case "deny":
		return errDenied{reply.Reason}
	default:
		return fmt.Errorf("your prfect tab doesn't know this request (%q): reload it", reply.Type)
	}
}

func (t tabAsker) sign(k *known, req grantRequest, info *rexInfo, renew string) (string, time.Duration, string, error) {
	purpose := req.Why
	if purpose == "" && req.Pane != nil && req.Pane.Doing != "" {
		purpose = req.Pane.Doing
	}
	link, err := startPairingWith(t.srv, req.Command, []int64{k.ID}, pairOpts{onHello: t.onHello, browser: t.browser && renew == "", wait: askTimeout, purpose: purpose, rex: info})
	if err != nil {
		return "", 0, "", err
	}
	defer link.close()
	nonce, stop := newNonce(), make(chan struct{})
	defer close(stop)
	if req.decide != nil && renew == "" {
		go relayDecisions(link, req.approver, req.decide, stop, k.ID, req.Repo, nonce)
	}
	if err := link.send(pairMsg{Type: "sign", ID: k.ID, TTL: int64(req.TTL / time.Second), Repos: []string{req.Repo}, Perms: req.Perms, Lease: renew, Nonce: nonce}); err != nil {
		return "", 0, "", err
	}
	w, err := link.c.next(time.Now().Add(askTimeout))
	if err != nil {
		return "", 0, "", err
	}
	var reply pairMsg
	if err := link.in.open(w, &reply); err != nil {
		return "", 0, "", err
	}
	switch {
	case reply.Type == "deny":
		return "", 0, "", errDenied{reply.Reason}
	case reply.Type != "jwt" || reply.ID != k.ID || reply.JWT == "":
		return "", 0, "", fmt.Errorf("your prfect tab doesn't know how to sign for a GitHub App (%q): reload it to get the newest version", reply.Type)
	}
	var ttl time.Duration
	if reply.TTL > 0 {
		ttl = time.Duration(reply.TTL) * time.Second
	}
	return reply.JWT, ttl, reply.Lease, nil
}

// ---- the pane ----

// draw shows the broker's state in its own pane, and sets the pane's
// status: blocked while something waits for you.
func (b *broker) draw(w io.Writer) {
	st := b.status()
	b.mu.Lock()
	events := slices.Clone(b.events)
	b.mu.Unlock()
	now := b.now()

	var s strings.Builder
	s.WriteString("\x1b[H\x1b[2J")
	head := boldStyle.Render("prfect") + dimStyle.Render(" · credentials for this session")
	if b.session.Session != "" {
		head += dimStyle.Render(" · “" + b.session.Session + "”")
	}
	s.WriteString(" " + head + "\n\n")

	section := func(t string) { s.WriteString(" " + dimStyle.Render(t) + "\n") }
	if len(st.Waiting) > 0 {
		section("WAITING FOR YOU")
		for _, l := range st.Waiting {
			since, _ := time.Parse(time.RFC3339, l.Since)
			s.WriteString(fmt.Sprintf("  %s %s %s\n", warnStyle.Render("◆"), boldStyle.Render(l.Name), dimStyle.Render(fmt.Sprintf("%s · %s", l.For, shortDur(now.Sub(since).Round(time.Second))))))
		}
		b.mu.Lock()
		var first *pendingGrant
		for _, q := range b.pending {
			if first == nil || q.since.Before(first.since) {
				first = q
			}
		}
		touch := ""
		if first != nil {
			touch = first.touch
		}
		b.mu.Unlock()
		if len(st.Waiting) > 1 && first != nil {
			s.WriteString("    " + dimStyle.Render("keys answer the oldest: "+first.k.label(first.req.Repo)) + "\n")
		}
		s.WriteString("    " + warnStyle.Render(b.paneHelp()) + "\n")
		if touch != "" {
			s.WriteString("    " + dimStyle.Render(touch) + "\n")
		}
		s.WriteString("\n")
	}
	section("LIVE")
	if len(st.Leases) == 0 {
		s.WriteString("  " + dimStyle.Render("nothing yet: agents ask when they need something") + "\n")
	}
	for _, l := range st.Leases {
		until := "this session"
		if t, err := time.Parse(time.RFC3339, l.Until); err == nil {
			until = shortDur(t.Sub(now).Round(time.Minute)) + " left"
		}
		s.WriteString(fmt.Sprintf("  %s %-14s %-28s %s\n", okStyle.Render("●"), l.Name, dimStyle.Render(trimTo(strings.Join(l.Hosts, ", "), 28)), dimStyle.Render(fmt.Sprintf("%s · %d req", until, l.Requests))))
	}
	s.WriteString("\n")
	if len(st.Known) > 0 {
		section("CAN ASK FOR")
		for _, l := range st.Known {
			s.WriteString(fmt.Sprintf("  %s %-14s %s\n", dimStyle.Render("○"), l.Name, dimStyle.Render(trimTo(strings.Join(l.Hosts, ", "), 40))))
		}
		s.WriteString("\n")
	}
	if len(events) > 0 {
		section("RECENT")
		if len(events) > 6 {
			events = events[len(events)-6:]
		}
		for _, e := range events {
			mark := okStyle.Render("✓")
			if !e.ok {
				mark = warnStyle.Render("·")
			}
			s.WriteString(fmt.Sprintf("  %s %s %s\n", dimStyle.Render(e.at.Format("15:04")), mark, trimTo(e.text, 70)))
		}
		s.WriteString("\n")
	}
	s.WriteString(" " + dimStyle.Render(`eval "$(prfect rex env)"  ·  prfect want <name> --why …  ·  Ctrl-C ends them all`) + "\n")

	// This pane's own status in Rex: blocked while you have a decision to make.
	switch {
	case len(st.Waiting) > 0:
		s.WriteString(statusSeq("", "blocked", "auth", "prfect", fmt.Sprintf("%s waiting for your approval", st.Waiting[0].Name)))
	case len(st.Leases) > 0:
		s.WriteString(statusSeq("", "working", "", "prfect", fmt.Sprintf("%d credential%s live", len(st.Leases), pluralS(len(st.Leases)))))
	default:
		s.WriteString(statusSeq("", "idle", "", "prfect", "no credentials live"))
	}
	io.WriteString(w, s.String())
}

func trimTo(s string, n int) string {
	if r := []rune(s); len(r) > n {
		return string(r[:n-1]) + "…"
	}
	return s
}

// ---- commands ----

func rexCommand() *cobra.Command {
	c := &cobra.Command{
		Use:   "rex",
		Short: "Lend credentials to a Rex session, one approval at a time",
		Long: `A credential broker for a Rex session (superlogical.com/rex).

“prfect rex up” opens a prfect pane in your session. Your tab shares the list
of your credentials (names and hosts, never a secret), and every pane that
runs ` + "`eval \"$(prfect rex env)\"`" + ` gets a placeholder for each, plus a proxy
on 127.0.0.1.

The first request that needs a secret waits: the pane that made it shows as
blocked in Rex, and your tab asks you to deny it, or allow it for 15 minutes,
an hour, or the rest of the session. Agents can ask ahead, with a reason:
` + "`prfect want github --why \"open the PR\"`" + `.

Closing the pane, or the session, ends every credential it lent.`,
		GroupID: "vault",
	}
	c.AddCommand(rexUpCommand(), rexServeCommand(), rexEnvCommand(), wantCommand("want"), rexStatusCommand(), rexRevokeCommand(), rexSkillCommand(), rexHookCommand(), rexSockCommand(), rexApproveCommand(), rexHostsCommand(), rexPaneCommand())
	return c
}

// brokerFor finds this session's broker: $PRFECT_BROKER, prfectd if it
// runs, or the one for this Rex session.
func brokerFor(session string) (string, error) {
	if s := os.Getenv("PRFECT_BROKER"); s != "" && session == "" {
		return s, nil
	}
	if session == "" && daemonUp() {
		return daemonSock(), nil
	}
	if session == "" {
		w, err := rexWho()
		if err != nil {
			return "", fmt.Errorf("%v; start one with `prfect rex up` in a Rex pane", err)
		}
		session = w.SessionID
	}
	return brokerSock(session)
}

func brokerClient(sock string) *http.Client {
	return &http.Client{Transport: &http.Transport{DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
		return (&net.Dialer{}).DialContext(ctx, "unix", sock)
	}}}
}

func brokerUp(sock string) bool {
	c, err := net.DialTimeout("unix", sock, time.Second)
	if err == nil {
		c.Close()
	}
	return err == nil
}

func rexUpCommand() *cobra.Command {
	c := &cobra.Command{
		Use:   "up",
		Short: "Open the prfect pane in this Rex session",
		Long: `Open a prfect pane beside this one, running the session's broker, and
print the variables for this shell once it's ready:

  eval "$(prfect rex up)"`,
		Args: cobra.NoArgs,
	}
	server := serverFlag(c)
	window := c.Flags().Bool("window", false, "open the pane in a window of its own, in the background, instead of beside this one")
	pane := c.Flags().Bool("pane", false, "with prfectd: open the prfect pane beside this one too (without prfectd, the pane is the broker)")
	c.Run = func(*cobra.Command, []string) {
		w, err := rexWho()
		if err != nil {
			log.Fatal(err)
		}
		sock, err := brokerSock(w.SessionID)
		if err != nil {
			log.Fatal(err)
		}
		if daemonUp() && !brokerUp(sock) {
			sock = daemonSock()
			if err := daemonReady(); err != nil {
				log.Fatal(err)
			}
			if *pane && !sessionHasPrfectPane(w.SessionID) {
				if _, err := startClientPane(w, *window); err != nil {
					log.Fatal(err)
				}
			}
		} else if !brokerUp(sock) {
			block, err := startBrokerPane(w, *server, *window)
			if err != nil {
				log.Fatal(err)
			}
			notef("Opened the prfect pane. Approve sharing your credential list in your prfect tab: the one you used last (the pane says which browser)…")
			for i := 0; !brokerUp(sock); i++ {
				if i > 600 {
					log.Fatal("the broker didn't start: see the prfect pane")
				}
				// The pane reports a failure as its Rex status: say it here too.
				if i%4 == 3 && block != "" {
					if msg := paneError(block); msg != "" {
						log.Fatalf("prfect pane: %s", msg)
					}
				}
				time.Sleep(500 * time.Millisecond)
			}
		}
		running := "the prfect pane is running for this session"
		if isDaemonSock(sock) {
			running = "prfectd serves this session"
		}
		// From a Claude Code session (its ! or Bash tool), exports would go
		// nowhere: its commands pick the broker up through the Claude hook.
		if os.Getenv("CLAUDECODE") != "" {
			okf("%s", running)
			if claudeHookInstalled() {
				notef("  Claude Code's commands use it from the next one (the Claude hook is installed).")
			} else {
				notef("  For Claude Code's commands to use it: %s, then restart Claude (claude --continue).", cmdStyle.Render("prfect rex hook claude --install"))
			}
			return
		}
		if fi, err := os.Stdout.Stat(); err == nil && fi.Mode()&os.ModeCharDevice != 0 {
			// Run plainly, not under eval: say how panes pick it up.
			okf("%s", running)
			notef("  Panes with the shell hook pick it up at their next prompt (prfect rex hook --help).")
			notef("  Without it: %s", cmdStyle.Render(`eval "$(prfect rex env)"`))
			return
		}
		printEnv(sock, w.BlockID, false, false)
		notef("%s", dimStyle.Render("prfect: this shell now uses the session's broker"))
	}
	return c
}

func printEnv(sock, block string, all, quiet bool) {
	q := url.Values{"block": {block}}
	if wd, err := os.Getwd(); err == nil {
		q.Set("cwd", wd) // where the session works: its repository (classify.go)
	}
	if all {
		q.Set("all", "1")
	}
	if isDaemonSock(sock) {
		q.Set("session", daemonSession())
	}
	resp, err := brokerClient(sock).Get("http://broker/v1/env?" + q.Encode())
	if err != nil {
		log.Fatalf("no broker for this session (%v): start one with `prfect rex up`", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		// prfectd without a credential list yet: nothing to export.
		if msg, _ := io.ReadAll(resp.Body); !quiet {
			fmt.Fprint(stderr, strings.TrimPrefix(string(msg), "# "))
		}
		os.Exit(1)
	}
	body, _ := io.ReadAll(resp.Body)
	os.Stdout.Write(withYourNoProxy(body, yourNoProxy()))
}

// withYourNoProxy adds yours (this shell's NO_PROXY) to the broker's
// NO_PROXY and no_proxy lines. The shell hooks put back what the pane had
// when the broker goes, and an entry already there isn't added twice, so
// loading the variables again doesn't grow it.
func withYourNoProxy(exports []byte, yours string) []byte {
	if yours == "" {
		return exports
	}
	lines := strings.Split(string(exports), "\n")
	for i, line := range lines {
		for _, name := range []string{"NO_PROXY", "no_proxy"} {
			v, ok := strings.CutPrefix(line, "export "+name+"=")
			if !ok {
				continue
			}
			if q, ok := strings.CutPrefix(v, "'"); ok && strings.HasSuffix(q, "'") && !strings.Contains(q[:len(q)-1], "'") {
				lines[i] = "export " + name + "=" + shellQuote(mergeNoProxy(q[:len(q)-1], yours))
			}
		}
	}
	return []byte(strings.Join(lines, "\n"))
}

// isDaemonSock says whether sock is prfectd's, which serves many sessions
// (so a request says which), rather than one session's broker.
func isDaemonSock(sock string) bool {
	return sock == daemonSock() || strings.HasSuffix(sock, "/prfectd.sock")
}

// sessionQuery is ?session= for prfectd, nothing for a session's broker.
func sessionQuery(sock string) string {
	if !isDaemonSock(sock) {
		return ""
	}
	return "?session=" + url.QueryEscape(daemonSession())
}

func rexServeCommand() *cobra.Command {
	c := &cobra.Command{
		Use:   "serve",
		Short: "Run a session's broker in this terminal (prfect rex up does this in a pane)",
		Args:  cobra.NoArgs,
	}
	server := serverFlag(c)
	session := c.Flags().String("session", "", "the Rex session's ID, or any name outside Rex")
	browser := c.Flags().Bool("browser", true, "open prfect in your browser if no tab is open")
	socket := c.Flags().String("socket", "", "listen for prfect want/env/status here (default: one per session in the cache folder)")
	strict := c.Flags().Bool("strict", true, "refuse requests to a lent credential's hosts that carry some other token (a keychain login, say)")
	touchID := c.Flags().Bool("touchid", true, "approve requests from this pane with Touch ID (Secure Enclave Macs; your tab must allow it)")
	c.Run = func(*cobra.Command, []string) {
		info := rexInfo{SessionID: *session}
		if *session == "" {
			w, err := rexWho()
			if err != nil {
				log.Fatal("--session is needed outside Rex")
			}
			info.SessionID = w.SessionID
		}
		if inRex() {
			info.Session = rexSessionLabel(info.SessionID)
			if w, err := rexWho(); err == nil && w.Tailscale.State == "running" {
				info.Host = strings.TrimSuffix(w.Tailscale.DNSName, ".")
			}
		}
		if info.Session == "" {
			info.Session = strings.TrimPrefix(info.SessionID, "session:")
		}
		sock := *socket
		if sock == "" {
			var err error
			if sock, err = brokerSock(info.SessionID); err != nil {
				log.Fatal(err)
			}
		}
		if brokerUp(sock) {
			log.Fatalf("a broker is already running for this session (%s)", sock)
		}
		fmt.Print(statusSeq("", "blocked", "auth", "prfect", "Share your credential list in your prfect tab"))
		ask := tabAsker{srv: strings.TrimRight(*server, "/"), browser: *browser}
		interactive := isTerminal(os.Stdin) || os.Getenv("PRFECT_TEST_APPROVER") != ""
		// Who approves with Touch ID (approver.go): one forwarded from the Mac
		// you're at, else this machine's own if it has a sensor, else none.
		var first, local approverKey
		var localID approverIdentity
		if *touchID && interactive {
			if k, id, err := localApprover(ask.srv); err == nil {
				local, localID = k, id
			}
			if r := forwardedApprover(); r != nil {
				first = r
				info.setApprover(r.id)
			} else if local != nil {
				first = local
				info.setApprover(localID)
			} else {
				fmt.Fprintln(stderr, dimStyle.Render("no Touch ID here and none forwarded (prfect rex approve on your Mac): answer in your prfect tab"))
			}
		}
		offered := info.Approver
		entries, err := ask.catalog(&info)
		if err != nil {
			serveFailed(err)
		}
		b, err := newBroker(info, ask, entries)
		if err != nil {
			serveFailed(err)
		}
		b.proxy.enableOAuthReseal(ask.srv, func(f string, a ...any) { b.logf(false, f, a...) })
		if err := b.start(sock); err != nil {
			serveFailed(err)
		}
		defer b.close()
		b.useSSH(sessionSSH())
		b.strict = *strict
		b.localApprover, b.localID = local, localID
		b.logf(true, "your tab shared %d credential%s; none are live yet", len(b.catalog()), pluralS(len(b.catalog())))
		if info.Approver != "" {
			b.approver = first
			b.allowed[info.Approver] = true
			b.logf(true, "Touch ID on %s approves from this pane", info.ApproverLabel)
		} else if offered != "" {
			b.refused[offered] = true
			b.logf(false, "your tab didn't allow Touch ID approvals: answer in the tab")
		}
		if *touchID && interactive {
			if info.Approver == "" {
				host := cmp.Or(info.Host, "<this Rex host>")
				b.logf(false, "no Touch ID here; on the Mac you're at: prfect rex approve --host %s", host)
			}
			go b.watchApprover()
		}
		sig := make(chan os.Signal, 1)
		signal.Notify(sig, os.Interrupt, syscall.SIGTERM, syscall.SIGHUP)
		if isTerminal(os.Stdin) && isTerminal(os.Stdout) && os.Getenv("PRFECT_PLAIN") == "" {
			// The pane as a TUI (tui.go). Closing the pane (SIGHUP) or a
			// signal ends it like q does.
			stop := make(chan struct{})
			go func() { <-sig; close(stop) }()
			err := runTUI(b, stop)
			fmt.Print(statusSeq("", "clear", "", "", ""))
			if err != nil {
				fmt.Fprintln(stderr, err)
			}
			fmt.Println("prfect: every credential this session held is gone.")
			return
		}
		if interactive {
			restore, err := cbreak(int(os.Stdin.Fd()))
			if err == nil {
				defer restore()
			}
			if err == nil || os.Getenv("PRFECT_TEST_APPROVER") != "" {
				go func() {
					buf := make([]byte, 1)
					for {
						if n, err := os.Stdin.Read(buf); err != nil || n == 0 {
							return
						}
						b.paneKey(buf[0])
					}
				}()
			}
		}

		tick := time.NewTicker(time.Second)
		defer tick.Stop()
		for {
			b.draw(stdout)
			select {
			case <-sig:
				fmt.Print(statusSeq("", "clear", "", "", ""))
				fmt.Println("\nprfect: every credential this session held is gone.")
				return
			case <-b.changed:
			case <-tick.C:
			}
		}
	}
	return c
}

// serveFailed reports a broker that couldn't start: on screen, and as the
// pane's Rex status (which prfect rex up reads). In a pane of its own, it
// stays open until Enter, so the message can be read.
func serveFailed(err error) {
	fmt.Print(statusSeq("", "error", "", "prfect", err.Error()))
	fmt.Fprintln(stderr, "\n"+errStyle.Render("✗")+" "+err.Error())
	if inRex() {
		fmt.Fprintln(stderr, dimStyle.Render("\npress Enter to close this pane"))
		fmt.Scanln()
	}
	os.Exit(1)
}

// paneError is the message of a failed prfect status in a pane, if any.
func paneError(block string) string {
	out, err := rexCLI("api", "call", "-s", block, "com.superlogical.terminal.program_status", fmt.Sprintf(`{"block_id":%q,"args":{}}`, block))
	if err != nil {
		return ""
	}
	var st struct {
		Records []struct{ ID, App, State, Msg string } `json:"records"`
	}
	json.Unmarshal(out, &st)
	for _, r := range st.Records {
		if r.ID == "" && r.App == "prfect" && r.State == "error" {
			return r.Msg
		}
	}
	return ""
}

func rexSockCommand() *cobra.Command {
	return &cobra.Command{
		Use: "sock", Short: "Print where brokers for this session listen, prfectd's first (for shell hooks)", Args: cobra.NoArgs, Hidden: true,
		Run: func(*cobra.Command, []string) {
			fmt.Println(daemonSock())
			if w, err := rexWho(); err == nil {
				if sock, err := brokerSock(w.SessionID); err == nil {
					fmt.Println(sock)
				}
			}
		},
	}
}

// The shell hooks: a pane notices the session's broker at each prompt, so
// panes opened before `prfect rex up` (and ones opened after) get its
// variables without an eval, and lose them when the broker goes. Only a
// file test runs per prompt; prfect runs when the broker appears. A
// variable the pane had before (SSH_AUTH_SOCK, Rex's forwarded agent) is
// kept and put back when the broker goes or its settings change; a
// GIT_SSH_COMMAND it had gets prfect's option added rather than replaced.
const zshHook = `# prfect: use this Rex session's credential broker (prfectd's, or the pane's), when there is one
_prfect_rex_restore() {
  [[ -n $_prfect_rex_vars ]] && unset $_prfect_rex_vars
  local n; for n in ${(k)_prfect_rex_saved}; do export $n=${_prfect_rex_saved[$n]}; done
  _prfect_rex_saved=(); _prfect_rex_vars=()
}
_prfect_rex_precmd() {
  [[ -n $REX_BLOCK ]] || return
  if [[ -z $_prfect_rex_socks ]]; then
    _prfect_rex_socks=(${(f)"$(%[1]s rex sock 2>/dev/null)"})
    (( ${#_prfect_rex_socks} )) || _prfect_rex_socks=(none)
  fi
  local s _prfect_rex_sock=""
  for s in $_prfect_rex_socks; do
    # A broker that's ready writes <socket>.gen.
    if [[ -S $s && -r $s.gen ]]; then _prfect_rex_sock=$s; break; fi
  done
  if [[ -n $_prfect_rex_sock ]]; then
    # .gen names the running broker: a new one (or a new credential list) means new settings.
    local gen=$(<$_prfect_rex_sock.gen)
    [[ -n $_prfect_rex_vars && $gen == $_prfect_rex_gen ]] && return
    local out; out=$(PRFECT_BROKER=$_prfect_rex_sock %[1]s rex env --quiet 2>/dev/null) || return
    [[ -n $out ]] || return
    local vars=(${(f)"$(print -r -- "$out" | sed -n 's/^export \([A-Za-z_][A-Za-z0-9_]*\)=.*/\1/p')"})
    _prfect_rex_restore
    local n; for n in $vars; do (( ${(P)+n} )) && _prfect_rex_saved[$n]=${(P)n}; done
    eval "$out"
    [[ -n ${_prfect_rex_saved[GIT_SSH_COMMAND]} && -n $GIT_SSH_COMMAND ]] && export GIT_SSH_COMMAND="${_prfect_rex_saved[GIT_SSH_COMMAND]} %[2]s"
    _prfect_rex_gen=$gen
    _prfect_rex_vars=($vars)
  elif [[ -n $_prfect_rex_vars ]]; then
    _prfect_rex_restore
  fi
}
typeset -ga _prfect_rex_vars _prfect_rex_socks
typeset -gA _prfect_rex_saved
autoload -Uz add-zsh-hook && add-zsh-hook precmd _prfect_rex_precmd
`

const bashHook = `# prfect: use this Rex session's credential broker (prfectd's, or the pane's), when there is one
_prfect_rex_restore() {
  [ -n "$_prfect_rex_vars" ] && unset $_prfect_rex_vars
  local n; for n in $_prfect_rex_had; do eval "export $n=\"\$_prfect_rex_was_$n\""; unset "_prfect_rex_was_$n"; done
  _prfect_rex_had=; _prfect_rex_vars=
}
_prfect_rex_prompt() {
  [ -n "$REX_BLOCK" ] || return
  if [ -z "$_prfect_rex_d" ]; then
    { IFS= read -r _prfect_rex_d; IFS= read -r _prfect_rex_p; } <<< "$(%[1]s rex sock 2>/dev/null)"
    [ -n "$_prfect_rex_d" ] || _prfect_rex_d=none
  fi
  local _prfect_rex_sock=""
  # A broker that's ready writes <socket>.gen.
  if [ -S "$_prfect_rex_d" ] && [ -r "$_prfect_rex_d.gen" ]; then _prfect_rex_sock=$_prfect_rex_d
  elif [ -S "$_prfect_rex_p" ] && [ -r "$_prfect_rex_p.gen" ]; then _prfect_rex_sock=$_prfect_rex_p; fi
  if [ -n "$_prfect_rex_sock" ]; then
    # .gen names the running broker: a new one (or a new credential list) means new settings.
    local gen=""; read -r gen < "$_prfect_rex_sock.gen"
    [ -n "$_prfect_rex_vars" ] && [ "$gen" = "$_prfect_rex_gen" ] && return
    local out; out=$(PRFECT_BROKER=$_prfect_rex_sock %[1]s rex env --quiet 2>/dev/null) || return
    [ -n "$out" ] || return
    local vars; vars=$(printf '%%s\n' "$out" | sed -n 's/^export \([A-Za-z_][A-Za-z0-9_]*\)=.*/\1/p' | tr '\n' ' ')
    _prfect_rex_restore
    local n; for n in $vars; do
      if [ -n "${!n+x}" ]; then printf -v "_prfect_rex_was_$n" '%%s' "${!n}"; _prfect_rex_had="$_prfect_rex_had $n"; fi
    done
    eval "$out"
    if [ -n "$_prfect_rex_was_GIT_SSH_COMMAND" ] && [ -n "$GIT_SSH_COMMAND" ]; then export GIT_SSH_COMMAND="$_prfect_rex_was_GIT_SSH_COMMAND %[2]s"; fi
    _prfect_rex_gen=$gen
    _prfect_rex_vars=$vars
  elif [ -n "$_prfect_rex_vars" ]; then
    _prfect_rex_restore
  fi
}
PROMPT_COMMAND="_prfect_rex_prompt${PROMPT_COMMAND:+;$PROMPT_COMMAND}"
`

// daemonReady makes sure prfectd has the credential list, asking your tab
// (and opening it) if it doesn't.
func daemonReady() error {
	out, err := daemonCall("GET", "/v1/status", nil)
	if err != nil {
		return err
	}
	var st daemonSnapshot
	json.Unmarshal(out, &st)
	if st.Ready {
		return nil
	}
	notef("prfectd is asking your prfect tab for your credential list (names and hosts, never a secret)…")
	_, err = daemonCall("POST", "/v1/connect", map[string]any{})
	return err
}

// startClientPane opens the prfect pane as prfectd's client (pane.go).
func startClientPane(w *rexWhoami, window bool) (string, error) {
	self, err := os.Executable()
	if err != nil {
		return "", err
	}
	cmd := []string{self, "rex", "pane", "--session", w.SessionID}
	args := append([]string{"split", "-b", w.BlockID, "--split=right", "--ratio", "36", "--label", "prfect", "--focus=false", "--json", "--"}, cmd...)
	if window {
		args = append([]string{"run", "-s", w.SessionID, "--label", "prfect", "--focus=false", "--json", "--"}, cmd...)
	}
	out, err := rexCLI(args...)
	if err != nil {
		return "", fmt.Errorf("opening the prfect pane: %v %s", err, out)
	}
	return "", nil
}

// startBrokerPane opens the prfect pane running the session's broker:
// beside the caller's pane, or in a window of its own, in the background.
// It returns the pane's block id.
func startBrokerPane(w *rexWhoami, server string, window bool) (string, error) {
	self, err := os.Executable()
	if err != nil {
		return "", err
	}
	serve := []string{self, "rex", "serve", "--session", w.SessionID, "--server", strings.TrimRight(server, "/")}
	var args []string
	if window {
		args = append([]string{"run", "-s", w.SessionID, "--label", "prfect", "--focus=false", "--json", "--"}, serve...)
	} else {
		args = append([]string{"split", "-b", w.BlockID, "--split=right", "--ratio", "36", "--label", "prfect", "--focus=false", "--json", "--"}, serve...)
	}
	out, err := rexCLI(args...)
	if err != nil {
		return "", fmt.Errorf("opening the prfect pane: %v %s", err, out)
	}
	var made struct {
		Blocks []string `json:"block_ids"`
		Block  string   `json:"block_id"`
	}
	json.Unmarshal(out, &made)
	if len(made.Blocks) > 0 {
		return made.Blocks[0], nil
	}
	return made.Block, nil
}

// sessionHasPrfectPane says whether a pane labeled prfect is open in the
// session: a broker that may still be waiting for its catalog.
func sessionHasPrfectPane(session string) bool {
	out, err := rexCLI("block", "ls", "-s", session, "--json")
	if err != nil {
		return false
	}
	var ls struct {
		Blocks []struct {
			Label string `json:"label"`
		} `json:"blocks"`
	}
	json.Unmarshal(out, &ls)
	for _, b := range ls.Blocks {
		if b.Label == "prfect" {
			return true
		}
	}
	return false
}

func rexHookCommand() *cobra.Command {
	c := &cobra.Command{
		Use:   "hook zsh|bash|claude",
		Short: "Let shells and Claude Code pick up the session's broker by themselves",
		Long: `Print a hook that makes every Rex pane use the session's broker while it runs.

zsh or bash: add to your shell's startup file. At each prompt it checks for
the session's broker (a file test), loads its variables when it appears and
drops them when it goes, so panes opened before prfect rex up work too:

  eval "$(prfect rex hook zsh)"        # in ~/.zshrc

claude: a Claude Code SessionStart hook. Claude Code runs its env file before
every Bash command, so an agent started before the broker uses it as soon as
it's up, and stops when it closes. Print the line, or add it to
~/.claude/settings.json with --install:

  prfect rex hook claude --install`,
		Args:      cobra.ExactArgs(1),
		ValidArgs: []string{"zsh", "bash", "claude"},
	}
	install := c.Flags().Bool("install", false, "claude: add the SessionStart hook to ~/.claude/settings.json")
	start := c.Flags().Bool("start", false, "claude: the hook also opens the session's prfect pane, in a background window, if none is running")
	server := serverFlag(c)
	sessionStart := c.Flags().Bool("session-start", false, "claude: run as the hook itself (writes to $CLAUDE_ENV_FILE)")
	c.Flags().MarkHidden("session-start")
	report := c.Flags().Bool("report", false, "claude: run as the PreToolUse hook (tells prfectd Claude Code's permission mode)")
	c.Flags().MarkHidden("report")
	c.Run = func(_ *cobra.Command, args []string) {
		self, err := os.Executable()
		if err != nil {
			log.Fatal(err)
		}
		switch args[0] {
		case "zsh":
			fmt.Printf(zshHook, shellQuote(self), sshAgentOpt)
		case "bash":
			fmt.Printf(bashHook, shellQuote(self), sshAgentOpt)
		case "claude":
			srv := ""
			if *start {
				srv = strings.TrimRight(*server, "/")
			}
			switch {
			case *report:
				claudeReport()
			case *sessionStart:
				claudeSessionStart(self, srv)
			case *install:
				if err := installClaudeHook(self, srv); err != nil {
					log.Fatal(err)
				}
			default:
				fmt.Printf("Add to ~/.claude/settings.json (or run with --install):\n\n%s\n", claudeHookJSON(self, srv))
			}
		default:
			log.Fatalf("unknown shell %q: zsh, bash or claude", args[0])
		}
	}
	return c
}

// claudeSessionStart writes one line to Claude Code's env file, which it
// runs before each Bash command: while this session's broker is up, the
// command gets its variables (one quick prfect call); otherwise nothing.
//
// With startServer, it also opens the session's prfect pane, in a window of
// its own, unless a broker or a prfect pane is there already. It doesn't
// wait for your tab: Claude starts now, and its commands pick the broker up
// once you've shared the catalog.
func claudeSessionStart(self, startServer string) {
	f := os.Getenv("CLAUDE_ENV_FILE")
	if f == "" {
		return
	}
	// prfectd: the session is the Rex session, or outside Rex this Claude
	// session (its id comes on stdin), which ends after prfectd's --idle.
	var hook struct {
		SessionID string `json:"session_id"`
	}
	if !isTerminal(os.Stdin) {
		json.NewDecoder(io.LimitReader(os.Stdin, 1<<20)).Decode(&hook)
	}
	dsock, session, psock := daemonSock(), "", ""
	if inRex() {
		w, err := rexWho()
		if err != nil {
			return
		}
		session = w.SessionID
		psock, _ = brokerSock(w.SessionID)
	} else if hook.SessionID != "" {
		session = "claude:" + hook.SessionID
	}
	if session == "" || !sessionKeyRe.MatchString(session) {
		return
	}
	line := fmt.Sprintf("if [ -S %[1]s ] && [ -r %[1]s.gen ]; then eval \"$(PRFECT_BROKER=%[1]s PRFECT_SESSION=%[2]s %[3]s rex env --quiet 2>/dev/null)\"", shellQuote(dsock), shellQuote(session), shellQuote(self))
	if psock != "" {
		line += fmt.Sprintf("; elif [ -S %[1]s ]; then eval \"$(PRFECT_BROKER=%[1]s %[2]s rex env --quiet 2>/dev/null)\"", shellQuote(psock), shellQuote(self))
	}
	line += "; fi\n"
	fh, err := os.OpenFile(f, os.O_APPEND|os.O_WRONLY|os.O_CREATE, 0o600)
	if err != nil {
		return
	}
	defer fh.Close()
	fh.WriteString(line)
	// With prfectd there's nothing to start: it serves every session.
	if startServer != "" && psock != "" && !daemonUp() && !brokerUp(psock) {
		w, err := rexWho()
		if err == nil && !sessionHasPrfectPane(w.SessionID) {
			startBrokerPane(w, startServer, true)
		}
	}
}

func claudeHookCommand(self, startServer string) string {
	cmd := shellQuote(self) + " rex hook claude --session-start"
	if startServer != "" {
		cmd += " --start --server " + shellQuote(startServer)
	}
	return cmd
}

func claudeHookJSON(self, startServer string) string {
	b, _ := json.MarshalIndent(map[string]any{"hooks": map[string]any{
		"SessionStart": []any{map[string]any{
			"hooks": []any{map[string]any{"type": "command", "command": claudeHookCommand(self, startServer)}},
		}},
		"PreToolUse": []any{map[string]any{"matcher": "Bash",
			"hooks": []any{map[string]any{"type": "command", "command": claudeReportCommand(self), "timeout": 2}},
		}},
	}}, "", "  ")
	return string(b)
}

// claudeReportCommand is the PreToolUse hook (agent_report.go).
func claudeReportCommand(self string) string { return shellQuote(self) + " rex hook claude --report" }

// addClaudeReportHook adds or updates the PreToolUse hook in hooks; it says
// whether anything changed.
func addClaudeReportHook(hooks map[string]any, self string) bool {
	cmd := claudeReportCommand(self)
	pre, _ := hooks["PreToolUse"].([]any)
	for _, s := range pre {
		m, _ := s.(map[string]any)
		hs, _ := m["hooks"].([]any)
		for _, h := range hs {
			if hm, _ := h.(map[string]any); hm != nil && strings.Contains(fmt.Sprint(hm["command"]), "rex hook claude --report") {
				if hm["command"] == cmd {
					return false
				}
				hm["command"] = cmd
				return true
			}
		}
	}
	hooks["PreToolUse"] = append(pre, map[string]any{"matcher": "Bash",
		"hooks": []any{map[string]any{"type": "command", "command": cmd, "timeout": 2}}})
	return true
}

// installClaudeHook adds the SessionStart hook to ~/.claude/settings.json,
// keeping everything else in it.
//
// An existing prfect hook is updated in place: to start the pane, or not.
func installClaudeHook(self, startServer string) error {
	home, err := os.UserHomeDir()
	if err != nil {
		return err
	}
	path := filepath.Join(home, ".claude", "settings.json")
	settings := map[string]any{}
	if b, err := os.ReadFile(path); err == nil {
		if err := json.Unmarshal(b, &settings); err != nil {
			return fmt.Errorf("%s isn't valid JSON (%v): add the hook by hand", path, err)
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return err
	}
	hooks, _ := settings["hooks"].(map[string]any)
	if hooks == nil {
		hooks = map[string]any{}
	}
	before, _ := json.Marshal(hooks)
	starts, _ := hooks["SessionStart"].([]any)
	cmd := claudeHookCommand(self, startServer)
	found := false
	for _, s := range starts {
		m, _ := s.(map[string]any)
		hs, _ := m["hooks"].([]any)
		for _, h := range hs {
			if hm, _ := h.(map[string]any); hm != nil && strings.Contains(fmt.Sprint(hm["command"]), "rex hook claude --session-start") {
				if hm["command"] == cmd {
					found = true
					continue
				}
				hm["command"], found = cmd, true
			}
		}
	}
	if !found {
		hooks["SessionStart"] = append(starts, map[string]any{"hooks": []any{map[string]any{"type": "command", "command": cmd}}})
	}
	addClaudeReportHook(hooks, self)
	if after, _ := json.Marshal(hooks); found && string(after) == string(before) {
		okf("Claude Code already has prfect's hooks (%s)", path)
		return nil
	}
	settings["hooks"] = hooks
	b, err := json.MarshalIndent(settings, "", "  ")
	if err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return err
	}
	if err := os.WriteFile(path, append(b, '\n'), 0o600); err != nil {
		return err
	}
	if startServer != "" {
		okf("prfect's SessionStart hook in %s now opens the prfect pane by itself: new Claude Code sessions in Rex get a broker, in a background window", path)
	} else {
		okf("added prfect's SessionStart hook to %s: new Claude Code sessions in Rex use the session's broker", path)
	}
	return nil
}

func rexEnvCommand() *cobra.Command {
	c := &cobra.Command{
		Use:   "env",
		Short: "Print the variables that point this pane at the session's broker",
		Long: `Print export lines for this pane: the proxy, its CA, and a placeholder for
each credential the session can ask for.

  eval "$(prfect rex env)"

ANTHROPIC_* variables are left out, so an agent started from this shell keeps
using its own account; --all includes them. Prints nothing (and succeeds)
when the session has no broker, so it's safe in a shell's startup file:

  [ -n "$REX_BLOCK" ] && eval "$(prfect rex env --quiet)"`,
		Args: cobra.NoArgs,
	}
	all := c.Flags().Bool("all", false, "include variables an agent uses for its own model API (ANTHROPIC_*)")
	quiet := c.Flags().Bool("quiet", false, "print nothing if there's no broker")
	c.Run = func(*cobra.Command, []string) {
		sock, err := brokerFor("")
		if err == nil && !brokerUp(sock) {
			err = errors.New("no broker is running for this session: start one with `prfect rex up`")
		}
		if err != nil {
			if *quiet {
				return
			}
			log.Fatal(err)
		}
		printEnv(sock, os.Getenv("REX_BLOCK"), *all, *quiet)
	}
	return c
}

// wantCommand is how an agent asks for a credential ahead of time, with a
// reason you'll see in the dialog.
func wantCommand(use string) *cobra.Command {
	c := &cobra.Command{
		Use:   use + " <credential> [--why reason]",
		Short: "Ask for one of the session's credentials, with a reason",
		Long: `Ask the session's broker for a credential, by name, id or host, and wait for
your answer in the prfect tab. The pane shows as blocked in Rex meanwhile.

Exits 0 once it's approved: the credential's placeholder is already in the
pane's environment (from prfect rex env), so just run the tool. Exits 1 if it
isn't approved; don't retry, say why you need it.`,
		Example: `prfect want github --why "push the branch and open a PR"
prfect want api.openai.com --why "run the eval suite" --for 1h`,
		Args: cobra.ExactArgs(1),
	}
	why := c.Flags().String("why", "", "what you'll use it for: shown in the approval dialog")
	forFlag := c.Flags().String("for", "", "how long you need it (30m, 2h); you choose in the dialog")
	asJSON := c.Flags().Bool("json", false, "print the answer as JSON")
	repo := c.Flags().String("repo", "", "GitHub App: the repository, owner/name (default: this folder's GitHub remote)")
	perms := c.Flags().String("perm", "", "GitHub App: permissions, e.g. contents:read,pull_requests:write (default: contents, pull requests and issues, write)")
	c.Run = func(_ *cobra.Command, args []string) {
		if *repo == "" {
			if wd, err := os.Getwd(); err == nil {
				*repo = repoOfDir(wd)
			}
		}
		ttl, err := parseFor(*forFlag)
		if err != nil {
			log.Fatal(err)
		}
		sock, err := brokerFor("")
		if err != nil {
			log.Fatal(err)
		}
		q := map[string]any{"query": args[0], "why": *why, "block": os.Getenv("REX_BLOCK"), "for": int64(ttl / time.Second), "repo": *repo, "perms": *perms}
		if isDaemonSock(sock) {
			q["session"] = daemonSession()
		}
		body, _ := json.Marshal(q)
		if !*asJSON {
			where := "in the prfect tab"
			if s, err := wantWhere(sock, args[0], q["session"]); err == nil && s != "" {
				where = s
			}
			notef("%s", dimStyle.Render("prfect: asking for "+args[0]+"; waiting for approval "+where+"…"))
		}
		resp, err := brokerClient(sock).Post("http://broker/v1/want", "application/json", strings.NewReader(string(body)))
		if err != nil {
			log.Fatalf("no broker for this session (%v): ask the user to run `prfect rex up`", err)
		}
		defer resp.Body.Close()
		var r wantReply
		if err := json.NewDecoder(resp.Body).Decode(&r); err != nil {
			log.Fatal(err)
		}
		if *asJSON {
			json.NewEncoder(os.Stdout).Encode(r)
			if !r.OK {
				os.Exit(1)
			}
			return
		}
		if !r.OK {
			fmt.Fprintln(stderr, errStyle.Render("✗")+" "+r.Error)
			os.Exit(1)
		}
		if r.Repo != "" && r.Perms != "" {
			okf("%s is approved for %s until %s (%s): GitHub enforces that scope", boldStyle.Render(r.Name), boldStyle.Render(r.Repo), r.Until, r.Perms)
		} else if r.Repo != "" {
			okf("%s is approved for %s until %s: prfect holds REST and git requests to it; GraphQL isn't pinned", boldStyle.Render(r.Name), boldStyle.Render(r.Repo), r.Until)
		} else {
			okf("%s is approved until %s: requests to %s get it", boldStyle.Render(r.Name), r.Until, strings.Join(r.Hosts, ", "))
		}
		if r.Env != "" {
			if os.Getenv(r.Env) != "" {
				notef("  $%s already holds its placeholder here, so just run the tool.", r.Env)
			} else {
				notef("  $%s isn't set in this shell: run `eval \"$(prfect rex env --all)\"`, or pass it from `prfect rex env`.", r.Env)
			}
		}
	}
	return c
}

func rexStatusCommand() *cobra.Command {
	c := &cobra.Command{Use: "status", Short: "What the session's broker has lent, and what it can ask for", Args: cobra.NoArgs}
	asJSON := c.Flags().Bool("json", false, "print JSON")
	c.Run = func(*cobra.Command, []string) {
		sock, err := brokerFor("")
		if err != nil {
			log.Fatal(err)
		}
		resp, err := brokerClient(sock).Get("http://broker/v1/status" + sessionQuery(sock))
		if err != nil {
			log.Fatalf("no broker for this session: start one with `prfect rex up`")
		}
		defer resp.Body.Close()
		var st brokerStatus
		json.NewDecoder(resp.Body).Decode(&st)
		if *asJSON {
			json.NewEncoder(os.Stdout).Encode(st)
			return
		}
		for _, l := range st.Leases {
			until := "end of session"
			if t, err := time.Parse(time.RFC3339, l.Until); err == nil {
				until = t.Format("15:04")
			}
			fmt.Fprintf(stdout, "%s %-16s %-34s until %s, %d requests\n", okStyle.Render("●"), l.Name, strings.Join(l.Hosts, ", "), until, l.Requests)
		}
		for _, l := range st.Waiting {
			fmt.Fprintf(stdout, "%s %-16s waiting for approval (%s)\n", warnStyle.Render("◆"), l.Name, l.For)
		}
		for _, l := range st.Known {
			fmt.Fprintf(stdout, "%s %-16s %s\n", dimStyle.Render("○"), l.Name, dimStyle.Render(strings.Join(l.Hosts, ", ")+"  (prfect want "+strings.ToLower(l.Name)+")"))
		}
	}
	return c
}

func rexRevokeCommand() *cobra.Command {
	c := &cobra.Command{Use: "revoke [credential]", Short: "End a credential's lease (or --all) before its time", Args: cobra.MaximumNArgs(1)}
	all := c.Flags().Bool("all", false, "end every lease")
	c.Run = func(_ *cobra.Command, args []string) {
		if len(args) == 0 && !*all {
			log.Fatal("name a credential, or --all")
		}
		sock, err := brokerFor("")
		if err != nil {
			log.Fatal(err)
		}
		q := ""
		if len(args) == 1 {
			q = args[0]
		}
		rq := map[string]string{"query": q}
		if isDaemonSock(sock) {
			rq["session"] = daemonSession()
		}
		body, _ := json.Marshal(rq)
		resp, err := brokerClient(sock).Post("http://broker/v1/revoke", "application/json", strings.NewReader(string(body)))
		if err != nil {
			log.Fatal(err)
		}
		defer resp.Body.Close()
		out, _ := io.ReadAll(resp.Body)
		if resp.StatusCode != 200 {
			log.Fatal(strings.TrimSpace(string(out)))
		}
		okf("ended %s lease(s)", strings.TrimSpace(string(out)))
	}
	return c
}

const agentSkill = `---
name: prfect
description: Use API credentials (GitHub, OpenAI, Cloudflare…) in a Rex session through prfect, without ever seeing the secret. Read this when a tool fails with a 403 that mentions prfect, when an env variable holds a value containing "prfect_placeholder", or before using an API that needs a key.
---

# Credentials in this session come from prfect

The user keeps their API keys in prfect, an end-to-end encrypted vault. This
session has a **broker**: a local proxy that adds a secret to HTTPS requests
to that credential's hosts, once the user approves it. You never see the
secret, and you don't need to.

- **Env variables hold placeholders.** ` + "`GH_TOKEN`" + `, ` + "`OPENAI_API_KEY`" + `
  and the like contain ` + "`…prfect_placeholder_…`" + `. That's expected: use the
  tool normally (` + "`gh`, `curl`, SDKs" + `). The proxy swaps in the real key on
  the way out, only to the credential's own hosts.
- **The first use waits for the user.** A request that needs a secret is held
  (up to 3 minutes) while the user approves it in prfect. Your pane shows as
  blocked in Rex meanwhile. Don't cancel it or work around it.
- **Ask ahead, with a reason, when you know you'll need one.** The reason is
  shown in the approval dialog, so make it specific:

      prfect rex status                      # what this session can ask for, and what's live
      prfect want github --why "push branch prfect-rex and open a PR"

  It exits 0 once approved. Asking ahead is better than surprising the user
  mid-task.
- **If it's not approved, stop.** A 403 whose body starts with "prfect:" or
  ` + "`prfect want`" + ` exiting 1 means the user said no (or hasn't answered).
  Don't retry in a loop, don't look for the key elsewhere, and don't ask the
  user to paste it. Say what you were doing and why you need it.
- **Never print, log or commit placeholders as if they were keys**, and never
  try to read the secret: it isn't in this environment.
- **New shell without the variables?** ` + "`eval \"$(prfect rex env)\"`" + `.
`

func rexSkillCommand() *cobra.Command {
	c := &cobra.Command{
		Use:   "skill",
		Short: "Print (or install) the guide that tells coding agents how to use the broker",
		Long: `Print a SKILL.md for coding agents, or install it:

  prfect rex skill --install ~/.claude/skills    # writes prfect/SKILL.md there`,
		Args: cobra.NoArgs,
	}
	install := c.Flags().String("install", "", "a skills folder to write prfect/SKILL.md into")
	c.Run = func(*cobra.Command, []string) {
		if *install == "" {
			fmt.Print(agentSkill)
			return
		}
		dir := filepath.Join(*install, "prfect")
		if err := os.MkdirAll(dir, 0o755); err != nil {
			log.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dir, "SKILL.md"), []byte(agentSkill), 0o644); err != nil {
			log.Fatal(err)
		}
		okf("wrote %s", filepath.Join(dir, "SKILL.md"))
	}
	return c
}

// wantTop is `prfect want`, the short spelling agents use.
func wantTop() *cobra.Command {
	c := wantCommand("want")
	c.GroupID = "vault"
	return c
}

func pluralS(n int) string {
	if n == 1 {
		return ""
	}
	return "s"
}

// claudeHookInstalled says whether ~/.claude/settings.json has prfect's
// SessionStart hook (installClaudeHook).
func claudeHookInstalled() bool {
	home, err := os.UserHomeDir()
	if err != nil {
		return false
	}
	b, err := os.ReadFile(filepath.Join(home, ".claude", "settings.json"))
	return err == nil && strings.Contains(string(b), "rex hook claude --session-start")
}

// claudeHookStarts says whether the Claude hook also opens the prfect pane.
func claudeHookStarts() bool {
	home, _ := os.UserHomeDir()
	b, err := os.ReadFile(filepath.Join(home, ".claude", "settings.json"))
	return err == nil && strings.Contains(string(b), "rex hook claude --session-start --start")
}
