package main

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"time"
)

// The pairing relay connects a trusted device's CLI (`prfect download`) with the
// user's unlocked browser tab, which holds the account key. The server only
// passes messages along. The CLI and the tab encrypt everything between them
// (see pair.go), so the relay sees only sealed JSON envelopes.
//
// Signed-in, unlocked tabs long-poll /api/pair/incoming, so a CLI doesn't need
// a link: it creates a pairing and an open tab claims it. With several tabs
// open (in several browsers, even), the one you used last answers: each tab
// reports when it last had focus, and for pairLeaderGrace only that tab may
// claim a new pairing. Then any may, so a leader that went quiet costs a few
// seconds, never the pairing.
//
// The relay enforces what the cryptography can't:
//   - Both ends belong to the same account: the CLI side needs that account's
//     device token (dev_…), and the tab side a signed-in session.
//   - Only the device that created a pairing can use its CLI side, and only
//     one tab can claim it.
//   - The CLI can download a blob's ciphertext only after the tab grants it.

const (
	pairTTL      = 10 * time.Minute // idle sessions are dropped
	pairPoll     = 25 * time.Second // long-poll window
	pairMaxMsg   = 64 << 10
	pairMaxQueue = 64
	pairPerUser  = 8
	// pairLeaderGrace is how long only the most recently focused tab may
	// claim a new pairing.
	pairLeaderGrace = 4 * time.Second
	pairMaxTabs     = 32
)

const (
	sideCLI = 0 // messages waiting for the CLI
	sideTab = 1 // messages waiting for the tab
)

type pairSession struct {
	id       string
	userID   int64
	deviceID string
	cliPub   b64 // the CLI's ephemeral P-256 key, signed by the device key
	cliPQ    b64 // its ephemeral X-Wing key, signed too
	cliPQEnc b64 // its X-Wing encapsulation to the account's post-quantum key, signed too
	cliSig   b64
	pinned   b64 // the account key the device pinned, so the tab answers with that key (rotation.go)
	pinnedPQ b64 // and the post-quantum key it pinned
	ip, ua   string
	created  time.Time
	claimed  bool
	seen     time.Time
	inbox    [2][]json.RawMessage
	wake     [2]chan struct{} // closed (and replaced) when inbox[side] gets mail
	grants   map[int64]bool   // blob ids the tab approved, used once each
	closed   bool
}

type pairHub struct {
	mu       sync.Mutex
	sessions map[string]*pairSession
	incoming map[int64]chan struct{} // closed when a user gets a new pairing
	tabSeen  map[int64]time.Time     // last time a tab of this user listened
	tabs     map[int64]map[string]*tabPresence
}

// tabPresence is what one listening tab last reported: when it last had
// focus (its own clock, in ms) and when the server last heard from it.
type tabPresence struct {
	focus int64
	seen  time.Time
	build string // the web build the tab is running (webBuild when current)
}

// current says the tab runs this server's web build. A tab loaded before a
// deploy may not know a request's message, and would take it and say
// nothing; it neither leads, nor claims, nor counts as a tab being open.
func (t *tabPresence) current() bool { return t != nil && t.build == webBuild }

func newPairHub() *pairHub {
	return &pairHub{sessions: map[string]*pairSession{}, incoming: map[int64]chan struct{}{}, tabSeen: map[int64]time.Time{},
		tabs: map[int64]map[string]*tabPresence{}}
}

// present records a tab's report. Callers hold mu.
func (h *pairHub) present(userID int64, tab string, focus int64, build string) {
	if tab == "" || len(tab) > 64 {
		return
	}
	m := h.tabs[userID]
	if m == nil {
		m = map[string]*tabPresence{}
		h.tabs[userID] = m
	}
	for id, t := range m { // tabs that stopped listening
		if time.Since(t.seen) > pairPoll+5*time.Second {
			delete(m, id)
		}
	}
	if m[tab] == nil && len(m) >= pairMaxTabs {
		return
	}
	if now := time.Now().UnixMilli(); focus > now {
		focus = now
	}
	if build == "" && m[tab] != nil { // a focus report: the build is the one it last listened with
		build = m[tab].build
	}
	m[tab] = &tabPresence{focus: focus, seen: time.Now(), build: build}
}

// leader is the listening tab focused most recently. Callers hold mu.
func (h *pairHub) leader(userID int64) string {
	best, at := "", int64(-1)
	for id, t := range h.tabs[userID] {
		if t.current() && time.Since(t.seen) <= pairPoll+5*time.Second && t.focus > at {
			best, at = id, t.focus
		}
	}
	return best
}

func (h *pairHub) presence(userID int64, tab string, focus int64) {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.present(userID, tab, focus, "")
}

// wakeUser tells a user's listening tabs to look again. Callers hold mu.
func (h *pairHub) wakeUser(userID int64) {
	if ch, ok := h.incoming[userID]; ok {
		close(ch)
		delete(h.incoming, userID)
	}
}

func (h *pairHub) create(userID int64, init func(*pairSession)) (*pairSession, error) {
	h.mu.Lock()
	defer h.mu.Unlock()
	n := 0
	for id, p := range h.sessions {
		if time.Since(p.seen) > pairTTL {
			p.close()
			delete(h.sessions, id)
		} else if p.userID == userID {
			n++
		}
	}
	if n >= pairPerUser {
		return nil, errors.New("too many open pairings")
	}
	p := &pairSession{id: randID(), userID: userID, seen: time.Now(), created: time.Now(), grants: map[int64]bool{}}
	p.wake = [2]chan struct{}{make(chan struct{}), make(chan struct{})}
	init(p)
	h.sessions[p.id] = p
	h.wakeUser(userID)
	return p, nil
}

func (h *pairHub) tabOnline(userID int64) bool {
	h.mu.Lock()
	defer h.mu.Unlock()
	return time.Since(h.tabSeen[userID]) < pairPoll+5*time.Second
}

// pending lists the user's unclaimed pairings, waiting up to pairPoll for one.
func (h *pairHub) pending(r *http.Request, userID int64) []*pairSession {
	timer := time.NewTimer(pairPoll)
	defer timer.Stop()
	for {
		h.mu.Lock()
		q := r.URL.Query()
		if q.Get("build") == webBuild {
			h.tabSeen[userID] = time.Now()
		}
		focus, _ := strconv.ParseInt(q.Get("focus"), 10, 64)
		h.present(userID, q.Get("tab"), focus, q.Get("build"))
		var out []*pairSession
		for _, p := range h.sessions {
			if p.userID == userID && !p.claimed && !p.closed && time.Since(p.seen) < pairTTL {
				out = append(out, p)
			}
		}
		if len(out) > 0 {
			h.mu.Unlock()
			return out
		}
		// A tab that names another build (or none yet: "build=") only needs
		// the current one, from the header: don't keep it waiting. A page from
		// before builds sends no build at all, and waits as before.
		if q.Has("build") && q.Get("build") != webBuild {
			h.mu.Unlock()
			return nil
		}
		ch, ok := h.incoming[userID]
		if !ok {
			ch = make(chan struct{})
			h.incoming[userID] = ch
		}
		h.mu.Unlock()
		select {
		case <-ch:
		case <-timer.C:
			return nil
		case <-r.Context().Done():
			return nil
		}
	}
}

var errNotLeader = errors.New("another tab was used more recently: it answers first")

func (h *pairHub) claim(p *pairSession, tab string) error {
	h.mu.Lock()
	defer h.mu.Unlock()
	if p.claimed || p.closed {
		return errClaimed
	}
	if !h.tabs[p.userID][tab].current() {
		return errStaleTab
	}
	if lead := h.leader(p.userID); lead != "" && tab != lead && time.Since(p.created) < pairLeaderGrace {
		return errNotLeader
	}
	p.claimed = true
	return nil
}

var errClaimed = errors.New("another tab already answered")

var errStaleTab = errors.New("prfect was updated since this tab loaded: reload it to answer")

// endDevice closes every pairing of a removed device.
func (h *pairHub) endDevice(deviceID string) {
	h.mu.Lock()
	defer h.mu.Unlock()
	for id, p := range h.sessions {
		if p.deviceID == deviceID {
			p.close()
			delete(h.sessions, id)
		}
	}
}

// get returns the session if it exists, is alive, and belongs to userID.
func (h *pairHub) get(id string, userID int64) (*pairSession, bool) {
	h.mu.Lock()
	defer h.mu.Unlock()
	p, ok := h.sessions[id]
	if !ok || p.userID != userID || time.Since(p.seen) > pairTTL {
		return nil, false
	}
	p.seen = time.Now()
	return p, true
}

// close marks the session closed and wakes both sides. Callers hold h.mu.
func (p *pairSession) close() {
	if p.closed {
		return
	}
	p.closed = true
	for i := range p.wake {
		close(p.wake[i])
	}
}

func (h *pairHub) push(p *pairSession, to int, msg json.RawMessage) error {
	h.mu.Lock()
	defer h.mu.Unlock()
	if p.closed {
		return errors.New("pairing closed")
	}
	if len(p.inbox[to]) >= pairMaxQueue {
		return errors.New("the other side isn't reading")
	}
	p.inbox[to] = append(p.inbox[to], msg)
	close(p.wake[to])
	p.wake[to] = make(chan struct{})
	return nil
}

// recv waits up to pairPoll for messages addressed to side.
func (h *pairHub) recv(ctx context.Context, p *pairSession, side int) ([]json.RawMessage, bool) {
	timer := time.NewTimer(pairPoll)
	defer timer.Stop()
	for {
		h.mu.Lock()
		if msgs := p.inbox[side]; len(msgs) > 0 {
			p.inbox[side] = nil
			h.mu.Unlock()
			return msgs, false
		}
		if p.closed {
			h.mu.Unlock()
			return nil, true
		}
		wake := p.wake[side]
		h.mu.Unlock()
		select {
		case <-wake:
		case <-timer.C:
			return nil, false
		case <-ctx.Done():
			return nil, false
		}
	}
}

func (h *pairHub) grant(p *pairSession, blobID int64) {
	h.mu.Lock()
	defer h.mu.Unlock()
	p.grants[blobID] = true
}

func (h *pairHub) takeGrant(p *pairSession, blobID int64) bool {
	h.mu.Lock()
	defer h.mu.Unlock()
	ok := p.grants[blobID]
	delete(p.grants, blobID)
	return ok
}

func (h *pairHub) end(p *pairSession) {
	h.mu.Lock()
	defer h.mu.Unlock()
	p.close()
	delete(h.sessions, p.id)
}

// ---- HTTP ----

func (s *Server) pairRoutes(mux *http.ServeMux) {
	mux.HandleFunc("POST /api/pair", s.pairCreate)
	mux.HandleFunc("GET /api/pair/{id}/cli", s.cliSide(s.pairRecv))
	mux.HandleFunc("POST /api/pair/{id}/cli", s.cliSide(s.pairSend))
	mux.HandleFunc("GET /api/pair/{id}/blobs/{blob}", s.cliSide(s.pairBlob))
	mux.HandleFunc("DELETE /api/pair/{id}/cli", s.cliSide(s.pairEnd))

	mux.HandleFunc("GET /api/pair/incoming", s.authed(s.pairIncoming))
	mux.HandleFunc("POST /api/pair/presence", s.authed(s.pairPresence))
	mux.HandleFunc("POST /api/pair/{id}/claim", s.authed(s.pairSide(sideTab, s.pairClaim)))
	mux.HandleFunc("GET /api/pair/{id}/tab", s.authed(s.pairSide(sideTab, s.pairRecv)))
	mux.HandleFunc("POST /api/pair/{id}/tab", s.authed(s.pairSide(sideTab, s.pairSend)))
	mux.HandleFunc("POST /api/pair/{id}/grant", s.authed(s.pairSide(sideTab, s.pairGrant)))
	mux.HandleFunc("DELETE /api/pair/{id}/tab", s.authed(s.pairSide(sideTab, s.pairEnd)))
}

type pairHandler func(http.ResponseWriter, *http.Request, *pairSession, int)

// cliSide requires the device token of the device that created the pairing.
func (s *Server) cliSide(h pairHandler) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		t, ok := s.deviceToken(r)
		if !ok {
			fail(w, 401, errNoDevice.Error())
			return
		}
		p, ok := s.pairs.get(r.PathValue("id"), t.userID)
		if !ok || p.deviceID != t.deviceID {
			fail(w, 404, "no such pairing (expired?)")
			return
		}
		h(w, r, p, sideCLI)
	}
}

// pairSide is the tab side: a session of the same account, and (except for
// claiming) a pairing some tab has already claimed.
func (s *Server) pairSide(side int, h pairHandler) func(http.ResponseWriter, *http.Request, *User) {
	return func(w http.ResponseWriter, r *http.Request, u *User) {
		p, ok := s.pairs.get(r.PathValue("id"), u.ID)
		if !ok {
			fail(w, 404, "no such pairing (expired?)")
			return
		}
		s.pairs.mu.Lock()
		claimed := p.claimed
		s.pairs.mu.Unlock()
		if !claimed && !strings.HasSuffix(r.URL.Path, "/claim") && r.Method != "DELETE" {
			fail(w, 409, "claim the pairing first")
			return
		}
		h(w, r, p, side)
	}
}

// pairCreate starts a pairing from a trusted device. The device signs its
// ephemeral key; tabs verify that signature themselves (pair.js), and the
// server checks it too so junk never reaches a tab.
func (s *Server) pairCreate(w http.ResponseWriter, r *http.Request) {
	t, ok := s.deviceToken(r)
	if !ok {
		fail(w, 401, errNoDevice.Error())
		return
	}
	var req struct {
		Pub   b64 `json:"pub"`
		PQPub b64 `json:"pqPub"`
		PQEnc b64 `json:"pqEnc"`
		Sig   b64 `json:"sig"`
		// The account keys this device pinned. Only hints: if the server
		// changed them, the tab answers with the wrong keys and the CLI refuses.
		Pinned   b64 `json:"pinned"`
		PinnedPQ b64 `json:"pinnedPQ"`
	}
	pq := boxSuites[pqSuite]
	if err := readJSON(r, &req); err != nil || len(req.Pub) != 65 || len(req.Pinned) > 4096 || len(req.PinnedPQ) > 4096 {
		fail(w, 400, "bad request")
		return
	}
	if len(req.PQPub) != pq.PubLen || len(req.PQEnc) != pq.EncLen {
		fail(w, 400, "this prfect is too old to pair: pairing is post-quantum now, so update it (prfect upgrade)")
		return
	}
	dev, err := s.store.DeviceByID(t.deviceID)
	if err != nil || !verifyDeviceSig(dev.Pub, pairCLIMessage(dev.ID, req.Pub, req.PQPub, req.PQEnc), req.Sig) {
		fail(w, 401, "bad device signature")
		return
	}
	ua := r.UserAgent()
	if len(ua) > 160 {
		ua = ua[:160]
	}
	p, err := s.pairs.create(t.userID, func(p *pairSession) {
		p.deviceID, p.cliPub, p.cliPQ, p.cliPQEnc, p.cliSig, p.ip, p.ua = dev.ID, req.Pub, req.PQPub, req.PQEnc, req.Sig, clientIP(r), ua
		p.pinned, p.pinnedPQ = req.Pinned, req.PinnedPQ
	})
	if err != nil {
		fail(w, 429, err.Error())
		return
	}
	writeJSON(w, 200, map[string]any{"id": p.id, "tabOnline": s.pairs.tabOnline(t.userID)})
}

// pairPresence is a tab saying it has focus now, so that it, and not a tab
// you left in another browser, answers the next CLI.
func (s *Server) pairPresence(w http.ResponseWriter, r *http.Request, u *User) {
	var req struct {
		Tab   string `json:"tab"`
		Focus int64  `json:"focus"`
	}
	if err := readJSON(r, &req); err != nil {
		fail(w, 400, "bad request")
		return
	}
	s.pairs.presence(u.ID, req.Tab, req.Focus)
	writeJSON(w, 200, map[string]bool{"ok": true})
}

// pairIncoming is what an unlocked tab listens on. Each entry carries the
// device record (with its MAC, which the tab checks) and what the server saw.
func (s *Server) pairIncoming(w http.ResponseWriter, r *http.Request, u *User) {
	// The tab compares this with the build it first heard: a change means
	// it's out of date (tabPresence.current).
	w.Header().Set("X-Prfect-Build", webBuild)
	out := []map[string]any{}
	for _, p := range s.pairs.pending(r, u.ID) {
		dev, err := s.store.DeviceByID(p.deviceID)
		if err != nil {
			continue
		}
		out = append(out, map[string]any{"id": p.id, "device": dev, "cliPub": p.cliPub, "cliPQ": p.cliPQ, "cliPQEnc": p.cliPQEnc,
			"sig": p.cliSig, "pinned": p.pinned, "pinnedPQ": p.pinnedPQ,
			"ip": p.ip, "userAgent": p.ua, "createdAt": p.created.Unix(), "sameIP": p.ip == clientIP(r)})
	}
	writeJSON(w, 200, out)
}

func (s *Server) pairClaim(w http.ResponseWriter, r *http.Request, p *pairSession, _ int) {
	switch err := s.pairs.claim(p, r.URL.Query().Get("tab")); err {
	case nil:
	case errNotLeader:
		w.Header().Set("Retry-After", strconv.Itoa(int(pairLeaderGrace/time.Second)))
		fail(w, 425, err.Error()) // Too Early: try again once the grace is over
		return
	default:
		fail(w, 409, err.Error())
		return
	}
	writeJSON(w, 200, map[string]bool{"ok": true})
}

func (s *Server) pairRecv(w http.ResponseWriter, r *http.Request, p *pairSession, side int) {
	msgs, closed := s.pairs.recv(r.Context(), p, side)
	if msgs == nil {
		msgs = []json.RawMessage{}
	}
	writeJSON(w, 200, map[string]any{"messages": msgs, "closed": closed})
}

func (s *Server) pairSend(w http.ResponseWriter, r *http.Request, p *pairSession, side int) {
	var msg json.RawMessage
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, pairMaxMsg)).Decode(&msg); err != nil || len(msg) == 0 || msg[0] != '{' {
		fail(w, 400, "expected one JSON object")
		return
	}
	if err := s.pairs.push(p, 1-side, msg); err != nil {
		fail(w, 409, err.Error())
		return
	}
	writeJSON(w, 200, map[string]bool{"ok": true})
}

func (s *Server) pairGrant(w http.ResponseWriter, r *http.Request, p *pairSession, _ int) {
	var req struct {
		Blob int64 `json:"blob"`
	}
	if err := readJSON(r, &req); err != nil {
		fail(w, 400, "bad request")
		return
	}
	if _, err := s.store.BlobAccess(p.userID, req.Blob); err != nil { // its own, its team's, or shared with it (teams.go)
		fail(w, 404, "no such blob")
		return
	}
	s.pairs.grant(p, req.Blob)
	writeJSON(w, 200, map[string]bool{"ok": true})
}

func (s *Server) pairBlob(w http.ResponseWriter, r *http.Request, p *pairSession, _ int) {
	id, _ := strconv.ParseInt(r.PathValue("blob"), 10, 64)
	if !s.pairs.takeGrant(p, id) {
		fail(w, 403, "not approved in the browser")
		return
	}
	s.serveBlob(w, r, id)
}

func (s *Server) pairEnd(w http.ResponseWriter, r *http.Request, p *pairSession, _ int) {
	s.pairs.end(p)
	writeJSON(w, 200, map[string]bool{"ok": true})
}
