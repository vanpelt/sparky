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

// The pairing relay connects a CLI (`prfect open`) with the user's unlocked
// browser tab, which holds the account key. The server only passes messages
// along. The CLI and the tab encrypt everything between them with keys derived
// from a secret that never reaches the server (see pair.go), so the relay sees
// only sealed JSON envelopes.
//
// The relay enforces two things the cryptography can't:
//   - Both ends must belong to the same account: the CLI side needs one of the
//     account's tokens, and the tab side needs a signed-in session. A pairing
//     link sent to you by someone else is useless without your token.
//   - The CLI can download a blob's ciphertext only after the tab grants it.
//     Tokens on their own still can't read anything.

const (
	pairTTL      = 10 * time.Minute // idle sessions are dropped
	pairPoll     = 25 * time.Second // long-poll window
	pairMaxMsg   = 64 << 10
	pairMaxQueue = 64
	pairPerUser  = 8
)

const (
	sideCLI = 0 // messages waiting for the CLI
	sideTab = 1 // messages waiting for the tab
)

type pairSession struct {
	id     string
	userID int64
	seen   time.Time
	inbox  [2][]json.RawMessage
	wake   [2]chan struct{} // closed (and replaced) when inbox[side] gets mail
	grants map[int64]bool   // blob ids the tab approved, used once each
	closed bool
}

type pairHub struct {
	mu       sync.Mutex
	sessions map[string]*pairSession
}

func newPairHub() *pairHub { return &pairHub{sessions: map[string]*pairSession{}} }

func (h *pairHub) create(userID int64) (*pairSession, error) {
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
	p := &pairSession{id: randID(), userID: userID, seen: time.Now(), grants: map[int64]bool{}}
	p.wake = [2]chan struct{}{make(chan struct{}), make(chan struct{})}
	h.sessions[p.id] = p
	return p, nil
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
	mux.HandleFunc("POST /api/pair", s.tokenOnly(s.pairCreate))
	mux.HandleFunc("GET /api/pair/{id}/cli", s.tokenOnly(s.pairSide(sideCLI, s.pairRecv)))
	mux.HandleFunc("POST /api/pair/{id}/cli", s.tokenOnly(s.pairSide(sideCLI, s.pairSend)))
	mux.HandleFunc("GET /api/pair/{id}/blobs/{blob}", s.tokenOnly(s.pairSide(sideCLI, s.pairBlob)))
	mux.HandleFunc("DELETE /api/pair/{id}/cli", s.tokenOnly(s.pairSide(sideCLI, s.pairEnd)))

	mux.HandleFunc("GET /api/pair/{id}/tab", s.authed(s.pairSide(sideTab, s.pairRecv)))
	mux.HandleFunc("POST /api/pair/{id}/tab", s.authed(s.pairSide(sideTab, s.pairSend)))
	mux.HandleFunc("POST /api/pair/{id}/grant", s.authed(s.pairSide(sideTab, s.pairGrant)))
	mux.HandleFunc("DELETE /api/pair/{id}/tab", s.authed(s.pairSide(sideTab, s.pairEnd)))
}

// tokenOnly requires an account token. A browser session doesn't count, so
// the CLI end of a pairing is always something the user explicitly issued.
func (s *Server) tokenOnly(h func(http.ResponseWriter, *http.Request, *User)) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if !strings.HasPrefix(r.Header.Get("Authorization"), "Bearer ") {
			fail(w, 401, "token required")
			return
		}
		u, _, err := s.tokenOrSession(r)
		if err != nil {
			fail(w, 401, err.Error())
			return
		}
		h(w, r, u)
	}
}

type pairHandler func(http.ResponseWriter, *http.Request, *pairSession, int)

func (s *Server) pairSide(side int, h pairHandler) func(http.ResponseWriter, *http.Request, *User) {
	return func(w http.ResponseWriter, r *http.Request, u *User) {
		p, ok := s.pairs.get(r.PathValue("id"), u.ID)
		if !ok {
			fail(w, 404, "no such pairing (expired?)")
			return
		}
		h(w, r, p, side)
	}
}

func (s *Server) pairCreate(w http.ResponseWriter, r *http.Request, u *User) {
	if u.AccountPub == nil {
		fail(w, 409, "account has no key yet")
		return
	}
	p, err := s.pairs.create(u.ID)
	if err != nil {
		fail(w, 429, err.Error())
		return
	}
	writeJSON(w, 200, map[string]any{"id": p.id})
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
	if _, _, err := s.store.BlobKey(p.userID, req.Blob); err != nil {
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
	s.serveBlob(w, r, p.userID, id)
}

func (s *Server) pairEnd(w http.ResponseWriter, r *http.Request, p *pairSession, _ int) {
	s.pairs.end(p)
	writeJSON(w, 200, map[string]bool{"ok": true})
}
