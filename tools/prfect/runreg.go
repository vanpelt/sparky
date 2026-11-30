package main

// The server's side of seeing and stopping `prfect run`s from the tab.
//
// A run registers itself as a sealed box (sealed to the account key, so only
// the vault holder's tab can read which credentials, hosts and command it
// has) and checks in every few seconds. The tab lists the runs and can ask
// one to stop; the run sees that at its next check-in and exits.
//
// The server learns only that a device has a run, and when it last checked
// in. Runs live in memory: after a restart each run registers again on its
// next check-in. Stopping is best-effort: a run that can't reach the server
// keeps working (the secret is already in its memory), and a server could
// drop a Stop. `prfect runs stop` on the machine is the sure way.

import (
	"crypto/sha256"
	"crypto/subtle"
	"net/http"
	"strings"
	"sync"
	"time"
)

const (
	runSealedMax   = 16 << 10         // one run's sealed report
	runsPerDevice  = 32               // a device can't fill the server's memory
	runForgetAfter = 10 * time.Minute // a run silent this long is gone
)

type runEntry struct {
	id       string
	keyHash  [32]byte // the run's own key: check-ins and removal, nothing else
	userID   int64
	deviceID string
	sealed   []byte
	created  time.Time
	seen     time.Time
	stop     bool
}

type runRegistry struct {
	mu   sync.Mutex
	runs map[string]*runEntry
}

func newRunRegistry() *runRegistry { return &runRegistry{runs: map[string]*runEntry{}} }

// sweep drops runs that stopped checking in. Callers hold mu.
func (g *runRegistry) sweep() {
	for id, e := range g.runs {
		if time.Since(e.seen) > runForgetAfter {
			delete(g.runs, id)
		}
	}
}

func (g *runRegistry) endDevice(deviceID string) {
	g.mu.Lock()
	defer g.mu.Unlock()
	for id, e := range g.runs {
		if e.deviceID == deviceID {
			delete(g.runs, id)
		}
	}
}

func (s *Server) runRoutes(mux *http.ServeMux) {
	mux.HandleFunc("POST /api/runs", s.runRegister)                // device token
	mux.HandleFunc("PUT /api/runs/{id}", s.runKeyed(s.runCheckIn)) // the run's key
	mux.HandleFunc("DELETE /api/runs/{id}", s.runKeyed(s.runEnd))
	mux.HandleFunc("GET /api/runs", s.authed(s.runList)) // the tab
	mux.HandleFunc("POST /api/runs/{id}/stop", s.authed(s.runStop))
}

func (s *Server) runRegister(w http.ResponseWriter, r *http.Request) {
	t, ok := s.deviceToken(r)
	if !ok {
		fail(w, 401, errNoDevice.Error())
		return
	}
	var req struct {
		Sealed b64 `json:"sealed"`
	}
	if err := readJSON(r, &req); err != nil || len(req.Sealed) == 0 || len(req.Sealed) > runSealedMax {
		fail(w, 400, "bad request")
		return
	}
	key := "run_" + randID()
	e := &runEntry{id: randID(), keyHash: sha256.Sum256([]byte(key)), userID: t.userID, deviceID: t.deviceID,
		sealed: req.Sealed, created: time.Now(), seen: time.Now()}
	s.runs.mu.Lock()
	s.runs.sweep()
	n := 0
	for _, x := range s.runs.runs {
		if x.deviceID == t.deviceID {
			n++
		}
	}
	if n >= runsPerDevice {
		s.runs.mu.Unlock()
		fail(w, 429, "too many runs on this device")
		return
	}
	s.runs.runs[e.id] = e
	s.runs.mu.Unlock()
	writeJSON(w, 200, map[string]string{"id": e.id, "key": key})
}

// runKeyed requires the key the run got when it registered.
func (s *Server) runKeyed(h func(http.ResponseWriter, *http.Request, *runEntry)) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		key, _ := strings.CutPrefix(r.Header.Get("Authorization"), "Bearer ")
		sum := sha256.Sum256([]byte(key))
		s.runs.mu.Lock()
		e := s.runs.runs[r.PathValue("id")]
		s.runs.mu.Unlock()
		if e == nil || !strings.HasPrefix(key, "run_") || subtle.ConstantTimeCompare(sum[:], e.keyHash[:]) != 1 {
			fail(w, 404, "no such run (the server restarted?)")
			return
		}
		h(w, r, e)
	}
}

// runCheckIn: the run is alive (and maybe has new counts). The answer says
// whether the tab asked it to stop.
func (s *Server) runCheckIn(w http.ResponseWriter, r *http.Request, e *runEntry) {
	var req struct {
		Sealed b64 `json:"sealed,omitempty"`
	}
	if err := readJSON(r, &req); err != nil || len(req.Sealed) > runSealedMax {
		fail(w, 400, "bad request")
		return
	}
	s.runs.mu.Lock()
	e.seen = time.Now()
	if len(req.Sealed) > 0 {
		e.sealed = req.Sealed
	}
	stop := e.stop
	s.runs.mu.Unlock()
	writeJSON(w, 200, map[string]bool{"stop": stop})
}

func (s *Server) runEnd(w http.ResponseWriter, r *http.Request, e *runEntry) {
	s.runs.mu.Lock()
	delete(s.runs.runs, e.id)
	s.runs.mu.Unlock()
	writeJSON(w, 200, map[string]bool{"ok": true})
}

func (s *Server) runList(w http.ResponseWriter, r *http.Request, u *User) {
	type out struct {
		ID       string `json:"id"`
		Device   string `json:"device"`
		Sealed   b64    `json:"sealed"`
		Created  int64  `json:"created"`
		LastSeen int64  `json:"lastSeen"`
		Stop     bool   `json:"stop,omitempty"`
	}
	list := []out{}
	s.runs.mu.Lock()
	s.runs.sweep()
	for _, e := range s.runs.runs {
		if e.userID == u.ID {
			list = append(list, out{e.id, e.deviceID, e.sealed, e.created.Unix(), e.seen.Unix(), e.stop})
		}
	}
	s.runs.mu.Unlock()
	writeJSON(w, 200, map[string]any{"runs": list, "now": time.Now().Unix()})
}

func (s *Server) runStop(w http.ResponseWriter, r *http.Request, u *User) {
	s.runs.mu.Lock()
	e := s.runs.runs[r.PathValue("id")]
	if e != nil && e.userID == u.ID {
		e.stop = true
	}
	s.runs.mu.Unlock()
	if e == nil || e.userID != u.ID {
		fail(w, 404, "no such run")
		return
	}
	writeJSON(w, 200, map[string]bool{"ok": true})
}
