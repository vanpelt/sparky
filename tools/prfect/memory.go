package main

// What prfectd remembers between sessions, for the classifiers
// (classify.go): never a secret, only who used what, from where.
//
//	repo_links  "from a session in vanpelt/sparky, vanpelt/other was
//	            allowed": the next session from sparky reaches other
//	            without asking
//	seen        which programs each credential was lent to, and how often
//	sessions    the last sessions: where each started, which credentials it
//	            used (what a new session from there will likely want)
//
// It's a JSON file in prfect's config folder, 0600. Deleting it forgets
// everything; nothing else depends on it.

import (
	"encoding/json"
	"os"
	"path/filepath"
	"slices"
	"sort"
	"sync"
	"time"
)

type memory struct {
	mu   sync.Mutex
	path string // "": kept in memory only

	Links    map[string]map[string]time.Time `json:"repo_links,omitempty"`
	Seen     map[string]map[string]*seenRec  `json:"seen,omitempty"` // credential id -> requester -> uses
	Sessions []*sessionRec                   `json:"sessions,omitempty"`
	Health   map[string]*credHealth          `json:"health,omitempty"` // credential id -> its trouble, while it lasts
}

type seenRec struct {
	N    int       `json:"n"`
	Last time.Time `json:"last"`
}

// sessionRec is one session, as remembered.
type sessionRec struct {
	Key     string    `json:"key"`
	Source  string    `json:"source,omitempty"` // the repository it started in
	Started time.Time `json:"started"`
	Creds   []int64   `json:"creds,omitempty"` // the credentials it was lent
}

// credHealth is a credential that stopped working, and how to fix it.
type credHealth struct {
	ID      int64     `json:"id"`
	Name    string    `json:"name"`
	Problem string    `json:"problem"`        // what the service said
	Since   time.Time `json:"since"`          // the first failure
	Fix     string    `json:"fix,omitempty"`  // "relogin": prfect relogin can renew it
	Hint    string    `json:"hint,omitempty"` // the fix in words
}

const memorySessions = 100

func memoryPath() string { return filepath.Join(configDir(), "memory.json") }

// loadMemory reads path ("" for one that isn't saved). A missing or broken
// file is an empty memory.
func loadMemory(path string) *memory {
	m := &memory{path: path}
	if path != "" {
		if b, err := os.ReadFile(path); err == nil {
			json.Unmarshal(b, m)
		}
	}
	return m
}

// save writes the file; the caller holds m.mu.
func (m *memory) save() {
	if m.path == "" {
		return
	}
	b, err := json.MarshalIndent(m, "", "  ")
	if err == nil {
		os.MkdirAll(filepath.Dir(m.path), 0o700)
		writeAtomic(m.path, b, 0o600)
	}
}

// linked says when other was allowed from a session in source, if it was.
func (m *memory) linked(source, other string) (time.Time, bool) {
	if m == nil {
		return time.Time{}, false
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	t, ok := m.Links[source][other]
	return t, ok
}

func (m *memory) link(source, other string, at time.Time) {
	if m == nil || source == "" || other == "" || source == other {
		return
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.Links == nil {
		m.Links = map[string]map[string]time.Time{}
	}
	if m.Links[source] == nil {
		m.Links[source] = map[string]time.Time{}
	}
	m.Links[source][other] = at
	m.save()
}

// unlink forgets one link, or every link from source (other "").
func (m *memory) unlink(source, other string) bool {
	if m == nil {
		return false
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if _, ok := m.Links[source]; !ok {
		return false
	}
	if other == "" {
		delete(m.Links, source)
	} else {
		if _, ok := m.Links[source][other]; !ok {
			return false
		}
		delete(m.Links[source], other)
		if len(m.Links[source]) == 0 {
			delete(m.Links, source)
		}
	}
	m.save()
	return true
}

// seen says how often who was lent credential id.
func (m *memory) seen(id int64, who string) (seenRec, bool) {
	if m == nil || who == "" {
		return seenRec{}, false
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	r := m.Seen[idKey(id)][who]
	if r == nil {
		return seenRec{}, false
	}
	return *r, true
}

func (m *memory) saw(id int64, who string, at time.Time) {
	if m == nil || who == "" {
		return
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.Seen == nil {
		m.Seen = map[string]map[string]*seenRec{}
	}
	k := idKey(id)
	if m.Seen[k] == nil {
		m.Seen[k] = map[string]*seenRec{}
	}
	r := m.Seen[k][who]
	if r == nil {
		r = &seenRec{}
		m.Seen[k][who] = r
	}
	r.N++
	r.Last = at
	m.save()
}

// started records a session, or gives it its source once that's known.
func (m *memory) started(key, source string, at time.Time) {
	if m == nil {
		return
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	for _, s := range m.Sessions {
		if s.Key == key && at.Sub(s.Started) < 24*time.Hour {
			if s.Source == "" && source != "" {
				s.Source = source
				m.save()
			}
			return
		}
	}
	m.Sessions = append(m.Sessions, &sessionRec{Key: key, Source: source, Started: at})
	if len(m.Sessions) > memorySessions {
		m.Sessions = m.Sessions[len(m.Sessions)-memorySessions:]
	}
	m.save()
}

// used records that a session was lent credential id.
func (m *memory) used(key string, id int64) {
	if m == nil {
		return
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	for i := len(m.Sessions) - 1; i >= 0; i-- {
		if s := m.Sessions[i]; s.Key == key {
			if !slices.Contains(s.Creds, id) {
				s.Creds = append(s.Creds, id)
				m.save()
			}
			return
		}
	}
}

// usage is how often a credential was used by the last sessions from source.
type usage struct {
	ID       int64
	Sessions int // of the last ones from source
	Of       int
}

// likely lists the credentials used by at least half of the last n
// sessions that started in source (not counting session key itself), most
// used first.
func (m *memory) likely(source, key string, n int) []usage {
	if m == nil || source == "" {
		return nil
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	var past []*sessionRec
	for i := len(m.Sessions) - 1; i >= 0 && len(past) < n; i-- {
		if s := m.Sessions[i]; s.Source == source && s.Key != key {
			past = append(past, s)
		}
	}
	if len(past) < 2 {
		return nil // one session says little
	}
	count := map[int64]int{}
	for _, s := range past {
		for _, id := range s.Creds {
			count[id]++
		}
	}
	var out []usage
	for id, c := range count {
		if 2*c >= len(past) {
			out = append(out, usage{id, c, len(past)})
		}
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Sessions != out[j].Sessions {
			return out[i].Sessions > out[j].Sessions
		}
		return out[i].ID < out[j].ID
	})
	return out
}

// sick records a credential's trouble (the first time it's seen).
func (m *memory) sick(h credHealth) bool {
	if m == nil {
		return false
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.Health == nil {
		m.Health = map[string]*credHealth{}
	}
	k := idKey(h.ID)
	if old := m.Health[k]; old != nil && old.Problem == h.Problem {
		return false
	}
	m.Health[k] = &h
	m.save()
	return true
}

// well clears it: the credential worked.
func (m *memory) well(id int64) bool {
	if m == nil {
		return false
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	k := idKey(id)
	if _, ok := m.Health[k]; !ok {
		return false
	}
	delete(m.Health, k)
	m.save()
	return true
}

func (m *memory) health() []credHealth {
	if m == nil {
		return nil
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	var out []credHealth
	for _, h := range m.Health {
		out = append(out, *h)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].ID < out[j].ID })
	return out
}

func (m *memory) healthOf(id int64) (credHealth, bool) {
	if m == nil {
		return credHealth{}, false
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	h := m.Health[idKey(id)]
	if h == nil {
		return credHealth{}, false
	}
	return *h, true
}

func idKey(id int64) string { b, _ := json.Marshal(id); return string(b) }
