package main

import (
	"bytes"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"testing"
	"time"
)

// TestCacheShares drives the cache-share API: one share per browser session,
// stable across calls, only for that session's cookie, gone with Lock, sign
// out, idleness, and "forget everywhere".
func TestCacheShares(t *testing.T) {
	store, err := OpenStore(filepath.Join(t.TempDir(), "t.db"))
	must(t, err)
	srv, err := NewServer(store, nil, "localhost", []string{"http://localhost"})
	must(t, err)
	ts := httptest.NewServer(srv.Routes())
	defer ts.Close()

	alice := &User{Handle: []byte("a"), Name: "alice"}
	bob := &User{Handle: []byte("b"), Name: "bob"}
	must(t, store.CreateUser(alice))
	must(t, store.CreateUser(bob))
	must(t, store.AddSession("laptop", alice.ID))
	must(t, store.AddSession("desktop", alice.ID))
	must(t, store.AddSession("bobs", bob.ID))
	must(t, store.AddToken(alice.ID, "ingest", "prf_cachetest"))

	do := func(method, path, sid, bearer string) (int, map[string]any) {
		req, _ := http.NewRequest(method, ts.URL+path, bytes.NewReader(nil))
		if sid != "" {
			req.AddCookie(&http.Cookie{Name: "prfect_sid", Value: sid})
		}
		if bearer != "" {
			req.Header.Set("Authorization", "Bearer "+bearer)
		}
		resp, err := http.DefaultClient.Do(req)
		must(t, err)
		defer resp.Body.Close()
		b, _ := io.ReadAll(resp.Body)
		var j map[string]any
		json.Unmarshal(b, &j)
		if cc := resp.Header.Get("Cache-Control"); resp.StatusCode == 200 && !bytes.Contains([]byte(cc), []byte("no-store")) {
			t.Errorf("%s %s: Cache-Control %q, want no-store", method, path, cc)
		}
		return resp.StatusCode, j
	}
	shareOf := func(sid string) string {
		t.Helper()
		code, j := do("GET", "/api/cache-share", sid, "")
		if code != 200 {
			return ""
		}
		return j["share"].(string)
	}

	if code, _ := do("GET", "/api/cache-share", "laptop", ""); code != 404 {
		t.Fatalf("share before any unlock: %d, want 404", code)
	}
	_, j := do("POST", "/api/cache-share", "laptop", "")
	laptop, _ := j["share"].(string)
	if len(laptop) != 43 { // 32 bytes, base64url
		t.Fatalf("share %q isn't 32 bytes", laptop)
	}
	if _, j := do("POST", "/api/cache-share", "laptop", ""); j["share"] != laptop {
		t.Fatal("a second unlock replaced the share: other tabs' caches would stop opening")
	}
	if shareOf("laptop") != laptop {
		t.Fatal("GET doesn't return the session's share")
	}
	_, j = do("POST", "/api/cache-share", "desktop", "")
	if j["share"] == laptop {
		t.Fatal("two sessions got the same share")
	}
	if shareOf("bobs") != "" {
		t.Fatal("another account's session got a share it never made")
	}

	// Never to tokens: not ingest tokens, not without a cookie.
	if code, _ := do("GET", "/api/cache-share", "", "prf_cachetest"); code != 401 {
		t.Fatalf("ingest token got the share endpoint: %d", code)
	}
	if code, _ := do("GET", "/api/cache-share", "", ""); code != 401 {
		t.Fatalf("no cookie: %d", code)
	}

	if _, me := do("GET", "/api/me", "laptop", ""); me["cachedBrowsers"] != float64(2) {
		t.Fatalf("cachedBrowsers = %v, want 2", me["cachedBrowsers"])
	}

	// Idle past cacheShareIdle: gone, and deleted.
	store.db.Exec(`UPDATE cache_shares SET used_at = ? WHERE session_hash = ?`, time.Now().Add(-cacheShareIdle-time.Hour).Unix(), tokenHash("desktop"))
	if shareOf("desktop") != "" {
		t.Fatal("an idle share was still handed out")
	}
	var n int
	store.db.QueryRow(`SELECT count(*) FROM cache_shares WHERE session_hash = ?`, tokenHash("desktop")).Scan(&n)
	if n != 0 {
		t.Fatal("an idle share was kept")
	}
	// A fresh unlock after that makes a new one.
	if _, j := do("POST", "/api/cache-share", "desktop", ""); j["share"] == nil {
		t.Fatal("no new share after expiry")
	}

	// Lock deletes this session's share only.
	do("DELETE", "/api/cache-share", "desktop", "")
	if shareOf("desktop") != "" || shareOf("laptop") != laptop {
		t.Fatal("Lock should forget this browser's share and no other")
	}

	// Signing out deletes the session, and the share with it.
	do("POST", "/api/cache-share", "desktop", "")
	do("POST", "/api/logout", "desktop", "")
	store.db.QueryRow(`SELECT count(*) FROM cache_shares WHERE session_hash = ?`, tokenHash("desktop")).Scan(&n)
	if n != 0 {
		t.Fatal("sign out left the session's share behind")
	}

	// Forget everywhere: every share of this account, none of anyone else's.
	do("POST", "/api/cache-share", "bobs", "")
	must(t, store.AddSession("desktop2", alice.ID))
	do("POST", "/api/cache-share", "desktop2", "")
	if _, j := do("DELETE", "/api/cache-shares", "laptop", ""); j["forgotten"] != float64(2) {
		t.Fatalf("forgot %v shares, want 2", j["forgotten"])
	}
	if shareOf("laptop") != "" || shareOf("desktop2") != "" {
		t.Fatal("forget-everywhere left a share")
	}
	if shareOf("bobs") == "" {
		t.Fatal("forget-everywhere reached another account")
	}
}

// TestSignInEndsReplacedSession: signing in again in a browser that has a
// session ends the old one, and its cache share with it, so a copy of the old
// cookie fetches nothing.
func TestSignInEndsReplacedSession(t *testing.T) {
	store, err := OpenStore(filepath.Join(t.TempDir(), "t.db"))
	must(t, err)
	srv, err := NewServer(store, nil, "localhost", []string{"http://localhost"})
	must(t, err)
	ts := httptest.NewServer(srv.Routes())
	defer ts.Close()

	u := &User{Handle: []byte("a"), Name: "alice"}
	must(t, store.CreateUser(u))
	auth := []byte("recovery-auth-secret")
	sum := sha256.Sum256(auth)
	must(t, store.SetupAccount(u.ID, defaultSuite, make([]byte, 65), []byte("w"), []byte("slot"), sum[:]))
	must(t, store.AddSession("old", u.ID))
	_, err = store.EnsureCacheShare("old", u.ID)
	must(t, err)

	body, _ := json.Marshal(map[string]string{"username": "alice", "auth": base64.RawURLEncoding.EncodeToString(auth)})
	req, _ := http.NewRequest("POST", ts.URL+"/api/recover", bytes.NewReader(body))
	req.AddCookie(&http.Cookie{Name: "prfect_sid", Value: "old"})
	resp, err := http.DefaultClient.Do(req)
	must(t, err)
	resp.Body.Close()
	if resp.StatusCode != 200 {
		t.Fatalf("recover: %d", resp.StatusCode)
	}
	if _, ok := store.SessionUser("old"); ok {
		t.Fatal("the replaced session still signs in")
	}
	if _, err := store.CacheShare("old", u.ID); !errors.Is(err, errNoCacheShare) {
		t.Fatalf("the replaced session's share survived: %v", err)
	}
	var fresh string
	for _, c := range resp.Cookies() {
		if c.Name == "prfect_sid" {
			fresh = c.Value
		}
	}
	if _, ok := store.SessionUser(fresh); !ok || fresh == "old" {
		t.Fatal("no new session")
	}
}

func TestConcurrentCacheUnlock(t *testing.T) {
	store, err := OpenStore(filepath.Join(t.TempDir(), "cache.db"))
	must(t, err)
	defer store.db.Close()
	user := &User{Handle: []byte("a"), Name: "alice"}
	must(t, store.CreateUser(user))
	must(t, store.AddSession("shared", user.ID))
	var previous []byte
	for range 2 {
		start := make(chan struct{})
		shares := make(chan []byte, 24)
		for range cap(shares) {
			go func() {
				<-start
				share, err := store.EnsureCacheShare("shared", user.ID)
				if err != nil {
					t.Error(err)
				}
				shares <- share
			}()
		}
		close(start)
		winner := <-shares
		for i := 1; i < cap(shares); i++ {
			if !bytes.Equal(winner, <-shares) {
				t.Error("different shares for simultaneous unlocks")
			}
		}
		stored, err := store.CacheShare("shared", user.ID)
		must(t, err)
		if !bytes.Equal(stored, winner) || bytes.Equal(previous, winner) {
			t.Fatal("incorrect or stale share")
		}
		previous = stored
		_, err = store.db.Exec("UPDATE cache_shares SET used_at=0")
		must(t, err)
	}
}
