package main

// Cache shares: the server's half of the key that seals a browser's device
// cache (docs/DEVICE-CACHE.md).
//
// A tab that unlocks keeps the account private keys (and the device-check
// key) in IndexedDB, so a reload needn't ask for Touch ID. Chrome writes
// "non-extractable" CryptoKeys to the profile on disk as plain key bytes, so
// the tab stores no keys there at all: it seals their bytes under
// HKDF(half ‖ share), where half is random and stays in IndexedDB, and share
// is this: 32 random bytes the server keeps for one browser session and hands
// only to that session's cookie.
//
// So a copy of the profile is useless without a live session, and the server
// (or a leak of its database) is useless without the profile. The share dies
// with the session (sign out deletes it, ON DELETE CASCADE), with Lock, after
// cacheShareIdle without a reload, and for every browser at once from
// "Forget cached keys everywhere".

import (
	"crypto/rand"
	"database/sql"
	"errors"
	"net/http"
	"time"
)

// cacheShareIdle: a share not fetched for this long is gone, and the next
// reload asks for the passkey. Each fetch extends it.
const cacheShareIdle = 7 * 24 * time.Hour

const cacheShareSchema = `
CREATE TABLE IF NOT EXISTS cache_shares (
	session_hash BLOB PRIMARY KEY REFERENCES sessions(hash) ON DELETE CASCADE, -- one share per browser session
	user_id      INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
	share        BLOB NOT NULL,              -- 32 random bytes: half of the key that seals the browser's device cache
	created_at   INTEGER NOT NULL,
	used_at      INTEGER NOT NULL            -- last fetch; idle past cacheShareIdle and it's deleted
);`

func migrateCacheShares(db *sql.DB) error {
	_, err := db.Exec(cacheShareSchema)
	return err
}

var errNoCacheShare = errors.New("no cache share")

// EnsureCacheShare returns the session's share, making one if it has none.
// An existing share is kept: every tab of the browser shares one cache.
func (s *Store) EnsureCacheShare(sid string, userID int64) ([]byte, error) {
	candidate := make([]byte, 32)
	rand.Read(candidate)
	now := time.Now()
	var stored []byte
	// One SQLite statement chooses the winner even when several tabs
	// unlock together. Replace an expired share, never a live one.
	err := s.db.QueryRow(`INSERT INTO cache_shares (session_hash,user_id,share,created_at,used_at) VALUES (?,?,?,?,?)
 ON CONFLICT(session_hash) DO UPDATE SET
 share=CASE WHEN used_at < ? THEN excluded.share ELSE share END,
 created_at=CASE WHEN used_at < ? THEN excluded.created_at ELSE created_at END,
 used_at=max(used_at,excluded.used_at)
 WHERE user_id=excluded.user_id RETURNING share`,
		tokenHash(sid), userID, candidate, now.Unix(), now.Unix(), now.Add(-cacheShareIdle).Unix(), now.Add(-cacheShareIdle).Unix()).Scan(&stored)
	return stored, err
}

// CacheShare returns and touches a live share atomically. Conditional
// cleanup cannot delete a replacement created by a simultaneous unlock.
func (s *Store) CacheShare(sid string, userID int64) ([]byte, error) {
	h := tokenHash(sid)
	now := time.Now()
	cutoff := now.Add(-cacheShareIdle).Unix()
	var share []byte
	err := s.db.QueryRow(`UPDATE cache_shares SET used_at=max(used_at,?) WHERE session_hash=? AND user_id=? AND used_at>=? RETURNING share`, now.Unix(), h, userID, cutoff).Scan(&share)
	if errors.Is(err, sql.ErrNoRows) {
		if _, err = s.db.Exec(`DELETE FROM cache_shares WHERE session_hash=? AND user_id=? AND used_at<?`, h, userID, cutoff); err != nil {
			return nil, err
		}
		return nil, errNoCacheShare
	}
	return share, err
}

// DeleteCacheShare forgets the session's share (Lock).
func (s *Store) DeleteCacheShare(sid string) error {
	_, err := s.db.Exec(`DELETE FROM cache_shares WHERE session_hash = ?`, tokenHash(sid))
	return err
}

// DeleteCacheShares forgets every share of the user's: every browser's cache
// becomes unreadable, and each asks for the passkey at its next reload.
func (s *Store) DeleteCacheShares(userID int64) (int64, error) {
	r, err := s.db.Exec(`DELETE FROM cache_shares WHERE user_id = ?`, userID)
	if err != nil {
		return 0, err
	}
	return r.RowsAffected()
}

// CacheShareCount is how many browsers hold a live share, for the account page.
func (s *Store) CacheShareCount(userID int64) int {
	var n int
	s.db.QueryRow(`SELECT count(*) FROM cache_shares WHERE user_id = ? AND used_at > ?`,
		userID, time.Now().Add(-cacheShareIdle).Unix()).Scan(&n)
	return n
}

// ---- handlers: browser sessions only (authed), never device or ingest tokens ----

func sessionID(r *http.Request) string {
	if c, err := r.Cookie("prfect_sid"); err == nil {
		return c.Value
	}
	return ""
}

// POST /api/cache-share: the session's share, made if needed. The tab calls
// it when it unlocks with the passkey and caches its keys.
func (s *Server) ensureCacheShare(w http.ResponseWriter, r *http.Request, u *User) {
	share, err := s.store.EnsureCacheShare(sessionID(r), u.ID)
	if err != nil {
		fail(w, 500, err.Error())
		return
	}
	writeJSON(w, 200, map[string]any{"share": b64u(share), "idleDays": int(cacheShareIdle / (24 * time.Hour))})
}

// GET /api/cache-share: the share, for a reload to open its cache. 404 when
// it's gone: the cache can't be opened, and the tab asks for the passkey.
func (s *Server) getCacheShare(w http.ResponseWriter, r *http.Request, u *User) {
	share, err := s.store.CacheShare(sessionID(r), u.ID)
	if errors.Is(err, errNoCacheShare) {
		fail(w, 404, "this browser's cached keys have expired or were forgotten: unlock with your passkey")
		return
	}
	if err != nil {
		fail(w, 500, err.Error())
		return
	}
	writeJSON(w, 200, map[string]any{"share": b64u(share)})
}

// DELETE /api/cache-share: Lock.
func (s *Server) deleteCacheShare(w http.ResponseWriter, r *http.Request, u *User) {
	if err := s.store.DeleteCacheShare(sessionID(r)); err != nil {
		fail(w, 500, err.Error())
		return
	}
	writeJSON(w, 200, map[string]bool{"ok": true})
}

// DELETE /api/cache-shares: Forget cached keys everywhere.
func (s *Server) deleteCacheShares(w http.ResponseWriter, r *http.Request, u *User) {
	n, err := s.store.DeleteCacheShares(u.ID)
	if err != nil {
		fail(w, 500, err.Error())
		return
	}
	writeJSON(w, 200, map[string]any{"ok": true, "forgotten": n})
}
