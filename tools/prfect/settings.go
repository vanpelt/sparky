package main

import (
	"database/sql"
	"errors"
	"io"
	"net/http"
	"strconv"
	"strings"
	"time"
)

// Account settings that follow you between browsers: one sealed box per
// account, sealed by the tab to the account's default key (so only the vault
// can read it), holding a small JSON object such as
// {"v":1,"pqDefault":false,"autoRotate":true}. The server learns that it
// exists and how big it is, nothing else. The tab opens it with the keyring,
// so a key rotation doesn't break it, and re-seals it on rotation.

const maxSettings = 16 << 10

const settingsSchema = `
CREATE TABLE IF NOT EXISTS settings (
	user_id    INTEGER PRIMARY KEY REFERENCES users(id) ON DELETE CASCADE,
	sealed     BLOB NOT NULL,                -- a sealed box for the account: the server can't read it
	version    INTEGER NOT NULL,             -- bumped by each save; If-Match compares it
	updated_at INTEGER NOT NULL
);
`

func (st *Store) Settings(userID int64) ([]byte, int64, error) {
	var sealed []byte
	var v int64
	err := st.db.QueryRow(`SELECT sealed, version FROM settings WHERE user_id = ?`, userID).Scan(&sealed, &v)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, 0, nil
	}
	return sealed, v, err
}

// PutSettings replaces the settings box if its version is still expect (0:
// none yet), and returns the new version, or ErrConflict and the current one.
func (st *Store) PutSettings(userID int64, expect int64, sealed []byte) (int64, error) {
	tx, err := st.db.Begin()
	if err != nil {
		return 0, err
	}
	defer tx.Rollback()
	var cur int64
	tx.QueryRow(`SELECT version FROM settings WHERE user_id = ?`, userID).Scan(&cur)
	if cur != expect {
		return cur, ErrConflict
	}
	if _, err := tx.Exec(`INSERT INTO settings (user_id, sealed, version, updated_at) VALUES (?, ?, ?, ?)
		ON CONFLICT (user_id) DO UPDATE SET sealed = excluded.sealed, version = excluded.version, updated_at = excluded.updated_at`,
		userID, sealed, cur+1, time.Now().Unix()); err != nil {
		return 0, err
	}
	return cur + 1, tx.Commit()
}

// settingsRow is the settings box as the "server's view" panel shows it.
func settingsRow(st *Store, userID int64) []map[string]any {
	sealed, v, _ := st.Settings(userID)
	if sealed == nil {
		return []map[string]any{}
	}
	return []map[string]any{{"sealed": sealed, "version": v}}
}

func (s *Server) settingsRoutes(mux *http.ServeMux) {
	mux.HandleFunc("GET /api/settings", s.authed(s.getSettings))
	mux.HandleFunc("PUT /api/settings", s.authed(s.putSettings))
}

func (s *Server) getSettings(w http.ResponseWriter, r *http.Request, u *User) {
	sealed, v, err := s.store.Settings(u.ID)
	if err != nil {
		fail(w, 500, err.Error())
		return
	}
	var out any
	if sealed != nil {
		out = b64(sealed)
	}
	writeJSON(w, 200, map[string]any{"sealed": out, "version": v})
}

// putSettings: the body is the sealed box itself. If-Match is the version the
// tab read (0 when there was none), so two tabs can't silently overwrite each
// other's settings.
func (s *Server) putSettings(w http.ResponseWriter, r *http.Request, u *User) {
	expect, err := strconv.ParseInt(strings.Trim(r.Header.Get("If-Match"), `"`), 10, 64)
	if err != nil {
		fail(w, 428, "If-Match: <version> required (0 for the first save)")
		return
	}
	body, err := io.ReadAll(io.LimitReader(r.Body, maxSettings+1))
	if err != nil || len(body) == 0 || len(body) > maxSettings {
		fail(w, 413, "settings must be a sealed box of at most 16 KB")
		return
	}
	// Like an item's label: a box for a suite the account has an active key for.
	if suite, err := writeSuite(u, body[0]); err != nil || len(body) < suite.MinBox() {
		fail(w, 400, "settings must be a sealed box for this account")
		return
	}
	v, err := s.store.PutSettings(u.ID, expect, body)
	if errors.Is(err, ErrConflict) {
		writeJSON(w, 409, map[string]any{"error": "settings changed in another tab", "version": v})
		return
	}
	if err != nil {
		fail(w, 500, err.Error())
		return
	}
	writeJSON(w, 200, map[string]any{"version": v})
}
