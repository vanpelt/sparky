package main

import (
	"crypto/hmac"
	"crypto/sha256"
	"database/sql"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"net/http"
	"strconv"
	"strings"
	"time"
)

// Rotation: the server side (docs/ROTATION.md has the policy and the threat
// reasoning). Three things rotate here:
//
//   - The PRF salt. Each passkey slot records the salt version it was wrapped
//     under (credentials.salt_version). While any slot is on another version,
//     sign-in asks for both salts in one ceremony (PRF first = current,
//     second = the other), and the tab re-wraps that slot under the current one.
//   - The account key pair. A new key is added to the keyring as usual
//     (POST /api/account/keys). When it becomes the default, the tab also
//     sends a rotation statement "old key → new key", MAC'd once per follower:
//     every trusted device and upload token that pinned the old key. The MAC
//     key is the follower's hand-off key, HMAC(device-MAC key, "prfect/v1/follow"
//     || follower), which only the vault holder can compute and which the
//     server never sees (a device gets it over the pairing channel, a token
//     carries it after a dot). The CLI follows a chain of statements it can
//     verify, so a rotation needs no re-login, and the server can't forge one.
//   - Upload tokens: an optional expiry, and a last-used time.

// ---- PRF salt versions ----

// prfSalts are the PRF inputs, by version. Salts aren't secret: they
// domain-separate this app's PRF output. A version only needs retiring if a
// PRF output under it ever leaked.
var prfSalts = map[int][]byte{
	1: saltFor("prfect/v1/prf-salt"),
	2: saltFor("prfect/v2/prf-salt"),
}

// prfSaltVersion is the version new slots are wrapped under (serve
// --prf-salt-version picks another, to test upgrades or to roll one back).
var prfSaltVersion = 2

func saltFor(label string) []byte { h := sha256.Sum256([]byte(label)); return h[:] }

// otherSaltVersion is the newest version that isn't the current one: what a
// ceremony evaluates as PRF "second" so an older slot can be upgraded.
func otherSaltVersion() int {
	best := 0
	for v := range prfSalts {
		if v != prfSaltVersion && v > best {
			best = v
		}
	}
	return best
}

// loginPRF is the PRF input for a sign-in: always the current salt, plus the
// other one when a slot that might answer was wrapped under it.
func (s *Server) loginPRF(credentialID []byte, u *User) (vals struct{ first, second []byte }) {
	vals.first = prfSalts[prfSaltVersion]
	other := otherSaltVersion()
	if other == 0 {
		return
	}
	var stale bool
	switch {
	case len(credentialID) > 0:
		stale = s.store.CredentialSaltVersion(credentialID) != prfSaltVersion
	case u != nil:
		for _, c := range u.creds {
			if s.store.CredentialSaltVersion(c.ID) != prfSaltVersion {
				stale = true
			}
		}
	default: // discoverable: any passkey may answer
		stale = s.store.AnyStaleSalt(prfSaltVersion)
	}
	if stale {
		vals.second = prfSalts[other]
	}
	return
}

func (st *Store) CredentialSaltVersion(id []byte) int {
	v := 1
	st.db.QueryRow(`SELECT salt_version FROM credentials WHERE id = ?`, id).Scan(&v)
	return v
}

func (st *Store) AnyStaleSalt(current int) bool {
	var n int
	st.db.QueryRow(`SELECT count(*) FROM (SELECT 1 FROM credentials WHERE salt_version != ? AND slot IS NOT NULL LIMIT 1)`, current).Scan(&n)
	return n > 0
}

// SetSlotVersion records which PRF salt a slot is wrapped under.
func (st *Store) SetSlotVersion(userID int64, credID []byte, version int) error {
	_, err := st.db.Exec(`UPDATE credentials SET salt_version = ? WHERE id = ? AND user_id = ?`, version, credID, userID)
	return err
}

// slotSaltVersion checks the salt version a client says it wrapped a slot
// under (0: the current one, from clients that don't say).
func slotSaltVersion(v int) (int, error) {
	if v == 0 {
		return prfSaltVersion, nil
	}
	if _, ok := prfSalts[v]; !ok {
		return 0, fmt.Errorf("unknown PRF salt version %d", v)
	}
	return v, nil
}

// ---- schema ----

const rotationSchema = `
-- One row per change of the default account key, with the statement the
-- vault holder MAC'd: "old key → new key at <at>". See rotation.go.
CREATE TABLE IF NOT EXISTS key_rotations (
	user_id   INTEGER REFERENCES users(id) ON DELETE CASCADE,
	kid       INTEGER,                       -- the key this rotation made the default
	old_suite INTEGER NOT NULL,
	old_pub   BLOB NOT NULL,                 -- the default key before
	new_suite INTEGER NOT NULL,
	new_pub   BLOB NOT NULL,
	at        INTEGER NOT NULL,              -- the tab's clock; the MACs cover it
	PRIMARY KEY (user_id, kid)
);
-- The statement's MAC for each follower (a trusted device or an upload token
-- that pinned the old key), under that follower's hand-off key. The server
-- can't compute one, so it can't forge a rotation.
CREATE TABLE IF NOT EXISTS rotation_macs (
	user_id  INTEGER,
	kid      INTEGER,
	follower TEXT,                           -- "device:<id>" or "token:<id>"
	mac      BLOB NOT NULL,
	PRIMARY KEY (user_id, kid, follower),
	FOREIGN KEY (user_id, kid) REFERENCES key_rotations(user_id, kid) ON DELETE CASCADE
);
`

func migrateRotation(db *sql.DB) error {
	if _, err := db.Exec(rotationSchema + settingsSchema); err != nil {
		return err
	}
	for _, c := range [][3]string{
		{"credentials", "salt_version", "INTEGER NOT NULL DEFAULT 1"}, // slots from before versions were recorded used v1
		{"ingest_tokens", "expires_at", "INTEGER"},                    // NULL: never
		{"ingest_tokens", "last_used", "INTEGER"},
	} {
		if err := addColumn(db, c[0], c[1], c[2]); err != nil {
			return err
		}
	}
	return nil
}

// ---- rotation statements ----

// rotationMessage is what a rotation MAC covers. Must match crypto.js
// rotationStatement.
func rotationMessage(oldSuite byte, oldPub []byte, newSuite byte, newPub []byte, at int64) []byte {
	m := []byte("prfect/v1/rotation\x00")
	m = append(m, oldSuite)
	m = binary.BigEndian.AppendUint16(m, uint16(len(oldPub)))
	m = append(m, oldPub...)
	m = append(m, newSuite)
	m = binary.BigEndian.AppendUint16(m, uint16(len(newPub)))
	m = append(m, newPub...)
	return binary.BigEndian.AppendUint64(m, uint64(at))
}

func rotationMAC(followKey []byte, oldSuite byte, oldPub []byte, newSuite byte, newPub []byte, at int64) []byte {
	h := hmac.New(sha256.New, followKey)
	h.Write(rotationMessage(oldSuite, oldPub, newSuite, newPub, at))
	return h.Sum(nil)
}

// Rotation is one statement, as the API returns it to a follower.
type Rotation struct {
	KID      int64 `json:"kid"`
	OldSuite byte  `json:"oldSuite"`
	OldPub   b64   `json:"oldPub"`
	NewSuite byte  `json:"newSuite"`
	NewPub   b64   `json:"newPub"`
	At       int64 `json:"at"`
	MAC      b64   `json:"mac,omitempty"`
	Signed   int   `json:"followers,omitempty"` // how many followers got a MAC (the vault's view)
}

// rotationReq is the optional "rotation" of POST /api/account/keys.
type rotationReq struct {
	OldPub b64            `json:"oldPub"` // must be the default key being replaced
	At     int64          `json:"at"`
	MACs   map[string]b64 `json:"macs"` // follower -> MAC
}

// AddRotation stores a statement and its MACs for the key kid just made the
// default. Followers that aren't this account's devices or tokens are dropped.
func (st *Store) addRotation(tx *sql.Tx, userID, kid int64, oldSuite byte, oldPub []byte, newSuite byte, newPub []byte, rot *rotationReq) error {
	if _, err := tx.Exec(`INSERT INTO key_rotations (user_id, kid, old_suite, old_pub, new_suite, new_pub, at) VALUES (?, ?, ?, ?, ?, ?, ?)`,
		userID, kid, oldSuite, oldPub, newSuite, newPub, rot.At); err != nil {
		return err
	}
	known := map[string]bool{}
	if rows, err := tx.Query(`SELECT 'device:' || id FROM devices WHERE user_id = ? UNION ALL
		SELECT 'token:' || hex(substr(hash,1,6)) FROM ingest_tokens WHERE user_id = ?`, userID, userID); err == nil {
		for rows.Next() {
			var f string
			rows.Scan(&f)
			known[f] = true
		}
		rows.Close()
	}
	for f, mac := range rot.MACs {
		if !known[f] || len(mac) != sha256.Size {
			continue
		}
		if _, err := tx.Exec(`INSERT INTO rotation_macs (user_id, kid, follower, mac) VALUES (?, ?, ?, ?)`, userID, kid, f, []byte(mac)); err != nil {
			return err
		}
	}
	return nil
}

// RotateAccountKey is AddAccountKey plus its rotation statement, in one
// transaction: a follower never sees the new key without the statement that
// lets it follow. The statement is from the key the new one replaces: the
// default, when the new key becomes (or is in the suite of) the default, and
// otherwise the active key of its own suite (the post-quantum key, while the
// identity is P-256).
func (st *Store) RotateAccountKey(userID int64, suite byte, pub, wrappedPriv []byte, makeDefault bool, rot *rotationReq) (int64, error) {
	tx, err := st.db.Begin()
	if err != nil {
		return 0, err
	}
	defer tx.Rollback()
	var oldSuite byte
	var oldPub []byte
	if err := tx.QueryRow(`SELECT account_suite, account_pub FROM users WHERE id = ?`, userID).Scan(&oldSuite, &oldPub); err != nil {
		return 0, ErrNotFound
	}
	if oldPub == nil {
		return 0, errors.New("account has no key yet")
	}
	if makeDefault && suite != oldSuite {
		// The statement would be from the default key: an active key of this
		// suite, which followers may have pinned, would retire without one.
		var n int
		tx.QueryRow(`SELECT count(*) FROM account_keys WHERE user_id = ? AND suite = ? AND retired_at IS NULL`, userID, suite).Scan(&n)
		if n > 0 {
			return 0, fmt.Errorf("rotate the active suite-%d key first (a rotation statement covers one key)", suite)
		}
	}
	if !makeDefault && suite != oldSuite {
		oldSuite, oldPub = suite, nil
		if err := tx.QueryRow(`SELECT pub FROM account_keys WHERE user_id = ? AND suite = ? AND retired_at IS NULL`, userID, suite).Scan(&oldPub); err != nil {
			return 0, fmt.Errorf("the account has no suite-%d key to rotate", suite)
		}
	}
	if !hmac.Equal(oldPub, rot.OldPub) {
		return 0, errors.New("the account key changed since this tab loaded it: reload and try again")
	}
	kid, err := addAccountKeyTx(tx, userID, suite, pub, wrappedPriv, makeDefault)
	if err != nil {
		return 0, err
	}
	if err := st.addRotation(tx, userID, kid, oldSuite, oldPub, suite, pub, rot); err != nil {
		return 0, err
	}
	return kid, tx.Commit()
}

// Rotations lists the statements in order. With follower set, only those
// with a MAC for it, MAC included; without, every one, with a count of MACs.
func (st *Store) Rotations(userID int64, follower string) ([]Rotation, error) {
	q := `SELECT r.kid, r.old_suite, r.old_pub, r.new_suite, r.new_pub, r.at, m.mac, 0 FROM key_rotations r
		JOIN rotation_macs m ON m.user_id = r.user_id AND m.kid = r.kid AND m.follower = ?2
		WHERE r.user_id = ?1 ORDER BY r.kid`
	if follower == "" {
		q = `SELECT r.kid, r.old_suite, r.old_pub, r.new_suite, r.new_pub, r.at, NULL,
			(SELECT count(*) FROM rotation_macs m WHERE m.user_id = r.user_id AND m.kid = r.kid) FROM key_rotations r
			WHERE r.user_id = ?1 AND ?2 = '' ORDER BY r.kid`
	}
	rows, err := st.db.Query(q, userID, follower)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []Rotation{}
	for rows.Next() {
		var r Rotation
		var op, np, mac []byte
		if err := rows.Scan(&r.KID, &r.OldSuite, &op, &r.NewSuite, &np, &r.At, &mac, &r.Signed); err != nil {
			return nil, err
		}
		r.OldPub, r.NewPub, r.MAC = op, np, mac
		out = append(out, r)
	}
	return out, rows.Err()
}

// DeleteRetiredKey removes a retired key from the keyring for good. Only the
// tab can know no box still needs it (it opens them); the server only refuses
// to delete an active key.
func (st *Store) DeleteRetiredKey(userID, kid int64) error {
	res, err := st.db.Exec(`DELETE FROM account_keys WHERE user_id = ? AND kid = ? AND retired_at IS NOT NULL`, userID, kid)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return ErrNotFound
	}
	return nil
}

// ---- upload tokens: expiry and last use ----

var ErrExpired = errors.New("token expired")

// tokenDefaultDays is a new token's lifetime unless the tab picks another
// (0, "never", stays available for cron jobs that must not lapse).
const tokenDefaultDays = 365

func tokenID(tok string) string { return strings.ToUpper(hex.EncodeToString(tokenHash(tok)[:6])) }

// AddTokenTTL is AddToken with an expiry (0: never).
func (st *Store) AddTokenTTL(userID int64, label, tok string, ttl time.Duration) error {
	var exp any
	if ttl > 0 {
		exp = time.Now().Add(ttl).Unix()
	}
	_, err := st.db.Exec(`INSERT INTO ingest_tokens (hash, user_id, label, created_at, expires_at) VALUES (?, ?, ?, ?, ?)`,
		tokenHash(tok), userID, label, time.Now().Unix(), exp)
	return err
}

// tokenUse checks a token's expiry and records that it was used, at most once
// an hour (each write is a database change, and the backup copies those).
func (st *Store) tokenUse(tok string) (expires int64, err error) {
	var exp, last sql.NullInt64
	if err := st.db.QueryRow(`SELECT expires_at, last_used FROM ingest_tokens WHERE hash = ?`, tokenHash(tok)).Scan(&exp, &last); err != nil {
		return 0, ErrNotFound
	}
	now := time.Now().Unix()
	if exp.Valid && exp.Int64 <= now {
		return exp.Int64, ErrExpired
	}
	if !last.Valid || now-last.Int64 >= 3600 {
		st.db.Exec(`UPDATE ingest_tokens SET last_used = ? WHERE hash = ?`, now, tokenHash(tok))
	}
	return exp.Int64, nil
}

// ---- HTTP ----

func (s *Server) rotationRoutes(mux *http.ServeMux) {
	mux.HandleFunc("GET /api/account/rotations", s.listRotations)
	mux.HandleFunc("DELETE /api/account/keys/{kid}", s.authed(s.deleteAccountKey))
}

// follower is who is asking, as rotation MACs name it: a trusted device, an
// upload token, or "" for the vault's own session.
func (s *Server) follower(r *http.Request) (int64, string, error) {
	if t, ok := s.deviceToken(r); ok {
		return t.userID, "device:" + t.deviceID, nil
	}
	if tok, ok := strings.CutPrefix(r.Header.Get("Authorization"), "Bearer "); ok {
		if err := checkTokenShape(tok); err != nil {
			return 0, "", err
		}
		uid, _, err := s.store.TokenUser(tok)
		if err != nil {
			return 0, "", errors.New("bad token")
		}
		if _, err := s.store.tokenUse(tok); err != nil {
			return 0, "", err
		}
		return uid, "token:" + tokenID(tok), nil
	}
	if uid, ok := s.sessionUser(r); ok {
		return uid, "", nil
	}
	return 0, "", errors.New("not signed in")
}

// checkTokenShape refuses a token sent with its hand-off secret (the part
// after the dot is for the CLI only): an older CLI does that.
func checkTokenShape(tok string) error {
	if strings.Contains(tok, ".") {
		return errors.New("send only the part of the token before the dot; this prfect is too old for this token, so run `prfect upgrade`")
	}
	return nil
}

// listRotations gives a follower the statements it can verify, and the key
// it should end up at.
func (s *Server) listRotations(w http.ResponseWriter, r *http.Request) {
	uid, follower, err := s.follower(r)
	if err != nil {
		fail(w, 401, err.Error())
		return
	}
	u, err := s.store.UserByID(uid)
	if err != nil || u.AccountPub == nil {
		fail(w, 409, "account has no key yet")
		return
	}
	rots, err := s.store.Rotations(uid, follower)
	if err != nil {
		fail(w, 500, err.Error())
		return
	}
	writeJSON(w, 200, map[string]any{"follower": follower, "suite": u.AccountSuite, "publicKey": b64(u.AccountPub), "rotations": rots})
}

func (s *Server) deleteAccountKey(w http.ResponseWriter, r *http.Request, u *User) {
	kid, _ := strconv.ParseInt(r.PathValue("kid"), 10, 64)
	if err := s.store.DeleteRetiredKey(u.ID, kid); err != nil {
		fail(w, 404, "no such retired key (the active key can't be deleted)")
		return
	}
	writeJSON(w, 200, map[string]bool{"ok": true})
}
