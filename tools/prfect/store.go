package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/json"
	"errors"
	"log"
	"regexp"
	"time"

	"github.com/go-webauthn/webauthn/webauthn"
	_ "modernc.org/sqlite"
)

// The server only ever stores public keys, wrapped (encrypted) keys, and
// ciphertext. Nothing in this schema can decrypt anything on its own.
const schema = `
CREATE TABLE IF NOT EXISTS users (
	id            INTEGER PRIMARY KEY,
	handle        BLOB NOT NULL UNIQUE,      -- WebAuthn user handle (random)
	name          TEXT NOT NULL UNIQUE,
	account_suite INTEGER NOT NULL DEFAULT 2, -- the account's default suite: writers seal with it unless told otherwise (seal.go boxSuites)
	account_pub   BLOB,                      -- DERIVED: mirror of the active account_keys row of account_suite, for older code paths.
	wrapped_priv  BLOB,                      --   Same mirror. Write them only through SetupAccount and AddAccountKey.
	recovery_slot BLOB,                      -- AMK wrapped (AES-KW) by a KEK derived from the recovery code
	recovery_auth BLOB,                      -- sha256 of an auth secret derived from the recovery code
	created_at    INTEGER NOT NULL
);
-- The keyring: every account key pair the account has had. Boxes carry no
-- key id, so a reader tries the box's suite's keys, active first and then
-- retired, newest first (seal.go). Retired rows are kept forever, to open
-- old boxes.
CREATE TABLE IF NOT EXISTS account_keys (
	user_id      INTEGER REFERENCES users(id) ON DELETE CASCADE,
	kid          INTEGER,                    -- 1, 2, 3… per user
	suite        INTEGER NOT NULL,           -- box suite of this key (seal.go boxSuites)
	pub          BLOB NOT NULL,              -- public key in the suite's format (suite 2: P-256, uncompressed, 65 bytes). Anyone may encrypt to it.
	wrapped_priv BLOB NOT NULL,              -- private key in the suite's format, AES-GCM under the AMK: iv || ct (crypto.js openAccount)
	created_at   INTEGER NOT NULL,
	retired_at   INTEGER,                    -- NULL: active. Retired keys only open old boxes; nothing new is sealed to them.
	PRIMARY KEY (user_id, kid)
);
-- At most one active key per (user, suite).
CREATE UNIQUE INDEX IF NOT EXISTS account_keys_active ON account_keys(user_id, suite) WHERE retired_at IS NULL;
CREATE TABLE IF NOT EXISTS credentials (
	id          BLOB PRIMARY KEY,            -- WebAuthn credential id
	user_id     INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
	label       TEXT NOT NULL,
	data        TEXT NOT NULL,               -- webauthn.Credential JSON (public key, flags, counters)
	slot        BLOB,                        -- AMK wrapped (AES-KW) by HKDF(PRF output)
	created_at  INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS blobs (
	id          INTEGER PRIMARY KEY,
	user_id     INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
	source      TEXT NOT NULL,               -- "web" or the ingest token's label
	object_key  TEXT NOT NULL UNIQUE,        -- where the sealed box lives in the BlobStore (random)
	size        INTEGER NOT NULL,
	label       BLOB,                        -- title etc. as its own small sealed box: renaming needn't touch the item
	version     INTEGER NOT NULL DEFAULT 1,  -- bumped by each replace (database saves); If-Match compares it
	created_at  INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS sessions (
	hash        BLOB PRIMARY KEY,            -- sha256(cookie value); the cookie itself is never stored
	user_id     INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
	expires_at  INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS devices (
	id          TEXT PRIMARY KEY,            -- the enrollment id
	user_id     INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
	label       TEXT NOT NULL,
	pub         BLOB NOT NULL,               -- ECDSA public key, uncompressed: P-256 (65 bytes, Secure Enclave) or P-384 (97, key files); the private half stays on the device
	storage     TEXT NOT NULL,               -- "secure-enclave", "secure-enclave-remote", "file" or "file-broker", as the device reported it
	info        TEXT NOT NULL,               -- what the device said about itself at enrollment (JSON)
	mac         BLOB NOT NULL,               -- HMAC by a key only the vault holder has: the server can't add devices
	created_at  INTEGER NOT NULL,
	last_seen   INTEGER,
	last_ip     TEXT
);
CREATE TABLE IF NOT EXISTS ingest_tokens (
	hash        BLOB PRIMARY KEY,            -- sha256(token)
	user_id     INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
	label       TEXT NOT NULL,
	created_at  INTEGER NOT NULL
);
`

type Store struct{ db *sql.DB }

func OpenStore(path string) (*Store, error) {
	db, err := sql.Open("sqlite", path+"?_pragma=foreign_keys(1)&_pragma=journal_mode(WAL)&_pragma=busy_timeout(5000)")
	if err != nil {
		return nil, err
	}
	db.SetMaxOpenConns(1)
	if err := migrateInlineBlobs(db); err != nil {
		return nil, err
	}
	if _, err := db.Exec(schema); err != nil {
		return nil, err
	}
	if err := addColumn(db, "users", "account_suite", "INTEGER NOT NULL DEFAULT 2"); err != nil {
		return nil, err
	}
	if err := addColumn(db, "blobs", "label", "BLOB"); err != nil {
		return nil, err
	}
	if err := addColumn(db, "blobs", "version", "INTEGER NOT NULL DEFAULT 1"); err != nil {
		return nil, err
	}
	if err := migrateKeyring(db); err != nil {
		return nil, err
	}
	if err := migrateRotation(db); err != nil { // rotation.go
		return nil, err
	}
	if err := migrateTeams(db); err != nil { // teams.go
		return nil, err
	}
	if err := migrateCacheShares(db); err != nil { // cacheshare.go
		return nil, err
	}
	usernameIndex(db)
	return &Store{db}, nil
}

// migrateKeyring gives every account set up before the keyring existed its
// one key as kid 1, dated when the account was made. Safe to rerun.
func migrateKeyring(db *sql.DB) error {
	_, err := db.Exec(`INSERT INTO account_keys (user_id, kid, suite, pub, wrapped_priv, created_at)
		SELECT id, 1, account_suite, account_pub, coalesce(wrapped_priv, X''), created_at FROM users
		WHERE account_pub IS NOT NULL AND NOT EXISTS (SELECT 1 FROM account_keys k WHERE k.user_id = users.id)`)
	return err
}

// addColumn brings databases made before a column existed up to date.
func addColumn(db *sql.DB, table, col, decl string) error {
	var n int
	db.QueryRow(`SELECT count(*) FROM pragma_table_info(?) WHERE name = ?`, table, col).Scan(&n)
	if n > 0 {
		return nil
	}
	_, err := db.Exec(`ALTER TABLE ` + table + ` ADD COLUMN ` + col + ` ` + decl)
	return err
}

// migrateInlineBlobs parks the first prototype's blobs table, which kept the
// bytes inline, as blobs_v1. MigrateV1Blobs then moves those bytes into the
// BlobStore once one is available.
func migrateInlineBlobs(db *sql.DB) error {
	var inline int
	db.QueryRow(`SELECT count(*) FROM pragma_table_info('blobs') WHERE name = 'data'`).Scan(&inline)
	if inline == 0 {
		return nil
	}
	_, err := db.Exec(`ALTER TABLE blobs RENAME TO blobs_v1`)
	return err
}

// MigrateV1Blobs copies each inline blob into the BlobStore (bytes unchanged:
// still the v1 box format, which the browser can still open) and drops the
// old table when it's empty. Safe to rerun: a crash mid-way at worst leaves an
// orphaned object.
func (s *Store) MigrateV1Blobs(ctx context.Context, blobs BlobStore) (int, error) {
	var exists int
	s.db.QueryRow(`SELECT count(*) FROM sqlite_master WHERE type = 'table' AND name = 'blobs_v1'`).Scan(&exists)
	if exists == 0 {
		return 0, nil
	}
	moved := 0
	for {
		var id, uid, created int64
		var source string
		var data []byte
		err := s.db.QueryRow(`SELECT id, user_id, source, data, created_at FROM blobs_v1 LIMIT 1`).
			Scan(&id, &uid, &source, &data, &created)
		if errors.Is(err, sql.ErrNoRows) {
			break
		}
		if err != nil {
			return moved, err
		}
		key := newObjectKey()
		if err := blobs.Put(ctx, key, bytes.NewReader(data), int64(len(data))); err != nil {
			return moved, err
		}
		tx, err := s.db.Begin()
		if err != nil {
			return moved, err
		}
		// Keep the id when it's free, so links and the UI's numbering survive.
		_, err = tx.Exec(`INSERT INTO blobs (id, user_id, source, object_key, size, created_at)
			VALUES ((SELECT CASE WHEN EXISTS (SELECT 1 FROM blobs WHERE id = ?1) THEN NULL ELSE ?1 END), ?, ?, ?, ?, ?)`,
			id, uid, source, key, len(data), created)
		if err == nil {
			_, err = tx.Exec(`DELETE FROM blobs_v1 WHERE id = ?`, id)
		}
		if err == nil {
			err = tx.Commit()
		} else {
			tx.Rollback()
		}
		if err != nil {
			return moved, err
		}
		moved++
	}
	_, err := s.db.Exec(`DROP TABLE blobs_v1`)
	return moved, err
}

type User struct {
	ID           int64
	Handle       []byte
	Name         string
	AccountSuite byte
	AccountPub   []byte
	WrappedPriv  []byte
	RecoverySlot []byte
	RecoveryAuth []byte
	CreatedAt    int64
	Keys         []AccountKey // the keyring, in the order to try them (AccountKeys)
	creds        []webauthn.Credential
}

// AccountKey is one row of the keyring, as the API returns it.
type AccountKey struct {
	KID         int64  `json:"kid"`
	Suite       byte   `json:"suite"`
	Pub         b64    `json:"pub"`
	WrappedPriv b64    `json:"wrappedPriv"`
	Created     int64  `json:"created"`
	Retired     *int64 `json:"retired"` // nil: active
}

// SealKey is the key other accounts seal envelopes (shares, team keys) to:
// the active post-quantum key if the account has one, else the default.
func (u *User) SealKey() (byte, []byte) {
	if k := u.ActiveKey(pqSuite); k != nil {
		return k.Suite, k.Pub
	}
	return u.AccountSuite, u.AccountPub
}

// sealKeySQL selects a user's SealKey (suite, then pub) for the users row u.
const sealKeySQL = `coalesce((SELECT k.suite FROM account_keys k WHERE k.user_id = u.id AND k.suite = 3 AND k.retired_at IS NULL), u.account_suite),
	coalesce((SELECT k.pub FROM account_keys k WHERE k.user_id = u.id AND k.suite = 3 AND k.retired_at IS NULL), u.account_pub)`

// ActiveKey is the account's active key for a suite, or nil.
func (u *User) ActiveKey(suite byte) *AccountKey {
	for i, k := range u.Keys {
		if k.Suite == suite && k.Retired == nil {
			return &u.Keys[i]
		}
	}
	return nil
}

func (u *User) WebAuthnID() []byte                         { return u.Handle }
func (u *User) WebAuthnName() string                       { return u.Name }
func (u *User) WebAuthnDisplayName() string                { return u.Name }
func (u *User) WebAuthnCredentials() []webauthn.Credential { return u.creds }

var ErrNotFound = errors.New("not found")

const userCols = `id, handle, name, account_suite, account_pub, wrapped_priv, recovery_slot, recovery_auth, created_at`

func (s *Store) scanUser(row *sql.Row) (*User, error) {
	u := &User{}
	err := row.Scan(&u.ID, &u.Handle, &u.Name, &u.AccountSuite, &u.AccountPub, &u.WrappedPriv, &u.RecoverySlot, &u.RecoveryAuth, &u.CreatedAt)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrNotFound
	}
	if err != nil {
		return nil, err
	}
	creds, err := s.Credentials(u.ID)
	if err != nil {
		return nil, err
	}
	for _, c := range creds {
		u.creds = append(u.creds, c.Cred)
	}
	if u.Keys, err = s.AccountKeys(u.ID); err != nil {
		return nil, err
	}
	return u, nil
}

func (s *Store) UserByID(id int64) (*User, error) {
	return s.scanUser(s.db.QueryRow(`SELECT `+userCols+` FROM users WHERE id = ?`, id))
}
func (s *Store) UserByHandle(h []byte) (*User, error) {
	return s.scanUser(s.db.QueryRow(`SELECT `+userCols+` FROM users WHERE handle = ?`, h))
}

// UserByName ignores case: "Bob" and "bob" are the same account
// (usernameIndex keeps them unique that way).
func (s *Store) UserByName(name string) (*User, error) {
	return s.scanUser(s.db.QueryRow(`SELECT `+userCols+` FROM users WHERE name = ? COLLATE NOCASE`, name))
}

// validUsername: what a new account may be called. Plain ASCII, so nobody
// can register a lookalike ("bоb" with a Cyrillic о) of a name you share with.
// It allows . @ + so an email address works as a name too.
var validUsername = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._@+-]{1,63}$`)

// usernameIndex makes names unique regardless of case. A database that
// already holds two names differing only in case keeps working without it:
// registration checks case-insensitively anyway (registerBegin).
func usernameIndex(db *sql.DB) {
	if _, err := db.Exec(`CREATE UNIQUE INDEX IF NOT EXISTS users_name_nocase ON users(name COLLATE NOCASE)`); err != nil {
		log.Printf("usernames: no case-insensitive unique index (%v); check for names that differ only in case", err)
	}
}

func (s *Store) CreateUser(u *User) error {
	res, err := s.db.Exec(`INSERT INTO users (handle, name, created_at) VALUES (?, ?, ?)`, u.Handle, u.Name, time.Now().Unix())
	if err != nil {
		return err
	}
	u.ID, err = res.LastInsertId()
	return err
}

// SetupAccount stores the account keypair (keyring kid 1, and the default
// suite with its mirror) and the recovery slot, exactly once.
func (s *Store) SetupAccount(userID int64, suite byte, pub, wrappedPriv, recoverySlot, recoveryAuth []byte) error {
	tx, err := s.db.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	res, err := tx.Exec(`UPDATE users SET account_suite = ?, account_pub = ?, wrapped_priv = ?, recovery_slot = ?, recovery_auth = ?
		WHERE id = ? AND account_pub IS NULL`, suite, pub, wrappedPriv, recoverySlot, recoveryAuth, userID)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return errors.New("account already set up")
	}
	if _, err := tx.Exec(`INSERT INTO account_keys (user_id, kid, suite, pub, wrapped_priv, created_at) VALUES (?, 1, ?, ?, ?, ?)`,
		userID, suite, pub, wrappedPriv, time.Now().Unix()); err != nil {
		return err
	}
	return tx.Commit()
}

// AccountKeys returns the keyring in the order a reader tries keys: active
// first, then retired, newest (highest kid) first within each.
func (s *Store) AccountKeys(userID int64) ([]AccountKey, error) {
	rows, err := s.db.Query(`SELECT kid, suite, pub, wrapped_priv, created_at, retired_at FROM account_keys
		WHERE user_id = ? ORDER BY retired_at IS NOT NULL, kid DESC`, userID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []AccountKey{}
	for rows.Next() {
		var k AccountKey
		var pub, wp []byte
		var retired sql.NullInt64
		if err := rows.Scan(&k.KID, &k.Suite, &pub, &wp, &k.Created, &retired); err != nil {
			return nil, err
		}
		k.Pub, k.WrappedPriv = pub, wp
		if retired.Valid {
			k.Retired = &retired.Int64
		}
		out = append(out, k)
	}
	return out, rows.Err()
}

// AddAccountKey adds a key to the keyring as the next kid, in one
// transaction: it retires the suite's active key, if any, and when
// makeDefault is set or the suite already is the default, it makes the suite
// the default and points the users mirror at the new key. The caller checks
// the suite and the public key.
func (s *Store) AddAccountKey(userID int64, suite byte, pub, wrappedPriv []byte, makeDefault bool) (int64, error) {
	tx, err := s.db.Begin()
	if err != nil {
		return 0, err
	}
	defer tx.Rollback()
	kid, err := addAccountKeyTx(tx, userID, suite, pub, wrappedPriv, makeDefault)
	if err != nil {
		return 0, err
	}
	return kid, tx.Commit()
}

// addAccountKeyTx is AddAccountKey inside a transaction the caller commits
// (RotateAccountKey adds the rotation statement in the same one).
func addAccountKeyTx(tx *sql.Tx, userID int64, suite byte, pub, wrappedPriv []byte, makeDefault bool) (int64, error) {
	var current byte
	var hasKey bool
	if err := tx.QueryRow(`SELECT account_suite, account_pub IS NOT NULL FROM users WHERE id = ?`, userID).Scan(&current, &hasKey); err != nil {
		return 0, ErrNotFound
	}
	if !hasKey {
		return 0, errors.New("account has no key yet")
	}
	now := time.Now().Unix()
	if _, err := tx.Exec(`UPDATE account_keys SET retired_at = ? WHERE user_id = ? AND suite = ? AND retired_at IS NULL`, now, userID, suite); err != nil {
		return 0, err
	}
	var kid int64
	if err := tx.QueryRow(`SELECT coalesce(max(kid), 0) + 1 FROM account_keys WHERE user_id = ?`, userID).Scan(&kid); err != nil {
		return 0, err
	}
	if _, err := tx.Exec(`INSERT INTO account_keys (user_id, kid, suite, pub, wrapped_priv, created_at) VALUES (?, ?, ?, ?, ?, ?)`,
		userID, kid, suite, pub, wrappedPriv, now); err != nil {
		return 0, err
	}
	if makeDefault || suite == current {
		if _, err := tx.Exec(`UPDATE users SET account_suite = ?, account_pub = ?, wrapped_priv = ? WHERE id = ?`,
			suite, pub, wrappedPriv, userID); err != nil {
			return 0, err
		}
	}
	return kid, nil
}

func (s *Store) SetRecovery(userID int64, slot, auth []byte) error {
	_, err := s.db.Exec(`UPDATE users SET recovery_slot = ?, recovery_auth = ? WHERE id = ?`, slot, auth, userID)
	return err
}

type CredRow struct {
	ID        []byte
	UserID    int64
	Label     string
	Cred      webauthn.Credential
	Slot      []byte
	CreatedAt int64
}

func (s *Store) Credentials(userID int64) ([]CredRow, error) {
	rows, err := s.db.Query(`SELECT id, user_id, label, data, slot, created_at FROM credentials WHERE user_id = ? ORDER BY created_at`, userID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []CredRow
	for rows.Next() {
		var c CredRow
		var data string
		if err := rows.Scan(&c.ID, &c.UserID, &c.Label, &data, &c.Slot, &c.CreatedAt); err != nil {
			return nil, err
		}
		if err := json.Unmarshal([]byte(data), &c.Cred); err != nil {
			return nil, err
		}
		out = append(out, c)
	}
	return out, rows.Err()
}

func (s *Store) Credential(id []byte) (*CredRow, error) {
	var c CredRow
	var data string
	err := s.db.QueryRow(`SELECT id, user_id, label, data, slot, created_at FROM credentials WHERE id = ?`, id).
		Scan(&c.ID, &c.UserID, &c.Label, &data, &c.Slot, &c.CreatedAt)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrNotFound
	}
	if err != nil {
		return nil, err
	}
	return &c, json.Unmarshal([]byte(data), &c.Cred)
}

func (s *Store) AddCredential(userID int64, label string, cred *webauthn.Credential) error {
	data, _ := json.Marshal(cred)
	_, err := s.db.Exec(`INSERT INTO credentials (id, user_id, label, data, created_at) VALUES (?, ?, ?, ?, ?)`,
		cred.ID, userID, label, string(data), time.Now().Unix())
	return err
}

func (s *Store) UpdateCredential(cred *webauthn.Credential) error {
	data, _ := json.Marshal(cred)
	_, err := s.db.Exec(`UPDATE credentials SET data = ? WHERE id = ?`, string(data), cred.ID)
	return err
}

func (s *Store) SetSlot(userID int64, credID, slot []byte) error {
	res, err := s.db.Exec(`UPDATE credentials SET slot = ? WHERE id = ? AND user_id = ?`, slot, credID, userID)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return ErrNotFound
	}
	return nil
}

func (s *Store) DeleteCredential(userID int64, credID []byte) error {
	_, err := s.db.Exec(`DELETE FROM credentials WHERE id = ? AND user_id = ?`, credID, userID)
	return err
}

type BlobRow struct {
	ID          int64  `json:"id"`
	Source      string `json:"source"`
	Size        int    `json:"size"`
	Label       b64    `json:"label,omitempty"` // sealed: only the vault holder can read the title
	Version     int64  `json:"version"`
	CreatedAt   int64  `json:"createdAt"`
	Shares      int    `json:"shares,omitempty"`      // how many accounts it's shared with (teams.go)
	StaleShares int    `json:"staleShares,omitempty"` // of those, envelopes the owner's tab must re-seal
}

func (s *Store) AddBlob(userID int64, source, key string, size int64, label []byte) (int64, error) {
	res, err := s.db.Exec(`INSERT INTO blobs (user_id, source, object_key, size, label, created_at) VALUES (?, ?, ?, ?, ?, ?)`,
		userID, source, key, size, label, time.Now().Unix())
	if err != nil {
		return 0, err
	}
	return res.LastInsertId()
}

func (s *Store) Blobs(userID int64) ([]BlobRow, error) {
	counts, err := s.shareCounts(userID)
	if err != nil {
		return nil, err
	}
	// Personal items only: team items are listed per team (teams.go).
	rows, err := s.db.Query(`SELECT id, source, size, label, version, created_at FROM blobs WHERE user_id = ? AND team_id IS NULL ORDER BY id DESC`, userID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []BlobRow{}
	for rows.Next() {
		var b BlobRow
		var label []byte
		if err := rows.Scan(&b.ID, &b.Source, &b.Size, &label, &b.Version, &b.CreatedAt); err != nil {
			return nil, err
		}
		b.Label = label
		b.Shares, b.StaleShares = counts[b.ID][0], counts[b.ID][1]
		out = append(out, b)
	}
	return out, rows.Err()
}

var ErrConflict = errors.New("version conflict")

// The functions that read, replace, relabel or delete one item by id are in
// teams.go (ItemKey, ReplaceItem, …): an item may belong to a team or be
// shared, so callers check BlobAccess first instead of scoping by owner.

func tokenHash(tok string) []byte { h := sha256.Sum256([]byte(tok)); return h[:] }

func (s *Store) AddToken(userID int64, label, tok string) error {
	_, err := s.db.Exec(`INSERT INTO ingest_tokens (hash, user_id, label, created_at) VALUES (?, ?, ?, ?)`, tokenHash(tok), userID, label, time.Now().Unix())
	return err
}

func (s *Store) TokenUser(tok string) (int64, string, error) {
	var uid int64
	var label string
	err := s.db.QueryRow(`SELECT user_id, label FROM ingest_tokens WHERE hash = ?`, tokenHash(tok)).Scan(&uid, &label)
	if errors.Is(err, sql.ErrNoRows) {
		return 0, "", ErrNotFound
	}
	return uid, label, err
}

type TokenRow struct {
	ID        string `json:"id"`
	Label     string `json:"label"`
	CreatedAt int64  `json:"createdAt"`
	ExpiresAt int64  `json:"expiresAt,omitempty"` // 0: never (rotation.go)
	LastUsed  int64  `json:"lastUsed,omitempty"`
}

func (s *Store) Tokens(userID int64) ([]TokenRow, error) {
	rows, err := s.db.Query(`SELECT hex(substr(hash,1,6)), label, created_at, coalesce(expires_at, 0), coalesce(last_used, 0) FROM ingest_tokens WHERE user_id = ? ORDER BY created_at`, userID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []TokenRow{}
	for rows.Next() {
		var t TokenRow
		if err := rows.Scan(&t.ID, &t.Label, &t.CreatedAt, &t.ExpiresAt, &t.LastUsed); err != nil {
			return nil, err
		}
		out = append(out, t)
	}
	return out, rows.Err()
}

func (s *Store) DeleteToken(userID int64, id string) error {
	_, err := s.db.Exec(`DELETE FROM ingest_tokens WHERE user_id = ? AND hex(substr(hash,1,6)) = ?`, userID, id)
	return err
}

// RawRows returns everything the server holds for a user, for the "server's view" panel.
func (s *Store) RawRows(userID int64) (map[string]any, error) {
	u, err := s.UserByID(userID)
	if err != nil {
		return nil, err
	}
	creds, _ := s.Credentials(userID)
	cs := []map[string]any{}
	for _, c := range creds {
		cs = append(cs, map[string]any{"id": c.ID, "label": c.Label, "publicKey": c.Cred.PublicKey, "slot": c.Slot,
			"backupEligible": c.Cred.Flags.BackupEligible, "backedUp": c.Cred.Flags.BackupState})
	}
	blobs := []map[string]any{}
	rows, err := s.db.Query(`SELECT id, source, object_key, size FROM blobs WHERE user_id = ? ORDER BY id DESC LIMIT 5`, userID)
	if err == nil {
		defer rows.Close()
		for rows.Next() {
			var id, n int64
			var src, key string
			_ = rows.Scan(&id, &src, &key, &n)
			blobs = append(blobs, map[string]any{"id": id, "source": src, "object_key": key, "bytes": n})
		}
	}
	devs, _ := s.Devices(userID)
	ds := []map[string]any{}
	for _, d := range devs {
		ds = append(ds, map[string]any{"id": d.ID, "label": d.Label, "pub": []byte(d.Pub), "storage": d.Storage, "mac": []byte(d.MAC), "last_ip": d.LastIP})
	}
	keys := []map[string]any{}
	for _, k := range u.Keys {
		keys = append(keys, map[string]any{"kid": k.KID, "suite": k.Suite, "pub": k.Pub, "wrapped_priv": k.WrappedPriv,
			"created_at": k.Created, "retired_at": k.Retired})
	}
	tokens, _ := s.Tokens(userID)
	shares, teams, envs := []map[string]any{}, []map[string]any{}, []map[string]any{} // teams.go
	if rows, err := s.db.Query(`SELECT sh.blob_id, u.name, sh.sealed, sh.stale FROM shares sh JOIN blobs b ON b.id = sh.blob_id
		JOIN users u ON u.id = sh.user_id WHERE b.user_id = ? AND b.team_id IS NULL ORDER BY sh.blob_id DESC LIMIT 5`, userID); err == nil {
		for rows.Next() {
			var id int64
			var name string
			var sealed []byte
			var stale bool
			rows.Scan(&id, &name, &sealed, &stale)
			shares = append(shares, map[string]any{"blob_id": id, "recipient": name, "sealed": sealed, "stale": stale})
		}
		rows.Close()
	}
	if rows, err := s.db.Query(`SELECT t.name, m.role, (SELECT count(*) FROM team_members x WHERE x.team_id = t.id) FROM teams t
		JOIN team_members m ON m.team_id = t.id WHERE m.user_id = ? ORDER BY t.id`, userID); err == nil {
		for rows.Next() {
			var name, role string
			var n int
			rows.Scan(&name, &role, &n)
			teams = append(teams, map[string]any{"name": name, "role": role, "members": n})
		}
		rows.Close()
	}
	if rows, err := s.db.Query(`SELECT t.name, e.kid, e.sealed FROM team_envelopes e JOIN teams t ON t.id = e.team_id
		WHERE e.user_id = ? ORDER BY t.id, e.kid`, userID); err == nil {
		for rows.Next() {
			var name string
			var kid int64
			var sealed []byte
			rows.Scan(&name, &kid, &sealed)
			envs = append(envs, map[string]any{"team": name, "kid": kid, "sealed": sealed})
		}
		rows.Close()
	}
	var sessions int
	s.db.QueryRow(`SELECT count(*) FROM sessions WHERE user_id = ? AND expires_at > ?`, userID, time.Now().Unix()).Scan(&sessions)
	var blobCount int
	s.db.QueryRow(`SELECT count(*) FROM blobs WHERE user_id = ?`, userID).Scan(&blobCount)
	return map[string]any{
		"user": map[string]any{"name": u.Name, "handle": u.Handle, "account_suite": u.AccountSuite, "account_pub": u.AccountPub,
			"wrapped_priv": u.WrappedPriv, "recovery_slot": u.RecoverySlot, "recovery_auth": u.RecoveryAuth},
		"account_keys":   keys,
		"credentials":    cs,
		"devices":        ds,
		"ingest_tokens":  tokens,
		"blobs":          blobs,
		"blobCount":      blobCount,
		"settings":       settingsRow(s, userID), // settings.go: sealed, so only its size means anything
		"shares":         shares,
		"teams":          teams,
		"team_envelopes": envs,
		"sessions":       sessions,
	}, nil
}

// ---- browser sessions ----

const sessionTTL = 30 * 24 * time.Hour

func (s *Store) AddSession(sid string, userID int64) error {
	_, err := s.db.Exec(`INSERT INTO sessions (hash, user_id, expires_at) VALUES (?, ?, ?)`,
		tokenHash(sid), userID, time.Now().Add(sessionTTL).Unix())
	return err
}

func (s *Store) SessionUser(sid string) (int64, bool) {
	var uid int64
	err := s.db.QueryRow(`SELECT user_id FROM sessions WHERE hash = ? AND expires_at > ?`, tokenHash(sid), time.Now().Unix()).Scan(&uid)
	return uid, err == nil
}

func (s *Store) DeleteSession(sid string) {
	s.db.Exec(`DELETE FROM sessions WHERE hash = ? OR expires_at < ?`, tokenHash(sid), time.Now().Unix())
}

// ---- trusted devices ----

type DeviceInfo struct {
	Host string `json:"host,omitempty"`
	User string `json:"user,omitempty"`
	OS   string `json:"os,omitempty"`
	Arch string `json:"arch,omitempty"`
}

type Device struct {
	ID        string     `json:"id"`
	UserID    int64      `json:"-"`
	Label     string     `json:"label"`
	Pub       b64        `json:"pub"`
	Storage   string     `json:"storage"`
	Info      DeviceInfo `json:"info"`
	MAC       b64        `json:"mac"`
	CreatedAt int64      `json:"createdAt"`
	LastSeen  int64      `json:"lastSeen,omitempty"`
	LastIP    string     `json:"lastIP,omitempty"`
}

const deviceCols = `id, user_id, label, pub, storage, info, mac, created_at, coalesce(last_seen, 0), coalesce(last_ip, '')`

func scanDevice(sc interface{ Scan(...any) error }) (*Device, error) {
	d := &Device{}
	var info string
	var pub, mac []byte
	if err := sc.Scan(&d.ID, &d.UserID, &d.Label, &pub, &d.Storage, &info, &mac, &d.CreatedAt, &d.LastSeen, &d.LastIP); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return nil, ErrNotFound
		}
		return nil, err
	}
	d.Pub, d.MAC = pub, mac
	json.Unmarshal([]byte(info), &d.Info)
	return d, nil
}

func (s *Store) AddDevice(d *Device) error {
	info, _ := json.Marshal(d.Info)
	d.CreatedAt = time.Now().Unix()
	_, err := s.db.Exec(`INSERT INTO devices (id, user_id, label, pub, storage, info, mac, created_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?)`,
		d.ID, d.UserID, d.Label, []byte(d.Pub), d.Storage, string(info), []byte(d.MAC), d.CreatedAt)
	return err
}

func (s *Store) DeviceByID(id string) (*Device, error) {
	return scanDevice(s.db.QueryRow(`SELECT `+deviceCols+` FROM devices WHERE id = ?`, id))
}

func (s *Store) Devices(userID int64) ([]*Device, error) {
	rows, err := s.db.Query(`SELECT `+deviceCols+` FROM devices WHERE user_id = ? ORDER BY created_at`, userID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []*Device{}
	for rows.Next() {
		d, err := scanDevice(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, d)
	}
	return out, rows.Err()
}

func (s *Store) TouchDevice(id, ip string) {
	s.db.Exec(`UPDATE devices SET last_seen = ?, last_ip = ? WHERE id = ?`, time.Now().Unix(), ip, id)
}

func (s *Store) DeleteDevice(userID int64, id string) error {
	res, err := s.db.Exec(`DELETE FROM devices WHERE user_id = ? AND id = ?`, userID, id)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return ErrNotFound
	}
	return nil
}
