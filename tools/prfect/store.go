package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/json"
	"errors"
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
	account_suite INTEGER NOT NULL DEFAULT 2, -- box suite of the account key (seal.go boxSuites)
	account_pub   BLOB,                      -- suite 2: P-256 public key, uncompressed (65 bytes). Anyone may encrypt to it.
	wrapped_priv  BLOB,                      -- account private key (pkcs8), AES-GCM under the AMK: iv || ct
	recovery_slot BLOB,                      -- AMK wrapped (AES-KW) by a KEK derived from the recovery code
	recovery_auth BLOB,                      -- sha256 of an auth secret derived from the recovery code
	created_at    INTEGER NOT NULL
);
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
	pub         BLOB NOT NULL,               -- P-256 ECDSA public key (65 bytes); the private half stays on the device
	storage     TEXT NOT NULL,               -- "secure-enclave" or "file", as the device reported it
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
	return &Store{db}, nil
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
	creds        []webauthn.Credential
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
	return u, nil
}

func (s *Store) UserByID(id int64) (*User, error) {
	return s.scanUser(s.db.QueryRow(`SELECT `+userCols+` FROM users WHERE id = ?`, id))
}
func (s *Store) UserByHandle(h []byte) (*User, error) {
	return s.scanUser(s.db.QueryRow(`SELECT `+userCols+` FROM users WHERE handle = ?`, h))
}
func (s *Store) UserByName(name string) (*User, error) {
	return s.scanUser(s.db.QueryRow(`SELECT `+userCols+` FROM users WHERE name = ?`, name))
}

func (s *Store) CreateUser(u *User) error {
	res, err := s.db.Exec(`INSERT INTO users (handle, name, created_at) VALUES (?, ?, ?)`, u.Handle, u.Name, time.Now().Unix())
	if err != nil {
		return err
	}
	u.ID, err = res.LastInsertId()
	return err
}

// SetupAccount stores the account keypair and recovery slot exactly once.
func (s *Store) SetupAccount(userID int64, suite byte, pub, wrappedPriv, recoverySlot, recoveryAuth []byte) error {
	res, err := s.db.Exec(`UPDATE users SET account_suite = ?, account_pub = ?, wrapped_priv = ?, recovery_slot = ?, recovery_auth = ?
		WHERE id = ? AND account_pub IS NULL`, suite, pub, wrappedPriv, recoverySlot, recoveryAuth, userID)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return errors.New("account already set up")
	}
	return nil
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
	ID        int64  `json:"id"`
	Source    string `json:"source"`
	Size      int    `json:"size"`
	Label     b64    `json:"label,omitempty"` // sealed: only the vault holder can read the title
	Version   int64  `json:"version"`
	CreatedAt int64  `json:"createdAt"`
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
	rows, err := s.db.Query(`SELECT id, source, size, label, version, created_at FROM blobs WHERE user_id = ? ORDER BY id DESC`, userID)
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
		out = append(out, b)
	}
	return out, rows.Err()
}

var ErrConflict = errors.New("version conflict")

// ReplaceBlob points an item at a new object, if its version is still expect
// (-1: any). It returns the old object key (for the caller to delete) and the
// new version, or ErrConflict and the current version.
func (s *Store) ReplaceBlob(userID, id, expect int64, key string, size int64, label []byte) (string, int64, error) {
	tx, err := s.db.Begin()
	if err != nil {
		return "", 0, err
	}
	defer tx.Rollback()
	var oldKey string
	var version int64
	if err := tx.QueryRow(`SELECT object_key, version FROM blobs WHERE id = ? AND user_id = ?`, id, userID).Scan(&oldKey, &version); err != nil {
		return "", 0, ErrNotFound
	}
	if expect >= 0 && expect != version {
		return "", version, ErrConflict
	}
	if _, err := tx.Exec(`UPDATE blobs SET object_key = ?, size = ?, version = version + 1, label = coalesce(?, label) WHERE id = ?`,
		key, size, label, id); err != nil {
		return "", 0, err
	}
	return oldKey, version + 1, tx.Commit()
}

func (s *Store) BlobVersion(userID, id int64) (int64, error) {
	var v int64
	err := s.db.QueryRow(`SELECT version FROM blobs WHERE id = ? AND user_id = ?`, id, userID).Scan(&v)
	return v, err
}

func (s *Store) SetBlobLabel(userID, id int64, label []byte) error {
	res, err := s.db.Exec(`UPDATE blobs SET label = ? WHERE id = ? AND user_id = ?`, label, id, userID)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return ErrNotFound
	}
	return nil
}

// BlobKey returns the object key and size of one of the user's blobs.
func (s *Store) BlobKey(userID, id int64) (string, int64, error) {
	var key string
	var size int64
	err := s.db.QueryRow(`SELECT object_key, size FROM blobs WHERE id = ? AND user_id = ?`, id, userID).Scan(&key, &size)
	if errors.Is(err, sql.ErrNoRows) {
		return "", 0, ErrNotFound
	}
	return key, size, err
}

// DeleteBlob removes the row and returns its object key for the caller to delete.
func (s *Store) DeleteBlob(userID, id int64) (string, error) {
	var key string
	err := s.db.QueryRow(`DELETE FROM blobs WHERE id = ? AND user_id = ? RETURNING object_key`, id, userID).Scan(&key)
	if errors.Is(err, sql.ErrNoRows) {
		return "", ErrNotFound
	}
	return key, err
}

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
}

func (s *Store) Tokens(userID int64) ([]TokenRow, error) {
	rows, err := s.db.Query(`SELECT hex(substr(hash,1,6)), label, created_at FROM ingest_tokens WHERE user_id = ? ORDER BY created_at`, userID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []TokenRow{}
	for rows.Next() {
		var t TokenRow
		if err := rows.Scan(&t.ID, &t.Label, &t.CreatedAt); err != nil {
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
	tokens, _ := s.Tokens(userID)
	var sessions int
	s.db.QueryRow(`SELECT count(*) FROM sessions WHERE user_id = ? AND expires_at > ?`, userID, time.Now().Unix()).Scan(&sessions)
	var blobCount int
	s.db.QueryRow(`SELECT count(*) FROM blobs WHERE user_id = ?`, userID).Scan(&blobCount)
	return map[string]any{
		"user": map[string]any{"name": u.Name, "handle": u.Handle, "account_suite": u.AccountSuite, "account_pub": u.AccountPub,
			"wrapped_priv": u.WrappedPriv, "recovery_slot": u.RecoverySlot, "recovery_auth": u.RecoveryAuth},
		"credentials":   cs,
		"devices":       ds,
		"ingest_tokens": tokens,
		"blobs":         blobs,
		"blobCount":     blobCount,
		"sessions":      sessions,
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
