package main

import (
	"database/sql"
	"errors"
	"fmt"
	"log"
	"net/http"
	"strconv"
	"strings"
	"time"
)

// Team vaults and shared items: the server side (docs/SHARING.md has the
// design and what each party can and can't do).
//
// Team vaults. A team has its own keyring (team_keys): key pairs exactly like
// an account's, one active per suite, retired ones kept to open older items.
// The server holds only the public keys. Each private key reaches each member
// as an envelope (team_envelopes): a sealed box to that member's account key,
// made by an admin's tab. Team items are ordinary sealed boxes (blobs with a
// team_id), sealed to the team's active key, so every member's tab opens them
// with the team ring it unseals from its envelopes. Removing a member rotates
// the team key: the admin's tab makes a new key pair, seals it to the members
// who stay, and MACs "old → new" with the old key's hand-off secret, which is
// inside every member's envelope and never reaches the server. Members follow
// only a rotation that MAC checks out, so the server can't slip in a team key
// of its own.
//
// Shared items. The owner of an item can give another account read access:
// the owner's tab seals that box's HPKE shared secret (and its label's) to the
// recipient's account key, the secret `prfect download` already uses. The
// secret opens that one box and nothing else, so nothing is re-encrypted. When
// the item changes (a save, a rename, a re-seal) its secret changes, the share
// is marked stale, and the owner's tab seals a fresh one.
//
// Everything the server checks here is who may fetch or write which row. It
// can't check what's inside an envelope: the tabs do that.

const teamsSchema = `
CREATE TABLE IF NOT EXISTS teams (
	id             INTEGER PRIMARY KEY,
	uid            TEXT NOT NULL UNIQUE,          -- random, chosen by the creator's tab: envelopes and rotation statements name it
	name           TEXT NOT NULL,                 -- plaintext: the server sees team names (and who's in them)
	created_by     INTEGER REFERENCES users(id) ON DELETE SET NULL,
	needs_rotation INTEGER NOT NULL DEFAULT 0,    -- someone left: an admin's tab rotates the team key at its next unlock
	created_at     INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS team_members (
	team_id    INTEGER NOT NULL REFERENCES teams(id) ON DELETE CASCADE,
	user_id    INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
	role       TEXT NOT NULL,                     -- "admin": manages members; "member": reads and adds items
	added_by   INTEGER,
	created_at INTEGER NOT NULL,
	PRIMARY KEY (team_id, user_id)
);
-- The team's keyring, like account_keys but with no wrapped private key: the
-- private halves exist only inside envelopes.
CREATE TABLE IF NOT EXISTS team_keys (
	team_id      INTEGER NOT NULL REFERENCES teams(id) ON DELETE CASCADE,
	kid          INTEGER NOT NULL,
	suite        INTEGER NOT NULL,
	pub          BLOB NOT NULL,
	created_at   INTEGER NOT NULL,
	retired_at   INTEGER,
	rotation_mac BLOB,                            -- "previous key → this one", MAC'd with the previous key's hand-off secret (members check it)
	rotation_at  INTEGER,
	PRIMARY KEY (team_id, kid)
);
CREATE UNIQUE INDEX IF NOT EXISTS team_keys_active ON team_keys(team_id, suite) WHERE retired_at IS NULL;
-- One per (team key, member): that key's private half and hand-off secret,
-- sealed by an admin's tab to the member's account key.
CREATE TABLE IF NOT EXISTS team_envelopes (
	team_id INTEGER NOT NULL,
	kid     INTEGER NOT NULL,
	user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
	sealed  BLOB NOT NULL,
	PRIMARY KEY (team_id, kid, user_id),
	FOREIGN KEY (team_id, kid) REFERENCES team_keys(team_id, kid) ON DELETE CASCADE
);
-- Items shared with another account: the box's HPKE secrets, sealed to them.
CREATE TABLE IF NOT EXISTS shares (
	blob_id    INTEGER NOT NULL REFERENCES blobs(id) ON DELETE CASCADE,
	user_id    INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE, -- the recipient
	sealed     BLOB NOT NULL,
	stale      INTEGER NOT NULL DEFAULT 0,        -- the item changed since it was sealed: its owner's tab re-seals it
	created_at INTEGER NOT NULL,
	PRIMARY KEY (blob_id, user_id)
);
`

func migrateTeams(db *sql.DB) error {
	if _, err := db.Exec(teamsSchema); err != nil {
		return err
	}
	if err := addColumn(db, "blobs", "team_id", "INTEGER REFERENCES teams(id)"); err != nil { // NULL: a personal item
		return err
	}
	_, err := db.Exec(`CREATE INDEX IF NOT EXISTS blobs_team ON blobs(team_id) WHERE team_id IS NOT NULL`)
	return err
}

// ---- who may do what with an item ----

type Role string

const (
	RoleOwner  Role = "owner"  // a personal item's owner
	RoleAdmin  Role = "admin"  // a team item, to a team admin
	RoleMember Role = "member" // a team item, to a team member
	RoleShared Role = "shared" // a personal item someone shared with this user: read only
)

// Access is what a user may do with one item.
type Access struct {
	Role     Role
	Uploader int64 // blobs.user_id: the owner, or for a team item who added it
	TeamID   int64 // 0: a personal item
}

func (a Access) canWrite() bool {
	return a.Role == RoleOwner || a.Role == RoleAdmin || a.Role == RoleMember
}

// canDelete: an owner deletes their item; in a team, an admin or whoever added it.
func (a Access) canDelete(userID int64) bool {
	return a.Role == RoleOwner || a.Role == RoleAdmin || (a.Role == RoleMember && a.Uploader == userID)
}

// BlobAccess says what userID may do with item id, or ErrNotFound if nothing
// (the same answer as for an item that doesn't exist).
func (s *Store) BlobAccess(userID, id int64) (Access, error) {
	var a Access
	var team sql.NullInt64
	if err := s.db.QueryRow(`SELECT user_id, team_id FROM blobs WHERE id = ?`, id).Scan(&a.Uploader, &team); err != nil {
		return a, ErrNotFound
	}
	if team.Valid {
		a.TeamID = team.Int64
		role, err := s.TeamRole(team.Int64, userID)
		if err != nil {
			return a, ErrNotFound
		}
		a.Role = role
		return a, nil
	}
	if a.Uploader == userID {
		a.Role = RoleOwner
		return a, nil
	}
	var n int
	s.db.QueryRow(`SELECT count(*) FROM shares WHERE blob_id = ? AND user_id = ?`, id, userID).Scan(&n)
	if n == 0 {
		return a, ErrNotFound
	}
	a.Role = RoleShared
	return a, nil
}

// The item functions below act on an item by id alone: callers check
// BlobAccess first.

func (s *Store) ItemKey(id int64) (string, int64, error) {
	var key string
	var size int64
	err := s.db.QueryRow(`SELECT object_key, size FROM blobs WHERE id = ?`, id).Scan(&key, &size)
	if errors.Is(err, sql.ErrNoRows) {
		return "", 0, ErrNotFound
	}
	return key, size, err
}

func (s *Store) ItemVersion(id int64) (int64, error) {
	var v int64
	err := s.db.QueryRow(`SELECT version FROM blobs WHERE id = ?`, id).Scan(&v)
	return v, err
}

// ReplaceItem is ReplaceBlob for an item the caller may write. Shares of it
// go stale: their secrets opened the old box.
func (s *Store) ReplaceItem(id, expect int64, key string, size int64, label []byte) (string, int64, error) {
	tx, err := s.db.Begin()
	if err != nil {
		return "", 0, err
	}
	defer tx.Rollback()
	var oldKey string
	var version int64
	if err := tx.QueryRow(`SELECT object_key, version FROM blobs WHERE id = ?`, id).Scan(&oldKey, &version); err != nil {
		return "", 0, ErrNotFound
	}
	if expect >= 0 && expect != version {
		return "", version, ErrConflict
	}
	if _, err := tx.Exec(`UPDATE blobs SET object_key = ?, size = ?, version = version + 1, label = coalesce(?, label) WHERE id = ?`,
		key, size, label, id); err != nil {
		return "", 0, err
	}
	if _, err := tx.Exec(`UPDATE shares SET stale = 1 WHERE blob_id = ?`, id); err != nil {
		return "", 0, err
	}
	return oldKey, version + 1, tx.Commit()
}

// SetItemLabel replaces an item's sealed label. Shares go stale: they carry
// the label's secret too.
func (s *Store) SetItemLabel(id int64, label []byte) error {
	res, err := s.db.Exec(`UPDATE blobs SET label = ? WHERE id = ?`, label, id)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return ErrNotFound
	}
	_, err = s.db.Exec(`UPDATE shares SET stale = 1 WHERE blob_id = ?`, id)
	return err
}

func (s *Store) DeleteItem(id int64) (string, error) {
	var key string
	err := s.db.QueryRow(`DELETE FROM blobs WHERE id = ? RETURNING object_key`, id).Scan(&key)
	if errors.Is(err, sql.ErrNoRows) {
		return "", ErrNotFound
	}
	return key, err
}

// ---- teams ----

type TeamMember struct {
	ID        int64  `json:"id"`
	Name      string `json:"name"`
	Role      Role   `json:"role"`
	Suite     byte   `json:"suite"`     // their account's SealKey: post-quantum if they have one
	PublicKey b64    `json:"publicKey"` // and its key: what an admin seals envelopes to (after checking the pin)
	AddedAt   int64  `json:"addedAt"`
}

type TeamKey struct {
	KID      int64  `json:"kid"`
	Suite    byte   `json:"suite"`
	Pub      b64    `json:"pub"`
	Created  int64  `json:"created"`
	Retired  *int64 `json:"retired"`
	Rotation *struct {
		MAC b64   `json:"mac"`
		At  int64 `json:"at"`
	} `json:"rotation,omitempty"` // how the previous key vouched for this one (nil for kid 1)
	Envelope b64 `json:"envelope,omitempty"` // this key, sealed to the caller's account (absent: not given to them)
}

type Team struct {
	ID            int64        `json:"id"`
	UID           string       `json:"uid"`
	Name          string       `json:"name"`
	Role          Role         `json:"role"` // the caller's
	NeedsRotation bool         `json:"needsRotation"`
	CreatedAt     int64        `json:"createdAt"`
	Members       []TeamMember `json:"members"`
	Keys          []TeamKey    `json:"keys"` // active first, then retired, newest first
}

func (s *Store) TeamRole(teamID, userID int64) (Role, error) {
	var role string
	err := s.db.QueryRow(`SELECT role FROM team_members WHERE team_id = ? AND user_id = ?`, teamID, userID).Scan(&role)
	if errors.Is(err, sql.ErrNoRows) {
		return "", ErrNotFound
	}
	return Role(role), err
}

// TeamKeys is a team's keyring in keyring order, with the envelopes meant for
// userID (0: none).
func (s *Store) TeamKeys(teamID, userID int64) ([]TeamKey, error) {
	rows, err := s.db.Query(`SELECT k.kid, k.suite, k.pub, k.created_at, k.retired_at, k.rotation_mac, k.rotation_at, e.sealed
		FROM team_keys k LEFT JOIN team_envelopes e ON e.team_id = k.team_id AND e.kid = k.kid AND e.user_id = ?
		WHERE k.team_id = ? ORDER BY k.retired_at IS NOT NULL, k.kid DESC`, userID, teamID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []TeamKey{}
	for rows.Next() {
		var k TeamKey
		var pub, mac, env []byte
		var retired, at sql.NullInt64
		if err := rows.Scan(&k.KID, &k.Suite, &pub, &k.Created, &retired, &mac, &at, &env); err != nil {
			return nil, err
		}
		k.Pub, k.Envelope = pub, env
		if retired.Valid {
			k.Retired = &retired.Int64
		}
		if mac != nil {
			k.Rotation = &struct {
				MAC b64   `json:"mac"`
				At  int64 `json:"at"`
			}{mac, at.Int64}
		}
		out = append(out, k)
	}
	return out, rows.Err()
}

// TeamSuites are the suites a team has an active key for: what its items may be sealed with.
func (s *Store) TeamSuites(teamID int64) []byte {
	rows, err := s.db.Query(`SELECT suite FROM team_keys WHERE team_id = ? AND retired_at IS NULL ORDER BY suite`, teamID)
	if err != nil {
		return nil
	}
	defer rows.Close()
	var out []byte
	for rows.Next() {
		var b byte
		rows.Scan(&b)
		out = append(out, b)
	}
	return out
}

func (s *Store) teamMembers(teamID int64) ([]TeamMember, error) {
	rows, err := s.db.Query(`SELECT u.id, u.name, m.role, `+sealKeySQL+`, m.created_at
		FROM team_members m JOIN users u ON u.id = m.user_id WHERE m.team_id = ? ORDER BY m.created_at, u.id`, teamID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []TeamMember{}
	for rows.Next() {
		var m TeamMember
		var pub []byte
		var role string
		if err := rows.Scan(&m.ID, &m.Name, &role, &m.Suite, &pub, &m.AddedAt); err != nil {
			return nil, err
		}
		m.Role, m.PublicKey = Role(role), pub
		out = append(out, m)
	}
	return out, rows.Err()
}

// Teams lists the teams userID belongs to, with what their tab needs: the
// members and their keys, and the team keyring with this user's envelopes.
func (s *Store) Teams(userID int64) ([]Team, error) {
	rows, err := s.db.Query(`SELECT t.id, t.uid, t.name, m.role, t.needs_rotation, t.created_at
		FROM teams t JOIN team_members m ON m.team_id = t.id WHERE m.user_id = ? ORDER BY t.created_at, t.id`, userID)
	if err != nil {
		return nil, err
	}
	var out []Team
	for rows.Next() {
		var t Team
		var role string
		if err := rows.Scan(&t.ID, &t.UID, &t.Name, &role, &t.NeedsRotation, &t.CreatedAt); err != nil {
			rows.Close()
			return nil, err
		}
		t.Role = Role(role)
		out = append(out, t)
	}
	rows.Close()
	for i := range out {
		var err error
		if out[i].Members, err = s.teamMembers(out[i].ID); err != nil {
			return nil, err
		}
		if out[i].Keys, err = s.TeamKeys(out[i].ID, userID); err != nil {
			return nil, err
		}
	}
	if out == nil {
		out = []Team{}
	}
	return out, nil
}

// CreateTeam makes a team with its first key (kid 1), the creator as its
// admin, and the creator's envelope for that key, in one transaction.
func (s *Store) CreateTeam(userID int64, uid, name string, suite byte, pub, envelope []byte) (int64, error) {
	tx, err := s.db.Begin()
	if err != nil {
		return 0, err
	}
	defer tx.Rollback()
	now := time.Now().Unix()
	res, err := tx.Exec(`INSERT INTO teams (uid, name, created_by, created_at) VALUES (?, ?, ?, ?)`, uid, name, userID, now)
	if err != nil {
		return 0, errors.New("a team with that uid exists")
	}
	id, _ := res.LastInsertId()
	if _, err := tx.Exec(`INSERT INTO team_members (team_id, user_id, role, added_by, created_at) VALUES (?, ?, 'admin', ?, ?)`, id, userID, userID, now); err != nil {
		return 0, err
	}
	if _, err := tx.Exec(`INSERT INTO team_keys (team_id, kid, suite, pub, created_at) VALUES (?, 1, ?, ?, ?)`, id, suite, pub, now); err != nil {
		return 0, err
	}
	if _, err := tx.Exec(`INSERT INTO team_envelopes (team_id, kid, user_id, sealed) VALUES (?, 1, ?, ?)`, id, userID, envelope); err != nil {
		return 0, err
	}
	return id, tx.Commit()
}

// teamKIDs are every kid a team has: a new member needs an envelope for each,
// so items sealed before they joined open too.
func teamKIDs(q interface {
	Query(string, ...any) (*sql.Rows, error)
}, teamID int64) (map[int64]bool, error) {
	rows, err := q.Query(`SELECT kid FROM team_keys WHERE team_id = ?`, teamID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := map[int64]bool{}
	for rows.Next() {
		var k int64
		rows.Scan(&k)
		out[k] = true
	}
	return out, rows.Err()
}

// AddTeamMember adds a member with an envelope for every team key.
func (s *Store) AddTeamMember(teamID, userID, by int64, role Role, envelopes map[int64][]byte) error {
	tx, err := s.db.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	kids, err := teamKIDs(tx, teamID)
	if err != nil {
		return err
	}
	if len(envelopes) != len(kids) {
		return fmt.Errorf("need an envelope for each of the team's %d keys, got %d", len(kids), len(envelopes))
	}
	if _, err := tx.Exec(`INSERT INTO team_members (team_id, user_id, role, added_by, created_at) VALUES (?, ?, ?, ?, ?)`,
		teamID, userID, string(role), by, time.Now().Unix()); err != nil {
		return errors.New("already a member")
	}
	for kid, env := range envelopes {
		if !kids[kid] {
			return fmt.Errorf("the team has no key %d", kid)
		}
		if _, err := tx.Exec(`INSERT INTO team_envelopes (team_id, kid, user_id, sealed) VALUES (?, ?, ?, ?)`, teamID, kid, userID, env); err != nil {
			return err
		}
	}
	return tx.Commit()
}

func (s *Store) SetTeamRole(teamID, userID int64, role Role) error {
	tx, err := s.db.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	res, err := tx.Exec(`UPDATE team_members SET role = ? WHERE team_id = ? AND user_id = ?`, string(role), teamID, userID)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return ErrNotFound
	}
	if err := checkHasAdmin(tx, teamID); err != nil {
		return err
	}
	return tx.Commit()
}

func checkHasAdmin(tx *sql.Tx, teamID int64) error {
	var admins, members int
	tx.QueryRow(`SELECT count(*) FILTER (WHERE role = 'admin'), count(*) FROM team_members WHERE team_id = ?`, teamID).Scan(&admins, &members)
	if members > 0 && admins == 0 {
		return errors.New("a team needs at least one admin: make someone else admin first")
	}
	return nil
}

// LeaveTeam removes a member and their envelopes. They may still hold the
// team keys they had, so the team is marked for rotation; an admin's tab does
// it. The last member deletes the team instead.
func (s *Store) LeaveTeam(teamID, userID int64) error {
	tx, err := s.db.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	var members int
	tx.QueryRow(`SELECT count(*) FROM team_members WHERE team_id = ?`, teamID).Scan(&members)
	if members <= 1 {
		return errors.New("you're the last member: delete the team instead")
	}
	if err := removeMemberTx(tx, teamID, userID); err != nil {
		return err
	}
	if err := checkHasAdmin(tx, teamID); err != nil {
		return err
	}
	if _, err := tx.Exec(`UPDATE teams SET needs_rotation = 1 WHERE id = ?`, teamID); err != nil {
		return err
	}
	return tx.Commit()
}

func removeMemberTx(tx *sql.Tx, teamID, userID int64) error {
	res, err := tx.Exec(`DELETE FROM team_members WHERE team_id = ? AND user_id = ?`, teamID, userID)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return ErrNotFound
	}
	_, err = tx.Exec(`DELETE FROM team_envelopes WHERE team_id = ? AND user_id = ?`, teamID, userID)
	return err
}

// TeamRotation is a new team key: its public half, the statement MAC that
// ties it to the key it replaces, and an envelope for every member who stays.
type TeamRotation struct {
	KID       int64         `json:"kid"` // the new key's number: the statement and envelopes name it, so it must be the next one
	Suite     byte          `json:"suite"`
	Pub       b64           `json:"pub"`
	At        int64         `json:"at"`
	MAC       b64           `json:"mac"`
	Envelopes map[int64]b64 `json:"envelopes"` // by user id: exactly the members after Remove
	Remove    []int64       `json:"remove"`    // members leaving with this rotation
	OldPub    b64           `json:"oldPub"`    // the key it replaces: must still be the active key of OldSuite
	OldSuite  byte          `json:"oldSuite"`  // its suite, if not Suite: moving the team to post-quantum
}

// RotateTeamKey removes members, adds the new key as the next kid, retires
// the suite's active key, stores the new key's envelopes, and clears
// needs_rotation, all in one transaction. The envelopes must cover exactly the
// members who stay, so nobody is silently left without the new key.
func (s *Store) RotateTeamKey(teamID int64, rot TeamRotation) (int64, error) {
	tx, err := s.db.Begin()
	if err != nil {
		return 0, err
	}
	defer tx.Rollback()
	for _, uid := range rot.Remove {
		if err := removeMemberTx(tx, teamID, uid); err != nil {
			return 0, fmt.Errorf("member %d: %w", uid, err)
		}
	}
	if err := checkHasAdmin(tx, teamID); err != nil {
		return 0, err
	}
	rows, err := tx.Query(`SELECT user_id FROM team_members WHERE team_id = ?`, teamID)
	if err != nil {
		return 0, err
	}
	stay := map[int64]bool{}
	for rows.Next() {
		var uid int64
		rows.Scan(&uid)
		stay[uid] = true
	}
	rows.Close()
	if len(stay) != len(rot.Envelopes) {
		return 0, fmt.Errorf("need an envelope for each of the %d remaining members, got %d", len(stay), len(rot.Envelopes))
	}
	for uid := range rot.Envelopes {
		if !stay[uid] {
			return 0, fmt.Errorf("user %d isn't a member", uid)
		}
	}
	oldSuite := rot.OldSuite
	if oldSuite == 0 {
		oldSuite = rot.Suite
	}
	if oldSuite != rot.Suite && !(oldSuite == defaultSuite && rot.Suite == pqSuite) {
		return 0, errors.New("a team key only moves from P-256 to post-quantum, never back")
	}
	var active []byte
	if err := tx.QueryRow(`SELECT pub FROM team_keys WHERE team_id = ? AND suite = ? AND retired_at IS NULL`, teamID, oldSuite).Scan(&active); err != nil {
		return 0, fmt.Errorf("the team has no active suite %d key", oldSuite)
	}
	if string(active) != string(rot.OldPub) {
		return 0, errors.New("the team key changed meanwhile: reload and try again")
	}
	now := time.Now().Unix()
	if _, err := tx.Exec(`UPDATE team_keys SET retired_at = ? WHERE team_id = ? AND suite IN (?, ?) AND retired_at IS NULL`, now, teamID, oldSuite, rot.Suite); err != nil {
		return 0, err
	}
	var kid int64
	tx.QueryRow(`SELECT coalesce(max(kid), 0) + 1 FROM team_keys WHERE team_id = ?`, teamID).Scan(&kid)
	if rot.KID != kid {
		return 0, fmt.Errorf("the next team key is %d, not %d: reload and try again", kid, rot.KID)
	}
	if _, err := tx.Exec(`INSERT INTO team_keys (team_id, kid, suite, pub, created_at, rotation_mac, rotation_at) VALUES (?, ?, ?, ?, ?, ?, ?)`,
		teamID, kid, rot.Suite, []byte(rot.Pub), now, []byte(rot.MAC), rot.At); err != nil {
		return 0, err
	}
	for uid, env := range rot.Envelopes {
		if _, err := tx.Exec(`INSERT INTO team_envelopes (team_id, kid, user_id, sealed) VALUES (?, ?, ?, ?)`, teamID, kid, uid, []byte(env)); err != nil {
			return 0, err
		}
	}
	if _, err := tx.Exec(`UPDATE teams SET needs_rotation = 0 WHERE id = ?`, teamID); err != nil {
		return 0, err
	}
	return kid, tx.Commit()
}

// DeleteTeam removes a team and its items' rows, returning their object keys
// for the caller to delete.
func (s *Store) DeleteTeam(teamID int64) ([]string, error) {
	tx, err := s.db.Begin()
	if err != nil {
		return nil, err
	}
	defer tx.Rollback()
	rows, err := tx.Query(`DELETE FROM blobs WHERE team_id = ? RETURNING object_key`, teamID)
	if err != nil {
		return nil, err
	}
	var keys []string
	for rows.Next() {
		var k string
		rows.Scan(&k)
		keys = append(keys, k)
	}
	rows.Close()
	if _, err := tx.Exec(`DELETE FROM teams WHERE id = ?`, teamID); err != nil {
		return nil, err
	}
	return keys, tx.Commit()
}

// TeamBlob is a team item as the list shows it.
type TeamBlob struct {
	BlobRow
	By string `json:"by"` // who added it
}

func (s *Store) TeamBlobs(teamID int64) ([]TeamBlob, error) {
	rows, err := s.db.Query(`SELECT b.id, b.source, b.size, b.label, b.version, b.created_at, coalesce(u.name, '?')
		FROM blobs b LEFT JOIN users u ON u.id = b.user_id WHERE b.team_id = ? ORDER BY b.id DESC`, teamID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []TeamBlob{}
	for rows.Next() {
		var b TeamBlob
		var label []byte
		if err := rows.Scan(&b.ID, &b.Source, &b.Size, &label, &b.Version, &b.CreatedAt, &b.By); err != nil {
			return nil, err
		}
		b.Label = label
		out = append(out, b)
	}
	return out, rows.Err()
}

func (s *Store) AddTeamBlob(teamID, userID int64, source, key string, size int64, label []byte) (int64, error) {
	res, err := s.db.Exec(`INSERT INTO blobs (user_id, team_id, source, object_key, size, label, created_at) VALUES (?, ?, ?, ?, ?, ?, ?)`,
		userID, teamID, source, key, size, label, time.Now().Unix())
	if err != nil {
		return 0, err
	}
	return res.LastInsertId()
}

// ---- shares ----

// Share is an item shared with the caller, as their list shows it.
type Share struct {
	BlobRow
	Owner  string `json:"owner"`
	Sealed b64    `json:"sealed"` // the envelope: open it with your keyring
	Stale  bool   `json:"stale"`  // the item changed; its owner's tab hasn't re-sealed the envelope yet
}

func (s *Store) SharedWith(userID int64) ([]Share, error) {
	rows, err := s.db.Query(`SELECT b.id, b.source, b.size, b.label, b.version, b.created_at, u.name, sh.sealed, sh.stale
		FROM shares sh JOIN blobs b ON b.id = sh.blob_id JOIN users u ON u.id = b.user_id
		WHERE sh.user_id = ? AND b.team_id IS NULL ORDER BY sh.created_at DESC`, userID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []Share{}
	for rows.Next() {
		var sh Share
		var label, sealed []byte
		if err := rows.Scan(&sh.ID, &sh.Source, &sh.Size, &label, &sh.Version, &sh.CreatedAt, &sh.Owner, &sealed, &sh.Stale); err != nil {
			return nil, err
		}
		sh.Label, sh.Sealed = label, sealed
		out = append(out, sh)
	}
	return out, rows.Err()
}

// ShareRow is one recipient of an item, as its owner sees it.
type ShareRow struct {
	UserID    int64  `json:"userId"`
	Name      string `json:"name"`
	Suite     byte   `json:"suite"`     // the recipient's SealKey, to re-seal a stale envelope to
	PublicKey b64    `json:"publicKey"` // (after checking the owner's pin for them)
	Stale     bool   `json:"stale"`
	CreatedAt int64  `json:"createdAt"`
}

func (s *Store) ItemShares(blobID int64) ([]ShareRow, error) {
	rows, err := s.db.Query(`SELECT u.id, u.name, `+sealKeySQL+`, sh.stale, sh.created_at
		FROM shares sh JOIN users u ON u.id = sh.user_id WHERE sh.blob_id = ? ORDER BY sh.created_at`, blobID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []ShareRow{}
	for rows.Next() {
		var r ShareRow
		var pub []byte
		if err := rows.Scan(&r.UserID, &r.Name, &r.Suite, &pub, &r.Stale, &r.CreatedAt); err != nil {
			return nil, err
		}
		r.PublicKey = pub
		out = append(out, r)
	}
	return out, rows.Err()
}

// PutShare adds or refreshes a recipient's envelope for one item.
func (s *Store) PutShare(blobID, userID int64, sealed []byte) error {
	_, err := s.db.Exec(`INSERT INTO shares (blob_id, user_id, sealed, created_at) VALUES (?, ?, ?, ?)
		ON CONFLICT (blob_id, user_id) DO UPDATE SET sealed = excluded.sealed, stale = 0`, blobID, userID, sealed, time.Now().Unix())
	return err
}

func (s *Store) DeleteShare(blobID, userID int64) error {
	res, err := s.db.Exec(`DELETE FROM shares WHERE blob_id = ? AND user_id = ?`, blobID, userID)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return ErrNotFound
	}
	return nil
}

// shareCounts: for the owner's list, how many people each item is shared
// with, and how many of those envelopes are stale.
func (s *Store) shareCounts(userID int64) (map[int64][2]int, error) {
	rows, err := s.db.Query(`SELECT sh.blob_id, count(*), sum(sh.stale) FROM shares sh JOIN blobs b ON b.id = sh.blob_id
		WHERE b.user_id = ? AND b.team_id IS NULL GROUP BY sh.blob_id`, userID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := map[int64][2]int{}
	for rows.Next() {
		var id int64
		var n, stale int
		rows.Scan(&id, &n, &stale)
		out[id] = [2]int{n, stale}
	}
	return out, rows.Err()
}

// ---- HTTP ----

func (s *Server) teamRoutes(mux *http.ServeMux) {
	mux.HandleFunc("GET /api/users/{name}", s.authed(s.userKey))
	mux.HandleFunc("GET /api/teams", s.authed(s.listTeams))
	mux.HandleFunc("POST /api/teams", s.authed(s.createTeam))
	mux.HandleFunc("DELETE /api/teams/{id}", s.authed(s.teamAdmin(s.deleteTeam)))
	mux.HandleFunc("POST /api/teams/{id}/members", s.authed(s.teamAdmin(s.addTeamMember)))
	mux.HandleFunc("PATCH /api/teams/{id}/members/{uid}", s.authed(s.teamAdmin(s.setTeamRole)))
	mux.HandleFunc("DELETE /api/teams/{id}/members/me", s.authed(s.teamMember(s.leaveTeam)))
	mux.HandleFunc("POST /api/teams/{id}/rotate", s.authed(s.teamAdmin(s.rotateTeam)))
	mux.HandleFunc("GET /api/teams/{id}/blobs", s.authed(s.teamMember(s.listTeamBlobs)))
	mux.HandleFunc("POST /api/teams/{id}/blobs", s.authed(s.teamMember(s.uploadTeamBlob)))

	mux.HandleFunc("GET /api/shares", s.authed(s.listShares))
	mux.HandleFunc("GET /api/blobs/{id}/shares", s.authed(s.itemShares))
	mux.HandleFunc("PUT /api/blobs/{id}/shares/{uid}", s.authed(s.putShare))
	mux.HandleFunc("DELETE /api/blobs/{id}/shares/{uid}", s.authed(s.deleteShare))
}

// userKey is the public-key directory: another account's default key, to
// share with them or add them to a team. Tabs pin what they see here on first
// use and warn when it changes, since the server could answer with a key of
// its own.
func (s *Server) userKey(w http.ResponseWriter, r *http.Request, _ *User) {
	u, err := s.store.UserByName(strings.TrimSpace(r.PathValue("name")))
	if err != nil || u.AccountPub == nil {
		fail(w, 404, "no prfect account by that name")
		return
	}
	suite, pub := u.SealKey() // the key to seal envelopes to: post-quantum when they have one
	writeJSON(w, 200, map[string]any{"id": u.ID, "name": u.Name, "suite": suite,
		"publicKey": b64(pub), "fingerprint": fingerprint(pub)})
}

type teamHandler func(http.ResponseWriter, *http.Request, *User, int64, Role)

// teamMember runs h for a member of the team in the path; anyone else gets 404.
func (s *Server) teamMember(h teamHandler) func(http.ResponseWriter, *http.Request, *User) {
	return func(w http.ResponseWriter, r *http.Request, u *User) {
		id, _ := strconv.ParseInt(r.PathValue("id"), 10, 64)
		role, err := s.store.TeamRole(id, u.ID)
		if err != nil {
			fail(w, 404, "no such team")
			return
		}
		h(w, r, u, id, role)
	}
}

func (s *Server) teamAdmin(h teamHandler) func(http.ResponseWriter, *http.Request, *User) {
	return s.teamMember(func(w http.ResponseWriter, r *http.Request, u *User, id int64, role Role) {
		if role != RoleAdmin {
			fail(w, 403, "only a team admin can do that")
			return
		}
		h(w, r, u, id, role)
	})
}

func (s *Server) listTeams(w http.ResponseWriter, r *http.Request, u *User) {
	teams, err := s.store.Teams(u.ID)
	if err != nil {
		fail(w, 500, err.Error())
		return
	}
	writeJSON(w, 200, teams)
}

// minEnvelope: an envelope is a sealed box holding at least a private key.
func checkEnvelope(b []byte) error {
	if len(b) == 0 || len(b) > maxLabel {
		return errors.New("an envelope is a small sealed box")
	}
	suite, err := suiteByID(b[0])
	if err != nil || len(b) < suite.MinBox()+32 {
		return errors.New("an envelope is a small sealed box")
	}
	return nil
}

func (s *Server) createTeam(w http.ResponseWriter, r *http.Request, u *User) {
	var req struct {
		UID      string `json:"uid"` // 16 random bytes, base64url
		Name     string `json:"name"`
		Suite    byte   `json:"suite"`
		Pub      b64    `json:"pub"`
		Envelope b64    `json:"envelope"` // the key, sealed to the creator
	}
	if err := readJSON(r, &req); err != nil {
		fail(w, 400, "bad request")
		return
	}
	name := strings.TrimSpace(req.Name)
	if name == "" || len(name) > 64 {
		fail(w, 400, "give the team a name (up to 64 characters)")
		return
	}
	if raw, err := unb64u(req.UID); err != nil || len(raw) != 16 {
		fail(w, 400, "uid must be 16 random bytes, base64url")
		return
	}
	suite, err := suiteByID(req.Suite)
	if err != nil {
		fail(w, 400, err.Error())
		return
	}
	if _, err := suite.PublicKey(req.Pub); err != nil {
		fail(w, 400, "malformed team key")
		return
	}
	if err := checkEnvelope(req.Envelope); err != nil {
		fail(w, 400, err.Error())
		return
	}
	id, err := s.store.CreateTeam(u.ID, req.UID, name, suite.ID, req.Pub, req.Envelope)
	if err != nil {
		fail(w, 409, err.Error())
		return
	}
	writeJSON(w, 200, map[string]any{"id": id, "fingerprint": fingerprint(req.Pub)})
}

func (s *Server) deleteTeam(w http.ResponseWriter, r *http.Request, _ *User, id int64, _ Role) {
	keys, err := s.store.DeleteTeam(id)
	if err != nil {
		fail(w, 500, err.Error())
		return
	}
	for _, k := range keys {
		if err := s.blobs.Delete(r.Context(), k); err != nil {
			log.Printf("blob delete %s (orphaned): %v", k, err)
		}
	}
	writeJSON(w, 200, map[string]any{"ok": true, "deleted": len(keys)})
}

func (s *Server) addTeamMember(w http.ResponseWriter, r *http.Request, u *User, id int64, _ Role) {
	var req struct {
		User      string        `json:"user"`
		Role      Role          `json:"role"`
		Envelopes map[int64]b64 `json:"envelopes"` // by kid: every team key, sealed to the new member
	}
	if err := readJSON(r, &req); err != nil {
		fail(w, 400, "bad request")
		return
	}
	if req.Role == "" {
		req.Role = RoleMember
	}
	if req.Role != RoleMember && req.Role != RoleAdmin {
		fail(w, 400, `role is "member" or "admin"`)
		return
	}
	who, err := s.store.UserByName(strings.TrimSpace(req.User))
	if err != nil {
		fail(w, 404, "no prfect account by that name")
		return
	}
	envs := map[int64][]byte{}
	for kid, e := range req.Envelopes {
		if err := checkEnvelope(e); err != nil {
			fail(w, 400, err.Error())
			return
		}
		envs[kid] = e
	}
	if err := s.store.AddTeamMember(id, who.ID, u.ID, req.Role, envs); err != nil {
		fail(w, 409, err.Error())
		return
	}
	writeJSON(w, 200, map[string]any{"id": who.ID})
}

func (s *Server) setTeamRole(w http.ResponseWriter, r *http.Request, _ *User, id int64, _ Role) {
	uid, _ := strconv.ParseInt(r.PathValue("uid"), 10, 64)
	var req struct {
		Role Role `json:"role"`
	}
	if err := readJSON(r, &req); err != nil || (req.Role != RoleMember && req.Role != RoleAdmin) {
		fail(w, 400, `role is "member" or "admin"`)
		return
	}
	if err := s.store.SetTeamRole(id, uid, req.Role); err != nil {
		if errors.Is(err, ErrNotFound) {
			fail(w, 404, "not a member")
			return
		}
		fail(w, 409, err.Error())
		return
	}
	writeJSON(w, 200, map[string]bool{"ok": true})
}

func (s *Server) leaveTeam(w http.ResponseWriter, r *http.Request, u *User, id int64, _ Role) {
	if err := s.store.LeaveTeam(id, u.ID); err != nil {
		fail(w, 409, err.Error())
		return
	}
	writeJSON(w, 200, map[string]bool{"ok": true})
}

func (s *Server) rotateTeam(w http.ResponseWriter, r *http.Request, _ *User, id int64, _ Role) {
	var req TeamRotation
	if err := readJSON(r, &req); err != nil {
		fail(w, 400, "bad request")
		return
	}
	suite, err := suiteByID(req.Suite)
	if err != nil {
		fail(w, 400, err.Error())
		return
	}
	if _, err := suite.PublicKey(req.Pub); err != nil || len(req.MAC) != 32 || req.At <= 0 {
		fail(w, 400, "malformed team key or rotation statement")
		return
	}
	for _, e := range req.Envelopes {
		if err := checkEnvelope(e); err != nil {
			fail(w, 400, err.Error())
			return
		}
	}
	kid, err := s.store.RotateTeamKey(id, req)
	if err != nil {
		fail(w, 409, err.Error())
		return
	}
	writeJSON(w, 200, map[string]any{"kid": kid, "fingerprint": fingerprint(req.Pub)})
}

func (s *Server) listTeamBlobs(w http.ResponseWriter, r *http.Request, _ *User, id int64, _ Role) {
	blobs, err := s.store.TeamBlobs(id)
	if err != nil {
		fail(w, 500, err.Error())
		return
	}
	writeJSON(w, 200, blobs)
}

// uploadTeamBlob stores a box sealed to the team's key. Like a personal
// upload, the server checks only the box's shape and suite.
func (s *Server) uploadTeamBlob(w http.ResponseWriter, r *http.Request, u *User, id int64, _ Role) {
	key, size, label, ok := s.storeBox(w, r, s.store.TeamSuites(id), 0)
	if !ok {
		return
	}
	bid, err := s.store.AddTeamBlob(id, u.ID, "web", key, size, label)
	if err != nil {
		s.blobs.Delete(r.Context(), key)
		fail(w, 500, err.Error())
		return
	}
	writeJSON(w, 200, map[string]any{"id": bid, "version": 1})
}

func (s *Server) listShares(w http.ResponseWriter, r *http.Request, u *User) {
	shares, err := s.store.SharedWith(u.ID)
	if err != nil {
		fail(w, 500, err.Error())
		return
	}
	writeJSON(w, 200, shares)
}

// ownItem: id is a personal item of u's. Only owners share, and only
// personal items: a team item is already shared with its team.
func (s *Server) ownItem(w http.ResponseWriter, r *http.Request, u *User) (int64, bool) {
	id, _ := strconv.ParseInt(r.PathValue("id"), 10, 64)
	a, err := s.store.BlobAccess(u.ID, id)
	if err != nil {
		fail(w, 404, "not found")
		return 0, false
	}
	if a.Role != RoleOwner {
		fail(w, 403, "only the item's owner can share it")
		return 0, false
	}
	return id, true
}

func (s *Server) itemShares(w http.ResponseWriter, r *http.Request, u *User) {
	id, ok := s.ownItem(w, r, u)
	if !ok {
		return
	}
	rows, err := s.store.ItemShares(id)
	if err != nil {
		fail(w, 500, err.Error())
		return
	}
	writeJSON(w, 200, rows)
}

// putShare: the body is the envelope itself, sealed to the recipient.
func (s *Server) putShare(w http.ResponseWriter, r *http.Request, u *User) {
	id, ok := s.ownItem(w, r, u)
	if !ok {
		return
	}
	uid, _ := strconv.ParseInt(r.PathValue("uid"), 10, 64)
	if uid == u.ID {
		fail(w, 400, "it's already yours")
		return
	}
	if _, err := s.store.UserByID(uid); err != nil {
		fail(w, 404, "no such account")
		return
	}
	var req struct {
		Sealed b64 `json:"sealed"`
	}
	if err := readJSON(r, &req); err != nil {
		fail(w, 400, "bad request")
		return
	}
	if err := checkEnvelope(req.Sealed); err != nil {
		fail(w, 400, err.Error())
		return
	}
	if err := s.store.PutShare(id, uid, req.Sealed); err != nil {
		fail(w, 500, err.Error())
		return
	}
	writeJSON(w, 200, map[string]bool{"ok": true})
}

// deleteShare: the owner unshares, or a recipient drops it from their list.
func (s *Server) deleteShare(w http.ResponseWriter, r *http.Request, u *User) {
	id, _ := strconv.ParseInt(r.PathValue("id"), 10, 64)
	uid, _ := strconv.ParseInt(r.PathValue("uid"), 10, 64)
	a, err := s.store.BlobAccess(u.ID, id)
	if err != nil || !(a.Role == RoleOwner || (a.Role == RoleShared && uid == u.ID)) {
		fail(w, 404, "not found")
		return
	}
	if err := s.store.DeleteShare(id, uid); err != nil {
		fail(w, 404, "not shared with them")
		return
	}
	writeJSON(w, 200, map[string]bool{"ok": true})
}
