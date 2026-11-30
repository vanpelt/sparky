package main

import (
	"bytes"
	"crypto/ecdh"
	"crypto/hpke"
	"crypto/rand"
	"crypto/x509"
	"database/sql"
	"encoding/base64"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os/exec"
	"path/filepath"
	"testing"
)

// The browser side of the keyring: web/crypto.js unmodified, under Node.
// argv: a Go-sealed box, its key's pkcs8 and its public key.
const keyringJS = `
import * as C from "./web/crypto.js";
const e = C.b64u.encode;
const acct = await C.newAccount();          // kid 1, retired below
const k2 = await C.newAccountKey(acct.amk); // kid 2, the default
const junk = crypto.getRandomValues(new Uint8Array(64));
const keys = [
  { kid: 3, suite: 99, pub: e(junk.slice(0, 32)), wrappedPriv: e(junk), retired: null }, // a suite this build can't open
  { kid: 1, suite: 2, pub: e(acct.pub), wrappedPriv: e(acct.wrappedPriv), retired: 1700000000 },
  { kid: 2, suite: 2, pub: e(k2.pub), wrappedPriv: e(k2.wrappedPriv), retired: null },
];
const warns = [];
console.warn = (m) => warns.push(m);
const ring = await C.openKeyring(acct.amk, keys, k2.pub);
const old = await C.seal(acct.pub, { name: "old.txt" }, new TextEncoder().encode("before rotation"));
const got = await C.openAny(ring, old);
const fresh = await C.openAny(ring, await C.seal(k2.pub, { name: "new.txt" }, new Uint8Array()));
const label = await C.openLabelAny(ring, await C.sealLabel(acct.pub, { title: "old title" }));
const s1 = await C.boxSecret(got.key.priv, got.key.pub, old);
const s2 = await C.boxSecret(ring[0].priv, ring[0].pub, old); // the wrong key: a different secret, no error
let wrongOpened = true;
try { await C.openAny(ring.filter((k) => k.kid === 2), old); } catch { wrongOpened = false; }
let defaultMustOpen = false;
try { await C.openKeyring(acct.amk, keys, junk.slice(0, 32)); } catch { defaultMustOpen = true; }
const [goBox, pkcs8, goPub] = process.argv.slice(1).map(C.b64u.decode);
const priv = await crypto.subtle.importKey("pkcs8", pkcs8, { name: "ECDH", namedCurve: "P-256" }, false, ["deriveBits"]);
const goRing = C.keyOrder([{ kid: 1, suite: 2, pub: goPub, priv, retired: 5 }, ...ring]);
const fromGo = await C.openAny(goRing, goBox);
console.log(JSON.stringify({
  order: ring.map((k) => k.kid), warned: warns.length === 1 && warns[0].includes("key 3"),
  oldKid: got.key.kid, oldText: new TextDecoder().decode(got.content), freshKid: fresh.key.kid, label: label.title,
  secretsDiffer: e(s1.secret) !== e(s2.secret), wrongOpened, defaultMustOpen,
  goOrder: goRing.map((k) => k.kid), fromGo: fromGo.meta.name,
}));
`

func TestBrowserKeyring(t *testing.T) {
	if _, err := exec.LookPath("node"); err != nil {
		t.Skip("node not installed")
	}
	priv, pub := p256()
	pkcs8, _ := x509.MarshalPKCS8PrivateKey(priv)
	box, _ := seal(boxSuites[2], pub, SealMeta{Name: "go-retired.txt"}, []byte("x"))
	enc := base64.RawURLEncoding.EncodeToString
	out, err := exec.Command("node", "--input-type=module", "-e", keyringJS, enc(box), enc(pkcs8), enc(pub)).CombinedOutput()
	if err != nil {
		t.Fatalf("node: %v\n%s", err, out)
	}
	var r struct {
		Order           []int64 `json:"order"`
		Warned          bool    `json:"warned"`
		OldKid          int64   `json:"oldKid"`
		OldText         string  `json:"oldText"`
		FreshKid        int64   `json:"freshKid"`
		Label           string  `json:"label"`
		SecretsDiffer   bool    `json:"secretsDiffer"`
		WrongOpened     bool    `json:"wrongOpened"`
		DefaultMustOpen bool    `json:"defaultMustOpen"`
		GoOrder         []int64 `json:"goOrder"`
		FromGo          string  `json:"fromGo"`
	}
	if err := json.Unmarshal(out, &r); err != nil {
		t.Fatalf("%v: %s", err, out)
	}
	if ints(r.Order) != "[2,1]" || !r.Warned {
		t.Fatalf("openKeyring: order %v, warned %v", r.Order, r.Warned)
	}
	if r.OldKid != 1 || r.OldText != "before rotation" || r.FreshKid != 2 || r.Label != "old title" {
		t.Fatalf("openAny: %+v", r)
	}
	if !r.SecretsDiffer || r.WrongOpened || !r.DefaultMustOpen {
		t.Fatalf("wrong-key checks: %+v", r)
	}
	if ints(r.GoOrder) != "[2,1,1]" || r.FromGo != "go-retired.txt" {
		t.Fatalf("Go box to a retired key: %+v", r)
	}
}

func ints(v []int64) string { b, _ := json.Marshal(v); return string(b) }

// testSuite stands in for a second suite (post-quantum suite 3 will be the
// real one): DHKEM(X25519), registered only for the length of a test.
const testSuiteID byte = 0xF0

func withTestSuite(t *testing.T) *BoxSuite {
	t.Helper()
	s := &BoxSuite{ID: testSuiteID, Name: "test DHKEM(X25519)", KEM: hpke.DHKEM(ecdh.X25519()), KDF: hpke.HKDFSHA256(), AEAD: hpke.AES256GCM(),
		Info: []byte("prfect/test/box"), PubLen: 32, EncLen: 32}
	boxSuites[testSuiteID] = s
	t.Cleanup(func() { delete(boxSuites, testSuiteID) })
	return s
}

func wrapped() []byte { b := make([]byte, 60); rand.Read(b); return b }

func p256() (*ecdh.PrivateKey, []byte) {
	k, _ := ecdh.P256().GenerateKey(rand.Reader)
	return k, k.PublicKey().Bytes()
}

func TestKeyringMigration(t *testing.T) {
	path := filepath.Join(t.TempDir(), "old.db")
	// A database from before the keyring: users has the key, account_keys doesn't exist.
	db, err := sql.Open("sqlite", path)
	must(t, err)
	_, pub := p256()
	wp := wrapped()
	_, err = db.Exec(`CREATE TABLE users (id INTEGER PRIMARY KEY, handle BLOB NOT NULL UNIQUE, name TEXT NOT NULL UNIQUE,
		account_suite INTEGER NOT NULL DEFAULT 2, account_pub BLOB, wrapped_priv BLOB, recovery_slot BLOB, recovery_auth BLOB, created_at INTEGER NOT NULL);
		INSERT INTO users (handle, name, account_pub, wrapped_priv, created_at) VALUES (x'01', 'old', ?, ?, 1700000000);
		INSERT INTO users (handle, name, created_at) VALUES (x'02', 'nokey', 1700000001);`, pub, wp)
	must(t, err)
	db.Close()

	for range 2 { // and again: the migration must be idempotent
		st, err := OpenStore(path)
		must(t, err)
		u, err := st.UserByName("old")
		must(t, err)
		if len(u.Keys) != 1 {
			t.Fatalf("want kid 1 only, got %+v", u.Keys)
		}
		k := u.Keys[0]
		if k.KID != 1 || k.Suite != 2 || !bytes.Equal(k.Pub, pub) || !bytes.Equal(k.WrappedPriv, wp) || k.Created != 1700000000 || k.Retired != nil {
			t.Fatalf("migrated key: %+v", k)
		}
		nk, err := st.UserByName("nokey")
		must(t, err)
		if len(nk.Keys) != 0 {
			t.Fatalf("account without a key got one: %+v", nk.Keys)
		}
		st.db.Close()
	}
}

func setupUser(t *testing.T, st *Store, name string) (*User, *ecdh.PrivateKey) {
	t.Helper()
	priv, pub := p256()
	u := &User{Handle: []byte(name), Name: name}
	must(t, st.CreateUser(u))
	must(t, st.SetupAccount(u.ID, defaultSuite, pub, wrapped(), []byte("r"), []byte("a")))
	u, err := st.UserByID(u.ID)
	must(t, err)
	return u, priv
}

func TestAddAccountKey(t *testing.T) {
	ts := withTestSuite(t)
	st, err := OpenStore(filepath.Join(t.TempDir(), "k.db"))
	must(t, err)
	u, _ := setupUser(t, st, "alice")
	if len(u.Keys) != 1 || u.Keys[0].KID != 1 || u.ActiveKey(2) == nil {
		t.Fatalf("setup should write kid 1: %+v", u.Keys)
	}

	// Same suite as the default: retires kid 1, and the mirror follows.
	_, pub2 := p256()
	wp2 := wrapped()
	kid, err := st.AddAccountKey(u.ID, 2, pub2, wp2, false)
	must(t, err)
	u, _ = st.UserByID(u.ID)
	if kid != 2 || u.Keys[0].KID != 2 || u.Keys[1].KID != 1 || u.Keys[1].Retired == nil || u.Keys[0].Retired != nil {
		t.Fatalf("after rotate: kid %d, %+v", kid, u.Keys)
	}
	if u.AccountSuite != 2 || !bytes.Equal(u.AccountPub, pub2) || !bytes.Equal(u.WrappedPriv, wp2) {
		t.Fatal("mirror not updated to the new default key")
	}

	// Another suite, not the default: both stay active, the mirror stays put.
	xk, _ := ts.KEM.GenerateKey()
	kid, err = st.AddAccountKey(u.ID, testSuiteID, xk.PublicKey().Bytes(), wrapped(), false)
	must(t, err)
	u, _ = st.UserByID(u.ID)
	if kid != 3 || u.ActiveKey(2).KID != 2 || u.ActiveKey(testSuiteID).KID != 3 || !bytes.Equal(u.AccountPub, pub2) || u.AccountSuite != 2 {
		t.Fatalf("second suite: %+v suite=%d", u.Keys, u.AccountSuite)
	}

	// makeDefault switches the default suite and the mirror.
	xk2, _ := ts.KEM.GenerateKey()
	kid, err = st.AddAccountKey(u.ID, testSuiteID, xk2.PublicKey().Bytes(), wrapped(), true)
	must(t, err)
	u, _ = st.UserByID(u.ID)
	if kid != 4 || u.AccountSuite != testSuiteID || !bytes.Equal(u.AccountPub, xk2.PublicKey().Bytes()) || u.ActiveKey(2).KID != 2 {
		t.Fatalf("makeDefault: %+v suite=%d", u.Keys, u.AccountSuite)
	}

	// The invariant holds in the schema too: a second active key of a suite is refused.
	if _, err := st.db.Exec(`INSERT INTO account_keys (user_id, kid, suite, pub, wrapped_priv, created_at) VALUES (?, 9, 2, x'00', x'00', 0)`, u.ID); err == nil {
		t.Fatal("two active keys for one suite")
	}
	var active int
	st.db.QueryRow(`SELECT count(*) FROM account_keys WHERE user_id = ? AND retired_at IS NULL`, u.ID).Scan(&active)
	if active != 2 {
		t.Fatalf("want 2 active keys (one per suite), got %d", active)
	}

	// No key yet: nothing to add to.
	nk := &User{Handle: []byte("b"), Name: "bob"}
	must(t, st.CreateUser(nk))
	if _, err := st.AddAccountKey(nk.ID, 2, pub2, wrapped(), false); err == nil {
		t.Fatal("added a key to an account that was never set up")
	}
}

func TestOpenRetiredKey(t *testing.T) {
	st, err := OpenStore(filepath.Join(t.TempDir(), "k.db"))
	must(t, err)
	u, old := setupUser(t, st, "alice")
	box, _ := seal(boxSuites[2], old.PublicKey().Bytes(), SealMeta{Name: "old.txt"}, []byte("sealed before rotation"))
	newer, pub2 := p256()
	_, err = st.AddAccountKey(u.ID, 2, pub2, wrapped(), false)
	must(t, err)
	u, _ = st.UserByID(u.ID)

	// The private keys, in the order the store gives the keyring.
	privs := map[int64]*ecdh.PrivateKey{1: old, 2: newer}
	var ring []RingKey
	for _, k := range u.Keys {
		ring = append(ring, RingKey{k.KID, dhkemKey(privs[k.KID])})
	}
	if ring[0].KID != 2 {
		t.Fatalf("active key should be tried first: %+v", u.Keys)
	}
	meta, pt, kid, err := openKeyring(ring, box)
	if err != nil || kid != 1 || meta.Name != "old.txt" || string(pt) != "sealed before rotation" {
		t.Fatalf("open with retired key: kid %d, %v", kid, err)
	}
	box2, _ := seal(boxSuites[2], pub2, SealMeta{Name: "new.txt"}, nil)
	if _, _, kid, err := openKeyring(ring, box2); err != nil || kid != 2 {
		t.Fatalf("open with active key: kid %d, %v", kid, err)
	}
	if _, _, _, err := openKeyring(ring[:1], box); err == nil {
		t.Fatal("opened with the wrong key")
	}
}

func TestKeyringAPI(t *testing.T) {
	ts := withTestSuite(t)
	st, err := OpenStore(filepath.Join(t.TempDir(), "k.db"))
	must(t, err)
	blobs, err := NewFileStore(t.TempDir())
	must(t, err)
	srv, err := NewServer(st, blobs, "localhost", []string{"http://localhost"})
	must(t, err)
	hs := httptest.NewServer(srv.Routes())
	defer hs.Close()
	u, priv := setupUser(t, st, "alice")
	must(t, st.AddToken(u.ID, "ingest", "prf_test"))
	must(t, st.AddSession("sid", u.ID))

	do := func(method, path string, body []byte, hdr ...string) (int, []byte) {
		req, _ := http.NewRequest(method, hs.URL+path, bytes.NewReader(body))
		req.AddCookie(&http.Cookie{Name: "prfect_sid", Value: "sid"})
		for i := 0; i+1 < len(hdr); i += 2 {
			req.Header.Set(hdr[i], hdr[i+1])
		}
		resp, err := http.DefaultClient.Do(req)
		must(t, err)
		b, _ := io.ReadAll(resp.Body)
		resp.Body.Close()
		return resp.StatusCode, b
	}
	post := func(v any) (int, []byte) { b, _ := json.Marshal(v); return do("POST", "/api/account/keys", b) }
	enc := base64.RawURLEncoding.EncodeToString

	// /api/pubkey: the default write key, plus the active keys.
	type pubResp struct {
		Suite     byte   `json:"suite"`
		PublicKey string `json:"publicKey"`
		Keys      []struct {
			KID   int64  `json:"kid"`
			Suite byte   `json:"suite"`
			Pub   string `json:"pub"`
		} `json:"keys"`
	}
	pubkey := func() pubResp {
		code, b := do("GET", "/api/pubkey", nil)
		var r pubResp
		if code != 200 || json.Unmarshal(b, &r) != nil {
			t.Fatalf("pubkey: %d %s", code, b)
		}
		return r
	}
	r := pubkey()
	if r.Suite != 2 || r.PublicKey != enc(priv.PublicKey().Bytes()) || len(r.Keys) != 1 || r.Keys[0].KID != 1 || r.Keys[0].Pub != r.PublicKey {
		t.Fatalf("pubkey shape: %+v", r)
	}

	// Upload: suite 2 is active, the test suite isn't yet.
	box2, _ := seal(boxSuites[2], priv.PublicKey().Bytes(), SealMeta{Name: "a"}, []byte("x"))
	xk, _ := ts.KEM.GenerateKey()
	boxX, _ := seal(ts, xk.PublicKey().Bytes(), SealMeta{Name: "b"}, []byte("y"))
	labelX, _ := seal(ts, xk.PublicKey().Bytes(), SealMeta{Name: "prfect-label"}, []byte(`{"title":"b"}`))
	if code, b := do("POST", "/api/blobs", box2); code != 200 {
		t.Fatalf("suite 2 upload: %d %s", code, b)
	}
	if code, _ := do("POST", "/api/blobs", boxX); code != 400 {
		t.Fatalf("box for a suite with no key accepted: %d", code)
	}
	if code, _ := do("POST", "/api/blobs", box2, "X-Prfect-Label", enc(labelX)); code != 400 {
		t.Fatalf("label for a suite with no key accepted: %d", code)
	}

	// Adding keys: refuse unknown suites and bad public keys.
	if code, _ := post(map[string]any{"suite": 99, "pub": enc(xk.PublicKey().Bytes()), "wrappedPriv": enc(wrapped())}); code != 400 {
		t.Fatalf("unknown suite: %d", code)
	}
	if code, _ := post(map[string]any{"suite": testSuiteID, "pub": enc(priv.PublicKey().Bytes()), "wrappedPriv": enc(wrapped())}); code != 400 {
		t.Fatalf("P-256 key for an X25519 suite: %d", code)
	}
	code, b := post(map[string]any{"suite": testSuiteID, "pub": enc(xk.PublicKey().Bytes()), "wrappedPriv": enc(wrapped())})
	var added struct {
		KID int64 `json:"kid"`
	}
	json.Unmarshal(b, &added)
	if code != 200 || added.KID != 2 {
		t.Fatalf("add key: %d %s", code, b)
	}
	if code, b := do("POST", "/api/blobs", boxX, "X-Prfect-Label", enc(labelX)); code != 200 {
		t.Fatalf("box and label for the new suite: %d %s", code, b)
	}
	r = pubkey()
	if r.Suite != 2 || len(r.Keys) != 2 {
		t.Fatalf("pubkey after adding a suite: %+v", r)
	}

	// Rotate suite 2: kid 1 retires. A writer still on kid 1's pub is sealing
	// to suite 2, which is active, so the server can't (and needn't) tell.
	_, pub3 := p256()
	if code, b := post(map[string]any{"suite": 2, "pub": enc(pub3), "wrappedPriv": enc(wrapped())}); code != 200 {
		t.Fatalf("rotate: %d %s", code, b)
	}
	r = pubkey()
	if r.PublicKey != enc(pub3) || len(r.Keys) != 2 {
		t.Fatalf("pubkey after rotate: %+v", r)
	}
	for _, k := range r.Keys {
		if k.KID == 1 {
			t.Fatal("pubkey lists a retired key")
		}
	}

	// /api/me lists the whole keyring, retired included, in try order.
	code, b = do("GET", "/api/me", nil)
	var me struct {
		Account struct {
			Suite     byte         `json:"suite"`
			PublicKey string       `json:"publicKey"`
			Keys      []AccountKey `json:"keys"`
		} `json:"account"`
	}
	if code != 200 || json.Unmarshal(b, &me) != nil {
		t.Fatalf("me: %d %s", code, b)
	}
	ks := me.Account.Keys
	if me.Account.PublicKey != enc(pub3) || len(ks) != 3 || ks[2].KID != 1 || ks[2].Retired == nil || ks[0].Retired != nil || ks[1].Retired != nil {
		t.Fatalf("me keyring: %+v", me.Account)
	}

	// Once a suite has no active key, it can't be written. (Only rotation can
	// retire a key today, and rotation always leaves one, so check the rule directly.)
	_, err = st.db.Exec(`UPDATE account_keys SET retired_at = 1 WHERE user_id = ? AND suite = ?`, u.ID, testSuiteID)
	must(t, err)
	if code, _ := do("POST", "/api/blobs", boxX); code != 400 {
		t.Fatalf("box for a suite with only retired keys accepted: %d", code)
	}
}
