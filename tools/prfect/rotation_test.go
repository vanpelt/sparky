package main

import (
	"bytes"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/json"
	"errors"
	"net/http"
	"os"
	"os/exec"
	"strings"
	"testing"
	"time"

	"github.com/go-webauthn/webauthn/webauthn"
)

// followKeyFor is what the tab computes (crypto.js followKey), from the raw
// device-MAC key bytes.
func followKeyFor(macKey []byte, follower string) []byte {
	h := hmac.New(sha256.New, macKey)
	h.Write([]byte("prfect/v1/follow\x00" + follower))
	return h.Sum(nil)
}

// The browser and Go must agree on the hand-off key and the statement bytes.
const rotationJS = `
import * as C from "./web/crypto.js";
import { parseEnrollLink } from "./web/pair.js";
const [raw, oldPub, newPub] = process.argv.slice(1).map(C.b64u.decode);
const pinMac = C.b64u.encode(await C.rotationMac(raw, C.enrollPinStatement("enroll-id-0000000001", 2, oldPub, newPub)));
const link = parseEnrollLink("#enroll=enroll-id-0000000001.0123456789abcdef0123." + C.b64u.encode(raw.slice(0, 16)));
const oldLink = parseEnrollLink("#enroll=enroll-id-0000000001.0123456789abcdef0123");
const macKey = await crypto.subtle.importKey("raw", raw, { name: "HMAC", hash: "SHA-256" }, false, ["sign"]);
const fk = await C.followKey(macKey, "device:abc");
const mac = await C.rotationMac(fk, C.rotationStatement(2, oldPub, 2, newPub, 1764460800));
const kp = await crypto.subtle.generateKey({ name: "ECDH", namedCurve: "P-256" }, true, ["deriveBits"]);
const pub = new Uint8Array(await crypto.subtle.exportKey("raw", kp.publicKey));
const other = await crypto.subtle.generateKey({ name: "ECDH", namedCurve: "P-256" }, true, ["deriveBits"]);
const otherPub = new Uint8Array(await crypto.subtle.exportKey("raw", other.publicKey));
console.log(JSON.stringify({ fk: C.b64u.encode(fk), mac: C.b64u.encode(mac), pinMac, secret: link?.secret, oldLinkSecret: oldLink ? oldLink.secret : "missing",
  matches: await C.keyMatches(kp.privateKey, pub), mismatch: await C.keyMatches(kp.privateKey, otherPub) }));
`

func TestRotationMACMatchesBrowser(t *testing.T) {
	if _, err := exec.LookPath("node"); err != nil {
		t.Skip("node not installed")
	}
	raw := make([]byte, 32)
	rand.Read(raw)
	_, oldPub := p256()
	_, newPub := p256()
	out, err := exec.Command("node", "--input-type=module", "-e", rotationJS, "--", b64u(raw), b64u(oldPub), b64u(newPub)).CombinedOutput()
	if err != nil {
		t.Fatalf("node: %v\n%s", err, out)
	}
	var r struct {
		FK, MAC, PinMac, Secret string
		OldLinkSecret           *string
		Matches, Mismatch       bool
	}
	if err := json.Unmarshal(out, &r); err != nil {
		t.Fatalf("%v: %s", err, out)
	}
	fk := followKeyFor(raw, "device:abc")
	if r.FK != b64u(fk) {
		t.Fatal("hand-off key differs between crypto.js and Go")
	}
	if r.MAC != b64u(rotationMAC(fk, 2, oldPub, 2, newPub, 1764460800)) {
		t.Fatal("rotation MAC differs between crypto.js and Go")
	}
	pm := hmac.New(sha256.New, raw)
	pm.Write(enrollPinMessage("enroll-id-0000000001", 2, oldPub, newPub))
	if r.PinMac != b64u(pm.Sum(nil)) {
		t.Fatal("enrollment pin MAC differs between crypto.js and Go")
	}
	if r.Secret != b64u(raw[:16]) || r.OldLinkSecret != nil {
		t.Fatalf("parseEnrollLink: secret %q, old link %v", r.Secret, r.OldLinkSecret)
	}
	if !r.Matches || r.Mismatch {
		t.Fatalf("keyMatches: %+v", r)
	}
}

// chain builds rotation statements pub[0] → pub[1] → … MAC'd under fk.
func chain(fk []byte, pubs ...[]byte) []Rotation {
	var out []Rotation
	for i := 1; i < len(pubs); i++ {
		at := int64(1764460800 + i)
		out = append(out, Rotation{KID: int64(i + 1), OldSuite: 2, OldPub: pubs[i-1], NewSuite: 2, NewPub: pubs[i], At: at,
			MAC: rotationMAC(fk, 2, pubs[i-1], 2, pubs[i], at)})
	}
	return out
}

func TestFollowChain(t *testing.T) {
	fk := make([]byte, 32)
	rand.Read(fk)
	_, k1 := p256()
	_, k2 := p256()
	_, k3 := p256()
	_, evil := p256()
	rots := chain(fk, k1, k2, k3)

	if suite, n, err := followChain(rots, fk, fingerprint(k1), k3); err != nil || n != 2 || suite != 2 {
		t.Fatalf("two-step chain: %d %v", n, err)
	}
	if _, n, err := followChain(rots, fk, fingerprint(k2), k3); err != nil || n != 1 {
		t.Fatalf("from the middle: %d %v", n, err)
	}
	// A server that swaps in its own key can't make a statement for it.
	forged := append(chain(fk, k1, k2), Rotation{OldSuite: 2, OldPub: k2, NewSuite: 2, NewPub: evil, At: 1, MAC: make([]byte, 32)})
	if _, _, err := followChain(forged, fk, fingerprint(k1), evil); !errors.Is(err, errNoHandoff) {
		t.Fatalf("followed a forged statement: %v", err)
	}
	other := make([]byte, 32)
	rand.Read(other)
	if _, _, err := followChain(chain(other, k1, evil), fk, fingerprint(k1), evil); !errors.Is(err, errNoHandoff) {
		t.Fatal("followed a statement made for another follower")
	}
	// Withholding a link: no path, refuse.
	if _, _, err := followChain(rots[1:], fk, fingerprint(k1), k3); !errors.Is(err, errNoHandoff) {
		t.Fatal("followed with a missing link")
	}
	if _, _, err := followChain(rots, nil, fingerprint(k1), k3); !errors.Is(err, errNoHandoff) {
		t.Fatal("followed without a hand-off key")
	}
}

func TestCheckTokenPin(t *testing.T) {
	fk := make([]byte, 32)
	rand.Read(fk)
	_, k1 := p256()
	_, k2 := p256()
	_, evil := p256()
	fp1, fp2 := fingerprint(k1), fingerprint(k2)
	rots := func() ([]Rotation, error) { return chain(fk, k1, k2), nil }
	const key = "srv#alice"

	pins := tokenPins{}
	if changed, _, err := checkTokenPin(pins, key, "", fp1, k1, fk, rots); err != nil || !changed || pins[key] != fp1 {
		t.Fatalf("first use: %v %v", pins, err)
	}
	// The server rotated: follow it.
	changed, n, err := checkTokenPin(pins, key, "", fp2, k2, fk, rots)
	if err != nil || !changed || n != 1 || pins[key] != fp2 || !pins.followed(key, fp1) {
		t.Fatalf("follow: %v %d %v", pins, n, err)
	}
	// A cron line still passing the old --pin keeps working.
	if _, _, err := checkTokenPin(pins, key, fp1, fp2, k2, fk, rots); err != nil {
		t.Fatalf("old --pin after a followed rotation: %v", err)
	}
	if _, _, err := checkTokenPin(pins, key, "deadbeef", fp2, k2, fk, rots); err == nil || !strings.Contains(err.Error(), "REFUSING") {
		t.Fatalf("a wrong --pin: %v", err)
	}
	// A swapped-in key with no statement, and a token without a hand-off key.
	if _, _, err := checkTokenPin(pins, key, "", fingerprint(evil), evil, fk, rots); err == nil || !strings.Contains(err.Error(), "REFUSING") {
		t.Fatalf("forged rotation: %v", err)
	}
	old := tokenPins{key: fp1}
	if _, _, err := checkTokenPin(old, key, "", fp2, k2, nil, rots); err == nil || !strings.Contains(err.Error(), "can't verify a rotation") {
		t.Fatalf("token without a hand-off key: %v", err)
	}
	// First use on a new machine with --pin from before the rotation: follow from --pin.
	fresh := tokenPins{}
	if _, n, err := checkTokenPin(fresh, key, fp1, fp2, k2, fk, rots); err != nil || n != 1 || fresh[key] != fp2 {
		t.Fatalf("--pin predating a rotation: %v %d %v", fresh, n, err)
	}
}

func TestSplitToken(t *testing.T) {
	fk := make([]byte, 32)
	rand.Read(fk)
	if a, f := splitToken("prf_abc." + b64u(fk)); a != "prf_abc" || !hmac.Equal(f, fk) {
		t.Fatalf("split: %q %x", a, f)
	}
	if a, f := splitToken("prf_abc"); a != "prf_abc" || f != nil {
		t.Fatal("plain token")
	}
}

// enrollDevice enrolls and approves a file-key device for the session sid.
func enrollDevice(t *testing.T, s *testServer, sid string) (string, *fileKey) {
	key := newFileKey(t)
	var started struct{ ID string }
	s.do("POST", "/api/enroll", "", map[string]any{"pub": b64u(key.Public()), "storage": "file"}, &started)
	if code := s.do("POST", "/api/enroll/"+started.ID+"/approve", sid, map[string]any{"label": "studio", "mac": b64u(make([]byte, 32))}, nil); code != 200 {
		t.Fatalf("approve: %d", code)
	}
	return started.ID, key
}

func TestRotationAPI(t *testing.T) {
	s := newTestServer(t)
	u, _ := setupUser(t, s.store, "alice")
	must(t, s.store.AddSession("alice", u.ID))
	devID, devKey := enrollDevice(t, s, "alice")
	var tok struct{ Token, ID string }
	if code := s.do("POST", "/api/tokens", "alice", map[string]any{"label": "cron"}, &tok); code != 200 || tok.ID != tokenID(tok.Token) {
		t.Fatalf("token: %d %+v", code, tok)
	}
	macKey := make([]byte, 32)
	rand.Read(macKey)
	dF, tF := followKeyFor(macKey, "device:"+devID), followKeyFor(macKey, "token:"+tok.ID)
	_, newPub := p256()
	at := time.Now().Unix()
	macs := map[string]string{
		"device:" + devID: b64u(rotationMAC(dF, 2, u.AccountPub, 2, newPub, at)),
		"token:" + tok.ID: b64u(rotationMAC(tF, 2, u.AccountPub, 2, newPub, at)),
		"device:somebody": b64u(make([]byte, 32)), // not a follower of this account: dropped
	}
	body := func(old []byte) map[string]any {
		return map[string]any{"suite": 2, "pub": b64u(newPub), "wrappedPriv": b64u(wrapped()), "makeDefault": true,
			"rotation": map[string]any{"oldPub": b64u(old), "at": at, "macs": macs}}
	}
	_, stale := p256()
	if code := s.do("POST", "/api/account/keys", "alice", body(stale), nil); code != 409 {
		t.Fatalf("rotation from a key that isn't the default: %d", code)
	}
	var added struct{ KID int64 }
	if code := s.do("POST", "/api/account/keys", "alice", body(u.AccountPub), &added); code != 200 || added.KID != 2 {
		t.Fatalf("rotate: %d %+v", code, added)
	}

	// Each follower sees only its own MAC.
	var asTok rotationList
	if code := s.do("GET", "/api/account/rotations", tok.Token, nil, &asTok); code != 200 || asTok.Follower != "token:"+tok.ID || len(asTok.Rotations) != 1 {
		t.Fatalf("token's rotations: %d %+v", code, asTok)
	}
	if !hmac.Equal(asTok.Rotations[0].MAC, rotationMAC(tF, 2, u.AccountPub, 2, newPub, at)) || asTok.PublicKey != b64u(newPub) {
		t.Fatal("token got the wrong MAC or target")
	}
	dt, _ := s.signIn(devID, devKey)
	var asDev rotationList
	s.do("GET", "/api/account/rotations", dt, nil, &asDev)
	if len(asDev.Rotations) != 1 || !hmac.Equal(asDev.Rotations[0].MAC, rotationMAC(dF, 2, u.AccountPub, 2, newPub, at)) {
		t.Fatalf("device's rotations: %+v", asDev)
	}
	var n int
	s.store.db.QueryRow(`SELECT count(*) FROM rotation_macs`).Scan(&n)
	if n != 2 {
		t.Fatalf("stored %d MACs, want 2 (unknown follower dropped)", n)
	}
	var me struct {
		Rotations []Rotation `json:"rotations"`
	}
	s.do("GET", "/api/me", "alice", nil, &me)
	if len(me.Rotations) != 1 || me.Rotations[0].Signed != 2 || me.Rotations[0].MAC != nil {
		t.Fatalf("me rotations: %+v", me.Rotations)
	}

	// Only retired keys can be deleted.
	if code := s.do("DELETE", "/api/account/keys/2", "alice", nil, nil); code != 404 {
		t.Fatalf("deleted the active key: %d", code)
	}
	if code := s.do("DELETE", "/api/account/keys/1", "alice", nil, nil); code != 200 {
		t.Fatalf("delete retired key: %d", code)
	}
	if u2, _ := s.store.UserByID(u.ID); len(u2.Keys) != 1 || u2.Keys[0].KID != 2 {
		t.Fatalf("keyring after delete: %+v", u2.Keys)
	}
	// The statement outlives the key, so a lagging follower can still follow.
	s.do("GET", "/api/account/rotations", tok.Token, nil, &asTok)
	if len(asTok.Rotations) != 1 {
		t.Fatal("statement went with the retired key")
	}
}

// The CLI itself: a device follows a verified rotation without a re-login,
// and refuses one the server made up.
func TestDeviceFollowsRotation(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("XDG_CONFIG_HOME", home)
	s := newTestServer(t)
	srv := s.ts.URL
	u, _ := setupUser(t, s.store, "alice")
	must(t, s.store.AddSession("alice", u.ID))
	devID, devKey := enrollDevice(t, s, "alice")
	macKey := make([]byte, 32)
	rand.Read(macKey)
	fk := followKeyFor(macKey, "device:"+devID)
	b, _ := json.Marshal(keyFile{"file", devKey.Public(), mustPKCS8(t, devKey)})
	keyPath := home + "/dev.key"
	must(t, writeFile(keyPath, b))
	must(t, saveDevices(map[string]*deviceConfig{srv: {ID: devID, User: "alice", KeyFile: keyPath, Storage: "file",
		AccountPub: b64u(u.AccountPub), Suite: 2, Follow: b64u(fk)}}))

	rotate := func(old []byte, mac func(newPub []byte, at int64) []byte) []byte {
		_, newPub := p256()
		at := time.Now().Unix()
		code := s.do("POST", "/api/account/keys", "alice", map[string]any{"suite": 2, "pub": b64u(newPub), "wrappedPriv": b64u(wrapped()), "makeDefault": true,
			"rotation": map[string]any{"oldPub": b64u(old), "at": at, "macs": map[string]string{"device:" + devID: b64u(mac(newPub, at))}}}, nil)
		if code != 200 {
			t.Fatalf("rotate: %d", code)
		}
		return newPub
	}
	k2 := rotate(u.AccountPub, func(p []byte, at int64) []byte { return rotationMAC(fk, 2, u.AccountPub, 2, p, at) })
	d, _, _, err := deviceSession(srv)
	if err != nil || d.AccountPub != b64u(k2) || loadDevices()[srv].AccountPub != b64u(k2) {
		t.Fatalf("device didn't follow a verified rotation: %v", err)
	}
	if _, _, _, err := deviceSession(srv); err != nil {
		t.Fatalf("second session after following: %v", err)
	}

	// The server (or anyone without the hand-off key) rotates to its own key.
	rotate(k2, func([]byte, int64) []byte { return make([]byte, 32) })
	_, _, tok, err := deviceSession(srv)
	var moved *errPinMoved
	if !errors.As(err, &moved) || !strings.Contains(err.Error(), "REFUSING") || tok == "" {
		t.Fatalf("followed a forged rotation: %v", err)
	}
	if loadDevices()[srv].AccountPub != b64u(k2) {
		t.Fatal("a forged rotation moved the pin")
	}
}

func mustPKCS8(t *testing.T, k *fileKey) []byte {
	der, err := x509.MarshalPKCS8PrivateKey(k.k)
	must(t, err)
	return der
}

func writeFile(path string, b []byte) error { return os.WriteFile(path, b, 0o600) }

func TestTokenExpiryAndUse(t *testing.T) {
	s := newTestServer(t)
	u, priv := setupUser(t, s.store, "alice")
	must(t, s.store.AddSession("alice", u.ID))
	var tok struct{ Token, ID string }
	if code := s.do("POST", "/api/tokens", "alice", map[string]any{"label": "week", "days": 7}, &tok); code != 200 {
		t.Fatalf("token: %d", code)
	}
	if code := s.do("POST", "/api/tokens", "alice", map[string]any{"days": -1}, nil); code != 400 {
		t.Fatalf("negative expiry: %d", code)
	}
	var pk struct {
		TokenExpires int64 `json:"tokenExpires"`
	}
	if code := s.do("GET", "/api/pubkey", tok.Token, nil, &pk); code != 200 || pk.TokenExpires < time.Now().Add(6*24*time.Hour).Unix() {
		t.Fatalf("pubkey with an expiring token: %d %+v", code, pk)
	}
	ts, _ := s.store.Tokens(u.ID)
	if len(ts) != 1 || ts[0].LastUsed == 0 || ts[0].ExpiresAt == 0 {
		t.Fatalf("token row: %+v", ts)
	}
	// The hand-off key after the dot must never be sent.
	var e struct{ Error string }
	if code := s.do("GET", "/api/pubkey", tok.Token+".c2VjcmV0", nil, &e); code != 401 || !strings.Contains(e.Error, "prfect upgrade") {
		t.Fatalf("token with its hand-off key: %d %s", code, e.Error)
	}
	// Expired: refused, with a date.
	s.store.db.Exec(`UPDATE ingest_tokens SET expires_at = ?`, time.Now().Add(-time.Hour).Unix())
	box, _ := seal(boxSuites[2], priv.PublicKey().Bytes(), SealMeta{Name: "a"}, []byte("x"))
	if code := s.do("POST", "/api/blobs", tok.Token, box, &e); code != 401 || !strings.Contains(e.Error, "expired") {
		t.Fatalf("expired token: %d %s", code, e.Error)
	}
	// New tokens default to a year; "never" (days: 0) stays available for cron.
	var dflt, forever struct{ Token string }
	s.do("POST", "/api/tokens", "alice", map[string]any{"label": "default"}, &dflt)
	s.do("POST", "/api/tokens", "alice", map[string]any{"label": "cron", "days": 0}, &forever)
	for _, tk := range []string{dflt.Token, forever.Token} {
		if code := s.do("POST", "/api/blobs", tk, box, nil); code != 200 {
			t.Fatalf("fresh token: %d", code)
		}
	}
	exp := map[string]int64{}
	ts, _ = s.store.Tokens(u.ID)
	for _, r := range ts {
		exp[r.Label] = r.ExpiresAt
	}
	if year := time.Now().Add(365 * 24 * time.Hour).Unix(); exp["default"] < year-60 || exp["default"] > year+60 {
		t.Fatalf("default token expiry %d, want about a year", exp["default"])
	}
	if exp["cron"] != 0 {
		t.Fatalf("days: 0 should never expire, got %d", exp["cron"])
	}
}

func TestSettingsStore(t *testing.T) {
	s := newTestServer(t)
	u, priv := setupUser(t, s.store, "alice")
	must(t, s.store.AddSession("alice", u.ID))
	put := func(body []byte, match string) (int, map[string]any) {
		req, _ := http.NewRequest("PUT", s.ts.URL+"/api/settings", bytes.NewReader(body))
		req.AddCookie(&http.Cookie{Name: "prfect_sid", Value: "alice"})
		if match != "" {
			req.Header.Set("If-Match", match)
		}
		resp, err := http.DefaultClient.Do(req)
		must(t, err)
		defer resp.Body.Close()
		var out map[string]any
		json.NewDecoder(resp.Body).Decode(&out)
		return resp.StatusCode, out
	}
	var got struct {
		Sealed  *string
		Version int64
	}
	if code := s.do("GET", "/api/settings", "alice", nil, &got); code != 200 || got.Sealed != nil || got.Version != 0 {
		t.Fatalf("no settings yet: %d %+v", code, got)
	}
	box, _ := seal(boxSuites[2], priv.PublicKey().Bytes(), SealMeta{Name: "prfect-settings"}, []byte(`{"v":1,"autoRotate":false}`))
	if code, _ := put(box, ""); code != 428 {
		t.Fatalf("no If-Match: %d", code)
	}
	if code, _ := put([]byte("not a box, and readable"), "0"); code != 400 {
		t.Fatalf("plaintext accepted: %d", code)
	}
	if code, _ := put(append([]byte{2}, make([]byte, maxSettings)...), "0"); code != 413 {
		t.Fatalf("oversized: %d", code)
	}
	if code, out := put(box, "0"); code != 200 || out["version"] != float64(1) {
		t.Fatalf("first save: %d %v", code, out)
	}
	if code, out := put(box, "0"); code != 409 || out["version"] != float64(1) {
		t.Fatalf("stale save: %d %v", code, out)
	}
	if code, _ := put(box, "1"); code != 200 {
		t.Fatalf("second save: %d", code)
	}
	s.do("GET", "/api/settings", "alice", nil, &got)
	if got.Sealed == nil || *got.Sealed != b64u(box) || got.Version != 2 {
		t.Fatalf("read back: %+v", got)
	}
	if code := s.do("GET", "/api/settings", "", nil, nil); code != 401 {
		t.Fatalf("signed-out read: %d", code)
	}
}

// approveWithPin approves an enrollment the way the tab does, with a pin for
// the account key pub MAC'd under the link's secret.
func approveWithPin(t *testing.T, s *testServer, sid string, secret, pub []byte) string {
	key := newFileKey(t)
	var started struct{ ID string }
	s.do("POST", "/api/enroll", "", map[string]any{"pub": b64u(key.Public()), "storage": "file"}, &started)
	m := hmac.New(sha256.New, secret)
	m.Write(enrollPinMessage(started.ID, 2, pub, nil))
	pin := map[string]any{"suite": 2, "pub": b64u(pub), "mac": b64u(m.Sum(nil))}
	if code := s.do("POST", "/api/enroll/"+started.ID+"/approve", sid, map[string]any{"label": "studio", "mac": b64u(make([]byte, 32)), "pin": pin}, nil); code != 200 {
		t.Fatalf("approve: %d", code)
	}
	return started.ID
}

func TestEnrollPin(t *testing.T) {
	s := newTestServer(t)
	u, _ := setupUser(t, s.store, "alice")
	must(t, s.store.AddSession("alice", u.ID))
	secret := make([]byte, 16)
	rand.Read(secret)
	type status struct {
		AccountPub string     `json:"accountPub"`
		Pin        *enrollPin `json:"pin"`
	}
	id := approveWithPin(t, s, "alice", secret, u.AccountPub)
	var st status
	s.do("GET", "/api/enroll/"+id+"/status", "", nil, &st)
	pin, err := checkEnrollPin(secret, id, st.AccountPub, st.Pin)
	if err != nil || b64u(pin.Pub) != b64u(u.AccountPub) {
		t.Fatalf("honest enrollment: %v", err)
	}

	// A server that lies about the account key at enrollment is refused...
	_, evil := p256()
	if _, err := checkEnrollPin(secret, id, b64u(evil), st.Pin); err == nil || !strings.Contains(err.Error(), "REFUSING") {
		t.Fatalf("server's key differs from the tab's: %v", err)
	}
	// ...and so is one that swaps the pin to match its lie (no secret, so no MAC)...
	forged := *st.Pin
	forged.Pub = evil
	if _, err := checkEnrollPin(secret, id, b64u(evil), &forged); err == nil || !strings.Contains(err.Error(), "MAC") {
		t.Fatalf("forged pin: %v", err)
	}
	// ...or replays another enrollment's pin, or drops it.
	other := approveWithPin(t, s, "alice", secret, u.AccountPub)
	if _, err := checkEnrollPin(secret, other, st.AccountPub, st.Pin); err == nil {
		t.Fatal("a pin MAC'd for another enrollment was accepted")
	}
	if _, err := checkEnrollPin(secret, id, st.AccountPub, nil); err == nil || !strings.Contains(err.Error(), "REFUSING") {
		t.Fatalf("missing pin: %v", err)
	}
}

func TestPRFSaltVersions(t *testing.T) {
	s := newTestServer(t)
	u, _ := setupUser(t, s.store, "alice")
	must(t, s.store.AddSession("alice", u.ID))
	credID := []byte("cred-1")
	must(t, s.store.AddCredential(u.ID, "old passkey", &webauthn.Credential{ID: credID}))
	must(t, s.store.SetSlot(u.ID, credID, make([]byte, 40)))
	// Rows from before salt versions were recorded are version 1.
	if v := s.store.CredentialSaltVersion(credID); v != 1 || prfSaltVersion != 2 {
		t.Fatalf("legacy slot version %d (current %d)", v, prfSaltVersion)
	}
	type begin struct {
		Options struct {
			PublicKey struct {
				Extensions struct {
					PRF struct {
						Eval struct{ First, Second string }
					} `json:"prf"`
				}
			}
		}
		PRFSaltVersion int `json:"prfSaltVersion"`
	}
	ask := func(body map[string]any) begin {
		var b begin
		if code := s.do("POST", "/api/login/begin", "", body, &b); code != 200 {
			t.Fatalf("login begin: %d", code)
		}
		return b
	}
	for _, body := range []map[string]any{{"credentialId": b64u(credID)}, {"username": "alice"}, {}} {
		b := ask(body)
		e := b.Options.PublicKey.Extensions.PRF.Eval
		if e.First != b64u(prfSalts[2]) || e.Second != b64u(prfSalts[1]) || b.PRFSaltVersion != 2 {
			t.Fatalf("%v: a v1 slot should get both salts: %+v", body, b)
		}
	}
	// The tab re-wraps under v2 (or a client that doesn't say: current).
	if code := s.do("POST", "/api/slots", "alice", map[string]any{"credentialId": b64u(credID), "slot": b64u(make([]byte, 40)), "saltVersion": 9}, nil); code != 400 {
		t.Fatalf("unknown salt version accepted: %d", code)
	}
	if code := s.do("POST", "/api/slots", "alice", map[string]any{"credentialId": b64u(credID), "slot": b64u(make([]byte, 40)), "saltVersion": 2}, nil); code != 200 {
		t.Fatalf("re-wrap: %d", code)
	}
	if v := s.store.CredentialSaltVersion(credID); v != 2 {
		t.Fatalf("slot version after re-wrap: %d", v)
	}
	for _, body := range []map[string]any{{"credentialId": b64u(credID)}, {"username": "alice"}, {}} {
		if e := ask(body).Options.PublicKey.Extensions.PRF.Eval; e.First != b64u(prfSalts[2]) || e.Second != "" {
			t.Fatalf("%v: up to date, yet asked for a second salt: %+v", body, e)
		}
	}
	var me struct {
		Credentials []struct {
			SaltVersion int `json:"saltVersion"`
		}
	}
	s.do("GET", "/api/me", "alice", nil, &me)
	if len(me.Credentials) != 1 || me.Credentials[0].SaltVersion != 2 {
		t.Fatalf("me: %+v", me)
	}
	if otherSaltVersion() != 1 {
		t.Fatal("other salt version")
	}
}
