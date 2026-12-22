package main

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/hpke"
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// Post-quantum suite 3 (X-Wing). See docs/POST-QUANTUM.md and pq.go.

// testdata/xwing-hpke-pq.json is the draft-ietf-hpke-pq vector for
// MLKEM768-X25519 (KEM 0x647a) with HKDF-SHA256 and ChaCha20-Poly1305, taken
// from Go's own crypto/hpke testdata. It pins the codepoint, the key
// expansion from the seed, and the combiner. Our suite uses AES-256-GCM
// instead, but the KEM is what's new: the KDF and AEAD are suite 2's, which
// the RFC 9180 vector already checks.
type xwingVector struct {
	KEM          uint16 `json:"kem_id"`
	Info         string `json:"info"`
	IkmR         string `json:"ikmR"`
	SkRm         string `json:"skRm"`
	PkRm         string `json:"pkRm"`
	Enc          string `json:"enc"`
	SharedSecret string `json:"shared_secret"`
	Encryptions  []struct {
		Aad string `json:"aad"`
		Ct  string `json:"ct"`
		Pt  string `json:"pt"`
	} `json:"encryptions"`
}

func loadXWingVector(t *testing.T) (v xwingVector) {
	b, err := os.ReadFile("testdata/xwing-hpke-pq.json")
	if err == nil {
		err = json.Unmarshal(b, &v)
	}
	if err != nil {
		t.Fatal(err)
	}
	return v
}

func TestXWingVectorGo(t *testing.T) {
	v := loadXWingVector(t)
	s := boxSuites[pqSuite]
	if v.KEM != s.KEM.ID() {
		t.Fatalf("vector is KEM %#04x, suite 3 is %#04x", v.KEM, s.KEM.ID())
	}
	sk, err := s.KEM.NewPrivateKey(unhex(v.SkRm))
	must(t, err)
	if !bytes.Equal(sk.PublicKey().Bytes(), unhex(v.PkRm)) {
		t.Fatal("pkRm mismatch: seed expansion differs from the draft")
	}
	r, err := hpke.NewRecipient(unhex(v.Enc), sk, hpke.HKDFSHA256(), hpke.ChaCha20Poly1305(), unhex(v.Info))
	must(t, err)
	for i, e := range v.Encryptions {
		pt, err := r.Open(unhex(e.Aad), unhex(e.Ct))
		if err != nil || !bytes.Equal(pt, unhex(e.Pt)) {
			t.Fatalf("encryption %d: %v", i, err)
		}
	}
}

// hpke-js implements X-Wing from draft-connolly-cfrg-xwing-kem-06; Go from
// draft-ietf-hpke-pq. They must agree on everything a box depends on: the
// public key a seed expands to, and the shared secret for an enc.
// DeriveKeyPair(ikm) is the one place they differ (hpke-js: SHAKE256(ikm),
// the X-Wing draft; Go: HPKE's labeled derive, the HPKE draft). prfect never
// calls it, since keys come from 32 random bytes, so it is only reported.
const xwingVectorJS = `
import { SUITES } from "./web/crypto.js";
import { readFileSync } from "node:fs";
const v = JSON.parse(readFileSync("testdata/xwing-hpke-pq.json", "utf8"));
const hex = (s) => Uint8Array.from(s.match(/../g) ?? [], (b) => parseInt(b, 16));
const H = (b) => Buffer.from(new Uint8Array(b)).toString("hex");
const kem = SUITES[3].cs.kem;
const kp = await kem.generateKeyPairDerand(hex(v.skRm));
const pk = H(await kem.serializePublicKey(kp.publicKey));
const ss = H(await kem.decap({ recipientKey: kp, enc: hex(v.enc) }));
const derived = H(await kem.serializePrivateKey((await kem.deriveKeyPair(hex(v.ikmR))).privateKey));
console.log(JSON.stringify({ kem: kem.id, pk: pk === v.pkRm, ss: ss === v.shared_secret, deriveMatches: derived === v.skRm }));
`

func TestXWingVectorJS(t *testing.T) {
	if _, err := exec.LookPath("node"); err != nil {
		t.Skip("node not installed")
	}
	out, err := exec.Command("node", "--input-type=module", "-e", xwingVectorJS).CombinedOutput()
	if err != nil {
		t.Fatalf("node: %v\n%s", err, out)
	}
	var r struct {
		KEM           uint16
		PK, SS        bool
		DeriveMatches bool
	}
	if err := json.Unmarshal(out, &r); err != nil {
		t.Fatalf("%v: %s", err, out)
	}
	if r.KEM != 0x647a || !r.PK || !r.SS {
		t.Fatalf("hpke-js disagrees with the draft-ietf-hpke-pq X-Wing vector: %+v", r)
	}
	if !r.DeriveMatches {
		t.Log("hpke-js DeriveKeyPair still follows the X-Wing draft, not draft-ietf-hpke-pq (unused by prfect)")
	}
}

// testdata/xwing-prfect-box.json is one prfect suite-3 box, frozen: a seed,
// its public key, and a box Go sealed to it. Both sides must keep opening it,
// so a library update that changed the combiner or the key schedule would
// fail here instead of stranding stored boxes. PRFECT_REGEN_VECTORS=1
// rewrites it (never needed unless suite 3 itself changes, which it must not:
// a change is suite 4).
type xwingFixture struct {
	Note    string `json:"_note"`
	Seed    string `json:"seed"`
	Pub     string `json:"pub"`
	Box     string `json:"box"`
	Name    string `json:"name"`
	Content string `json:"content"`
}

func loadXWingFixture(t *testing.T) xwingFixture {
	const path = "testdata/xwing-prfect-box.json"
	if os.Getenv("PRFECT_REGEN_VECTORS") == "1" {
		sk, err := boxSuites[pqSuite].KEM.GenerateKey()
		must(t, err)
		seed, _ := sk.Bytes()
		content := "sealed once, opened forever"
		box, err := seal(boxSuites[pqSuite], sk.PublicKey().Bytes(), SealMeta{Name: "frozen.txt", Size: len(content)}, []byte(content))
		must(t, err)
		f := xwingFixture{"A prfect suite-3 (X-Wing) box sealed by Go crypto/hpke; see TestXWingFixture in pq_test.go. Hex.",
			bhex(seed), bhex(sk.PublicKey().Bytes()), bhex(box), "frozen.txt", content}
		b, _ := json.MarshalIndent(f, "", "  ")
		must(t, os.WriteFile(path, append(b, '\n'), 0o644))
	}
	var f xwingFixture
	b, err := os.ReadFile(path)
	must(t, err)
	must(t, json.Unmarshal(b, &f))
	return f
}

func bhex(b []byte) string { return hex.EncodeToString(b) }

const xwingFixtureJS = `
import * as C from "./web/crypto.js";
import { readFileSync } from "node:fs";
const f = JSON.parse(readFileSync("testdata/xwing-prfect-box.json", "utf8"));
const hex = (s) => Uint8Array.from(s.match(/../g) ?? [], (b) => parseInt(b, 16));
const priv = await C.SUITES[3].cs.kem.deserializePrivateKey(hex(f.seed));
const r = await C.open(priv, hex(f.pub), hex(f.box));
const { suite, secret } = await C.boxSecret(priv, hex(f.pub), hex(f.box));
console.log(JSON.stringify({ name: r.meta.name, content: new TextDecoder().decode(r.content), suite, secret: C.b64u.encode(secret) }));
`

func TestXWingFixture(t *testing.T) {
	f := loadXWingFixture(t)
	sk, err := boxSuites[pqSuite].KEM.NewPrivateKey(unhex(f.Seed))
	must(t, err)
	if bhex(sk.PublicKey().Bytes()) != f.Pub {
		t.Fatal("seed no longer expands to the frozen public key")
	}
	meta, pt, err := open(sk, unhex(f.Box))
	if err != nil || meta.Name != f.Name || string(pt) != f.Content {
		t.Fatalf("Go can't open the frozen suite-3 box: %v", err)
	}
	if _, err := exec.LookPath("node"); err != nil {
		t.Skip("node not installed")
	}
	out, err := exec.Command("node", "--input-type=module", "-e", xwingFixtureJS).CombinedOutput()
	if err != nil {
		t.Fatalf("node: %v\n%s", err, out)
	}
	var r struct {
		Name, Content, Secret string
		Suite                 byte
	}
	if err := json.Unmarshal(out, &r); err != nil {
		t.Fatalf("%v: %s", err, out)
	}
	if r.Name != f.Name || r.Content != f.Content || r.Suite != 3 {
		t.Fatalf("hpke-js can't open the frozen suite-3 box: %+v", r)
	}
	// Remote open: the secret hpke-js decapsulates runs through Go's key schedule.
	ss, _ := unb64u(r.Secret)
	if _, pt, err := openWithSecret(unhex(f.Box), ss); err != nil || string(pt) != f.Content {
		t.Fatalf("openWithSecret on the frozen box: %v", err)
	}
}

// wrapXWingSeed is the Go mirror of newAccountKey(amk, 3) in crypto.js: the
// seed, AES-GCM under the master key with AAD prfect/v3/account-priv. The
// server never does this (it never holds a private key); the test checks
// both sides agree on the format.
func wrapXWingSeed(amk, seed []byte) []byte {
	b, _ := aes.NewCipher(amk)
	g, _ := cipher.NewGCM(b)
	iv := make([]byte, 12)
	rand.Read(iv)
	return g.Seal(iv, iv, seed, []byte("prfect/v3/account-priv"))
}

func unwrapXWingSeed(amk, wrapped []byte) ([]byte, error) {
	b, _ := aes.NewCipher(amk)
	g, _ := cipher.NewGCM(b)
	return g.Open(nil, wrapped[:12], wrapped[12:], []byte("prfect/v3/account-priv"))
}

// Go <-> web/crypto.js for suite 3, both ways, plus the private-key format,
// the keyring, labels, remote open's secret and the device cache's wrapping.
const xwingInteropJS = `
import * as C from "./web/crypto.js";
const e = C.b64u.encode, d = C.b64u.decode;
const [amkRaw, wrapped, pub, goBox, otherPub] = process.argv.slice(1).map(d);
const amk = await crypto.subtle.importKey("raw", amkRaw, "AES-GCM", true, ["encrypt", "decrypt"]);
const p256 = await C.newAccountKey(amk, 2);
const keys = [
  { kid: 1, suite: 2, pub: e(p256.pub), wrappedPriv: e(p256.wrappedPriv), retired: null },
  { kid: 2, suite: 3, pub: e(pub), wrappedPriv: e(wrapped), retired: null },
];
const ring = await C.openKeyring(amk, keys, p256.pub);
const fromGo = await C.openAny(ring, goBox);
const jsBox = await C.seal(pub, { name: "from-js.txt", size: 2 }, new TextEncoder().encode("pq"), 3);
const label = await C.openLabelAny(ring, await C.sealLabel(pub, { title: "pq title" }, 3));
const { suite, secret } = await C.boxSecret(fromGo.key.priv, fromGo.key.pub, goBox);

// A wrapped seed paired with someone else's public key is refused (the
// server can't swap the key the tab vouches for), and skipped if not the default.
const warns = [];
console.warn = (m) => warns.push(m);
const swapped = await C.openKeyring(amk, [keys[0], { ...keys[1], pub: e(otherPub) }], p256.pub);
let swapThrows = false;
try { await C.openAccount(amk, wrapped, 3, otherPub); } catch { swapThrows = true; }

// A fresh suite-3 key from the browser, for Go to unwrap.
const k3 = await C.newAccountKey(amk, 3);

// Device cache (docs/DEVICE-CACHE.md): sealed under K from half ‖ share, with
// no key bytes and no CryptoKey in the record, and it comes back.
const user = "alice";
const rawRing = await C.openKeyring(amk, keys, p256.pub, { raw: true });
const seedBytes = rawRing.find((k) => k.suite === 3).raw.slice();
const pkcs8 = rawRing.find((k) => k.suite === 2).raw.slice();
const at = pkcs8.findIndex((b, i) => b === 0x04 && pkcs8[i + 1] === 0x20 && pkcs8[i - 1] === 0x01); // ECPrivateKey: version 1, then OCTET STRING (32): the scalar
const scalar = pkcs8.slice(at + 2, at + 34);
const macBits = await C.deviceMacBits(amk);
const macCopy = macBits.slice();
const half = C.newCacheHalf(), share = crypto.getRandomValues(new Uint8Array(32));
const K = await C.cacheWrapKey(half, share, user);
const rec = { v: C.CACHE_VERSION, half, pub: p256.pub, keys: [], mac: await C.sealCacheMac(K, user, macBits) };
for (const k of rawRing) rec.keys.push(await C.sealCacheEntry(K, user, k));
C.dropRaw(rawRing);
const cloned = structuredClone(rec);
const bytesIn = (o, needle) => JSON.stringify(o, (_, v) => v instanceof Uint8Array ? [...v].join(",") : v).includes([...needle].join(","));
const leaks = [seedBytes, scalar, macCopy].some((n) => bytesIn(cloned, n)) || JSON.stringify(cloned).includes("CryptoKey");
const dropped = rawRing.every((k) => !("raw" in k));
const back = await C.openCache(K, user, cloned);
const reopened = await C.openAny(back.ring, goBox);
const macWorks = await C.verifyDevice(back.macKey, { id: "d", label: "l", storage: "file", pub: new Uint8Array(65),
  mac: await C.deviceMac(await C.deviceMacKey(amk), { id: "d", label: "l", storage: "file", pub: new Uint8Array(65) }) });
// The wrong share, or another user's name, opens nothing.
let wrongShare = false, wrongUser = false;
try { await C.openCache(await C.cacheWrapKey(half, crypto.getRandomValues(new Uint8Array(32)), user), user, cloned); } catch { wrongShare = true; }
try { await C.openCache(await C.cacheWrapKey(half, share, "mallory"), "mallory", cloned); } catch { wrongUser = true; }
const seedKeyExtractable = K.extractable;

console.log(JSON.stringify({
  fromGo: new TextDecoder().decode(fromGo.content), kid: fromGo.key.kid, jsBox: e(jsBox), label: label.title,
  suite, secret: e(secret), swappedSuites: swapped.map((k) => k.suite), warned: warns.length === 1, swapThrows,
  k3pub: e(k3.pub), k3wrapped: e(k3.wrappedPriv), k3suite: k3.suite, wrappedLen: k3.wrappedPriv.length,
  leaks, dropped, reopened: reopened.key.kid, seedKeyExtractable, macWorks, wrongShare, wrongUser,
  active: C.activeKey(ring, 3)?.kid, boxSuite: C.boxSuite(jsBox),
}));
`

func TestInteropXWing(t *testing.T) {
	if _, err := exec.LookPath("node"); err != nil {
		t.Skip("node not installed")
	}
	s := boxSuites[pqSuite]
	amk := make([]byte, 32)
	rand.Read(amk)
	sk, err := s.KEM.GenerateKey()
	must(t, err)
	seed, _ := sk.Bytes()
	pub := sk.PublicKey().Bytes()
	other, _ := s.KEM.GenerateKey()
	goBox, err := seal(s, pub, SealMeta{Name: "from-go.txt"}, []byte("hello, post-quantum"))
	must(t, err)
	enc := base64.RawURLEncoding.EncodeToString
	out, err := exec.Command("node", "--input-type=module", "-e", xwingInteropJS,
		enc(amk), enc(wrapXWingSeed(amk, seed)), enc(pub), enc(goBox), enc(other.PublicKey().Bytes())).CombinedOutput()
	if err != nil {
		t.Fatalf("node: %v\n%s", err, out)
	}
	var r struct {
		FromGo, JsBox, Label, Secret, K3pub, K3wrapped string
		Kid, Reopened, Active                          int64
		Suite, K3suite, BoxSuite                       byte
		SwappedSuites                                  []int
		Warned, SwapThrows, Leaks, SeedKeyExtractable  bool
		Dropped, MacWorks, WrongShare, WrongUser       bool
		WrappedLen                                     int
	}
	if err := json.Unmarshal(out, &r); err != nil {
		t.Fatalf("%v: %s", err, out)
	}
	if r.FromGo != "hello, post-quantum" || r.Kid != 2 || r.Label != "pq title" || r.Active != 2 {
		t.Fatalf("JS opening Go's suite-3 box: %+v", r)
	}
	jsBox, _ := unb64u(r.JsBox)
	if jsBox[0] != 3 || r.BoxSuite != 3 || len(jsBox) != s.MinBox()+4+len(`{"name":"from-js.txt","size":2}`)+2 {
		t.Fatalf("JS suite-3 box shape: %d bytes", len(jsBox))
	}
	meta, pt, err := open(sk, jsBox)
	if err != nil || string(pt) != "pq" || meta.Name != "from-js.txt" {
		t.Fatalf("Go opening JS's suite-3 box: %v", err)
	}
	ss, _ := unb64u(r.Secret)
	if _, pt, err := openWithSecret(goBox, ss); r.Suite != 3 || err != nil || string(pt) != "hello, post-quantum" {
		t.Fatalf("remote open of a suite-3 box: %v", err)
	}
	if ints64(r.SwappedSuites) != "[2]" || !r.Warned || !r.SwapThrows {
		t.Fatalf("a mismatched suite-3 public key was accepted: %+v", r)
	}
	// The browser's key format, opened the Go way.
	w, _ := unb64u(r.K3wrapped)
	seed3, err := unwrapXWingSeed(amk, w)
	if err != nil || len(seed3) != 32 || r.K3suite != 3 || r.WrappedLen != 12+32+16 {
		t.Fatalf("suite-3 private key format: %v len %d", err, len(seed3))
	}
	k3, err := s.KEM.NewPrivateKey(seed3)
	must(t, err)
	if b64u(k3.PublicKey().Bytes()) != r.K3pub {
		t.Fatal("the browser's X-Wing seed expands to a different public key in Go")
	}
	if r.Leaks || r.SeedKeyExtractable || r.Reopened != 2 || !r.Dropped || !r.MacWorks {
		t.Fatalf("device cache: leaks=%v extractable=%v reopened=%d raw dropped=%v device-check key=%v", r.Leaks, r.SeedKeyExtractable, r.Reopened, r.Dropped, r.MacWorks)
	}
	if !r.WrongShare || !r.WrongUser {
		t.Fatalf("device cache opened with the wrong share (%v) or for another user (%v)", !r.WrongShare, !r.WrongUser)
	}
}

func ints64(v []int) string { b, _ := json.Marshal(v); return string(b) }

// The server takes a suite-3 box only once the account has a suite-3 key,
// keeps an item's suite across saves and renames, and wants labels in the
// item's suite.
func TestPQUploadRules(t *testing.T) {
	st, err := OpenStore(filepath.Join(t.TempDir(), "pq.db"))
	must(t, err)
	blobs, err := NewFileStore(t.TempDir())
	must(t, err)
	srv, err := NewServer(st, blobs, "localhost", []string{"http://localhost"})
	must(t, err)
	hs := httptest.NewServer(srv.Routes())
	defer hs.Close()
	u, priv := setupUser(t, st, "alice")
	must(t, st.AddToken(u.ID, "ingest", "prf_pq"))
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
	enc := base64.RawURLEncoding.EncodeToString
	s2, s3 := boxSuites[2], boxSuites[pqSuite]
	pub2 := priv.PublicKey().Bytes()
	xk, _ := s3.KEM.GenerateKey()
	pub3 := xk.PublicKey().Bytes()
	box := func(s *BoxSuite, pub []byte, name string) []byte {
		b, _ := seal(s, pub, SealMeta{Name: name}, []byte(name))
		return b
	}
	label := func(s *BoxSuite, pub []byte, title string) string {
		b, _ := sealLabel(s, pub, ItemLabel{Title: title, Kind: "file"})
		return enc(b)
	}

	if code, _ := do("POST", "/api/blobs", box(s3, pub3, "early")); code != 400 {
		t.Fatalf("suite-3 box before the account has a suite-3 key: %d", code)
	}
	amk := make([]byte, 32)
	rand.Read(amk)
	seed, _ := xk.Bytes()
	body, _ := json.Marshal(map[string]any{"suite": 3, "pub": enc(pub3), "wrappedPriv": enc(wrapXWingSeed(amk, seed)), "makeDefault": false})
	if code, b := do("POST", "/api/account/keys", body); code != 200 {
		t.Fatalf("adding the suite-3 key: %d %s", code, b)
	}
	u, _ = st.UserByID(u.ID)
	if u.AccountSuite != 2 || !bytes.Equal(u.AccountPub, pub2) || u.ActiveKey(3) == nil {
		t.Fatal("opting in must not change the default suite or key")
	}

	// Labels must match their item's suite, both ways.
	if code, _ := do("POST", "/api/blobs", box(s3, pub3, "a"), "X-Prfect-Label", label(s2, pub2, "a")); code != 400 {
		t.Fatalf("suite-3 item with a suite-2 label: %d", code)
	}
	if code, _ := do("POST", "/api/blobs", box(s2, pub2, "b"), "X-Prfect-Label", label(s3, pub3, "b")); code != 400 {
		t.Fatalf("suite-2 item with a suite-3 label: %d", code)
	}
	var made struct{ ID int64 }
	code, b := do("POST", "/api/blobs", box(s3, pub3, "pq"), "X-Prfect-Label", label(s3, pub3, "pq"))
	json.Unmarshal(b, &made)
	if code != 200 {
		t.Fatalf("suite-3 upload once enabled: %d %s", code, b)
	}
	pqID := made.ID
	code, b = do("POST", "/api/blobs", box(s2, pub2, "classic"), "X-Prfect-Label", label(s2, pub2, "classic"))
	json.Unmarshal(b, &made)
	if code != 200 {
		t.Fatalf("suite-2 upload still works: %d", code)
	}
	classicID := made.ID
	// Ingest tokens may write suite 3 too.
	req, _ := http.NewRequest("POST", hs.URL+"/api/blobs", bytes.NewReader(box(s3, pub3, "ingest")))
	req.Header.Set("Authorization", "Bearer prf_pq")
	req.Header.Set("X-Prfect-Label", label(s3, pub3, "ingest"))
	if resp, err := http.DefaultClient.Do(req); err != nil || resp.StatusCode != 200 {
		t.Fatalf("token suite-3 upload: %v %v", err, resp.Status)
	}

	// Saves keep the suite: no downgrade, no upgrade.
	put := func(id int64, b []byte) int {
		c, _ := do("PUT", "/api/blobs/"+itoa(id), b, "If-Match", "*")
		return c
	}
	if c := put(pqID, box(s2, pub2, "downgrade")); c != 400 {
		t.Fatalf("suite-3 item saved as suite 2: %d", c)
	}
	if c := put(classicID, box(s3, pub3, "upgrade")); c != 400 {
		t.Fatalf("suite-2 item saved as suite 3: %d", c)
	}
	if c := put(pqID, box(s3, pub3, "v2")); c != 200 {
		t.Fatalf("suite-3 save: %d", c)
	}
	// Renames keep it too.
	patch := func(id int64, l string) int {
		body, _ := json.Marshal(map[string]string{"label": l})
		c, _ := do("PATCH", "/api/blobs/"+itoa(id), body)
		return c
	}
	if c := patch(pqID, label(s2, pub2, "renamed")); c != 400 {
		t.Fatalf("suite-3 item relabeled with suite 2: %d", c)
	}
	if c := patch(classicID, label(s3, pub3, "renamed")); c != 400 {
		t.Fatalf("suite-2 item relabeled with suite 3: %d", c)
	}
	if c := patch(pqID, label(s3, pub3, "renamed")); c != 200 {
		t.Fatalf("suite-3 rename: %d", c)
	}

	// /api/pubkey: default unchanged, the suite-3 key listed for --pq.
	code, b = do("GET", "/api/pubkey", nil)
	var pk struct {
		Suite byte
		Keys  []pubKeyEntry
	}
	json.Unmarshal(b, &pk)
	if code != 200 || pk.Suite != 2 || !bytes.Equal(listedKey(pk.Keys, 3), pub3) || !bytes.Equal(listedKey(pk.Keys, 2), pub2) {
		t.Fatalf("pubkey: %d %s", code, b)
	}
}

func itoa(n int64) string { b, _ := json.Marshal(n); return string(b) }

// How `prfect upload` authenticates the suite-3 key (pq.go).
func TestPQKeyChoice(t *testing.T) {
	xk, _ := boxSuites[pqSuite].KEM.GenerateKey()
	pub := xk.PublicKey().Bytes()
	evil, _ := boxSuites[pqSuite].KEM.GenerateKey()
	evilPub := evil.PublicKey().Bytes()
	fp := fingerprint(pub)

	// Trusted device.
	asked := 0
	tab := func(k []byte) func() ([]byte, error) { return func() ([]byte, error) { asked++; return k, nil } }
	dev := &deviceConfig{}
	if _, _, err := pqKeyForDevice(dev, nil, tab(pub)); err == nil || !strings.Contains(err.Error(), "no post-quantum key yet") {
		t.Fatalf("no suite-3 key: %v", err)
	}
	if _, _, err := pqKeyForDevice(dev, evilPub, tab(pub)); err == nil || !strings.Contains(err.Error(), "REFUSING") || dev.PQPub != "" {
		t.Fatalf("server listing a key the tab doesn't hold: %v", err)
	}
	if got, changed, err := pqKeyForDevice(dev, pub, tab(pub)); err != nil || !changed || !bytes.Equal(got, pub) || dev.PQPub != b64u(pub) {
		t.Fatalf("first confirmation: %v", err)
	}
	asked = 0
	if got, changed, err := pqKeyForDevice(dev, pub, tab(evilPub)); err != nil || changed || !bytes.Equal(got, pub) || asked != 0 {
		t.Fatalf("pinned key should be used without asking: %v asked=%d", err, asked)
	}
	// The server now lists another key: ask again, and refuse unless the tab agrees.
	if _, _, err := pqKeyForDevice(dev, evilPub, tab(pub)); err == nil || asked != 1 || dev.PQPub != b64u(pub) {
		t.Fatalf("swapped listing: %v", err)
	}

	// Token ingest: never trust on first use.
	pins := tokenPins{}
	noRots := func() ([]Rotation, error) { return nil, nil }
	tok := func(pin string, listed []byte) (bool, error) {
		_, changed, _, err := pqKeyForToken(pins, "k#3", pin, listed, nil, noRots)
		return changed, err
	}
	if _, err := tok("", pub); err == nil || !strings.Contains(err.Error(), "--pq-pin") {
		t.Fatalf("token without --pq-pin: %v", err)
	}
	if _, err := tok(fingerprint(evilPub), pub); err == nil || !strings.Contains(err.Error(), "REFUSING") {
		t.Fatalf("--pq-pin mismatch: %v", err)
	}
	if changed, err := tok(fp, pub); err != nil || !changed || pins["k#3"] != fp {
		t.Fatalf("--pq-pin match: %v", err)
	}
	if changed, err := tok("", pub); err != nil || changed {
		t.Fatalf("pinned: %v", err)
	}
	if _, err := tok("", evilPub); err == nil || !strings.Contains(err.Error(), "changed") {
		t.Fatalf("pinned key swapped: %v", err)
	}
	if _, _, _, err := pqKeyForToken(pins, "k#3", "", nil, nil, noRots); err != errPQOff {
		t.Fatalf("token, no suite-3 key: %v", err)
	}
}

// tabLink.pqKey over the pairing channel's ciphers, against a stand-in relay.
func TestPairPQKey(t *testing.T) {
	z := make([]byte, 32)
	keys, err := derivePairKeys(pairTranscript{ID: "pair-id", DevicePub: []byte("d"), CLIPub: []byte("c"), TabPub: []byte("t"), Account: []byte("a")},
		pairSecrets{Ephemeral: z, Static: z, PQEphemeral: z, PQAccount: z})
	must(t, err)
	xk, _ := boxSuites[pqSuite].KEM.GenerateKey()
	pub := xk.PublicKey().Bytes()
	run := func(reply pairMsg) ([]byte, error) {
		tabIn, tabOut := newPairCipher(keys.cliToTab, keys.th), newPairCipher(keys.tabToCli, keys.th)
		var asked pairMsg
		hs := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.Method == "POST" {
				var wire pairWire
				json.NewDecoder(r.Body).Decode(&wire)
				if err := tabIn.open(wire, &asked); err != nil {
					t.Errorf("tab couldn't open the CLI's message: %v", err)
				}
				w.Write([]byte("{}"))
				return
			}
			json.NewEncoder(w).Encode(map[string]any{"messages": []pairWire{tabOut.seal(reply)}})
		}))
		defer hs.Close()
		link := &tabLink{c: &pairClient{server: hs.URL, token: "dev_x", id: "pair-id"},
			out: newPairCipher(keys.cliToTab, keys.th), in: newPairCipher(keys.tabToCli, keys.th)}
		got, err := link.pqKey()
		if asked.Type != "pqkey" {
			t.Errorf("CLI asked %q", asked.Type)
		}
		return got, err
	}
	if got, err := run(pairMsg{Type: "pqkey", Suite: 3, Pub: b64u(pub)}); err != nil || !bytes.Equal(got, pub) {
		t.Fatalf("pqkey: %v", err)
	}
	if _, err := run(pairMsg{Type: "deny", Reason: "post-quantum boxes aren't enabled"}); err == nil || !strings.Contains(err.Error(), "aren't enabled") {
		t.Fatalf("deny: %v", err)
	}
	if _, err := run(pairMsg{Type: "pqkey", Suite: 3, Pub: b64u(pub[:65])}); err == nil {
		t.Fatal("accepted a malformed suite-3 key")
	}
}

// Rotating the post-quantum key: the tab MACs "old Q → new Q" for each
// follower, the server stores it against the active suite-3 key (not the
// default), a device follows at sign-in and a token at upload, and neither
// follows a statement the server made up.
func TestPQKeyRotation(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("XDG_CONFIG_HOME", home)
	s := newTestServer(t)
	srv := s.ts.URL
	u, _ := setupUser(t, s.store, "alice")
	must(t, s.store.AddSession("alice", u.ID))
	devID, devKey := enrollDevice(t, s, "alice")
	var tok struct{ Token, ID string }
	if code := s.do("POST", "/api/tokens", "alice", map[string]any{"label": "cron"}, &tok); code != 200 {
		t.Fatalf("token: %d", code)
	}
	macKey := make([]byte, 32)
	rand.Read(macKey)
	dF, tF := followKeyFor(macKey, "device:"+devID), followKeyFor(macKey, "token:"+tok.ID)
	xwing := func() []byte { k, _ := boxSuites[pqSuite].KEM.GenerateKey(); return k.PublicKey().Bytes() }
	add := func(body map[string]any) int {
		body["suite"], body["wrappedPriv"] = 3, b64u(wrapped())
		return s.do("POST", "/api/account/keys", "alice", body, nil)
	}
	q1 := xwing()
	if code := add(map[string]any{"pub": b64u(q1), "rotation": map[string]any{"oldPub": b64u(u.AccountPub), "at": 1, "macs": map[string]string{}}}); code != 409 {
		t.Fatalf("rotated a suite-3 key the account doesn't have: %d", code)
	}
	if code := add(map[string]any{"pub": b64u(q1)}); code != 200 {
		t.Fatalf("add the suite-3 key: %d", code)
	}
	rotate := func(old []byte, mac func(newPub []byte, at int64) map[string]string) ([]byte, int) {
		q := xwing()
		at := time.Now().Unix()
		return q, add(map[string]any{"pub": b64u(q), "rotation": map[string]any{"oldPub": b64u(old), "at": at, "macs": mac(q, at)}})
	}
	honest := func(from []byte) func([]byte, int64) map[string]string {
		return func(q []byte, at int64) map[string]string {
			return map[string]string{"device:" + devID: b64u(rotationMAC(dF, 3, from, 3, q, at)), "token:" + tok.ID: b64u(rotationMAC(tF, 3, from, 3, q, at))}
		}
	}
	if _, code := rotate(u.AccountPub, honest(u.AccountPub)); code != 409 {
		t.Fatalf("a suite-3 rotation from the P-256 key: %d", code)
	}
	q2, code := rotate(q1, honest(q1))
	if u2, _ := s.store.UserByID(u.ID); code != 200 || !bytes.Equal(u2.AccountPub, u.AccountPub) || !bytes.Equal(u2.ActiveKey(3).Pub, q2) {
		t.Fatalf("rotate the suite-3 key: %d (the default must stay put)", code)
	}

	// The default rotates within its suite: a suite-3 key never takes it over.
	if code := add(map[string]any{"pub": b64u(xwing()), "makeDefault": true, "rotation": map[string]any{"oldPub": b64u(u.AccountPub), "at": 1, "macs": map[string]string{}}}); code != 409 {
		t.Fatalf("a rotation moved the default to suite 3: %d", code)
	}

	// The device pinned q1 at enrollment, and follows to q2 when it signs in.
	b, _ := json.Marshal(keyFile{"file", devKey.Public(), mustPKCS8(t, devKey)})
	keyPath := home + "/dev.key"
	must(t, writeFile(keyPath, b))
	must(t, saveDevices(map[string]*deviceConfig{srv: {ID: devID, User: "alice", KeyFile: keyPath, Storage: "file",
		AccountPub: b64u(u.AccountPub), Suite: 2, PQPub: b64u(q1), Follow: b64u(dF)}}))
	if d, _, _, err := deviceSession(srv); err != nil || d.PQPub != b64u(q2) || loadDevices()[srv].PQPub != b64u(q2) {
		t.Fatalf("device didn't follow a verified suite-3 rotation: %v", err)
	}

	// The token pinned q1 with --pq-pin, and follows at its next upload.
	rots := func() ([]Rotation, error) {
		var l rotationList
		if code := s.do("GET", "/api/account/rotations", tok.Token, nil, &l); code != 200 {
			return nil, fmt.Errorf("rotations: %d", code)
		}
		return l.Rotations, nil
	}
	pins := tokenPins{"k#3": fingerprint(q1)}
	if got, changed, n, err := pqKeyForToken(pins, "k#3", "", q2, tF, rots); err != nil || !changed || n != 1 || !bytes.Equal(got, q2) || pins["k#3"] != fingerprint(q2) {
		t.Fatalf("token didn't follow: %v %d", err, n)
	}
	if _, _, _, err := pqKeyForToken(pins, "k#3", fingerprint(q1), q2, tF, rots); err != nil {
		t.Fatalf("the old --pq-pin from a cron line, after following: %v", err)
	}
	if _, _, _, err := pqKeyForToken(tokenPins{"k#3": fingerprint(q1)}, "k#3", "", q2, nil, rots); err == nil || !strings.Contains(err.Error(), "post-quantum key changed") || !strings.Contains(err.Error(), "--pq-pin") {
		t.Fatalf("a token without its hand-off key followed a rotation, or the refusal names the wrong key: %v", err)
	}

	// A statement nobody with the hand-off key made: neither follows.
	forge := func([]byte, int64) map[string]string {
		return map[string]string{"device:" + devID: b64u(make([]byte, 32)), "token:" + tok.ID: b64u(make([]byte, 32))}
	}
	q3, code := rotate(q2, forge)
	if code != 200 {
		t.Fatalf("rotate: %d", code)
	}
	if d, _, _, err := deviceSession(srv); err != nil || d.PQPub != b64u(q2) {
		t.Fatalf("device followed a forged suite-3 rotation (or failed outright): %v", err)
	}
	if _, _, _, err := pqKeyForToken(pins, "k#3", "", q3, tF, rots); err == nil || !strings.Contains(err.Error(), "REFUSING") {
		t.Fatalf("token followed a forged suite-3 rotation: %v", err)
	}
}
