package main

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/ecdh"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
)

// The Go half of remote open (key schedule from a bare shared secret) must
// reproduce the RFC 9180 vector's first encryption.
func TestHPKEKeyScheduleVector(t *testing.T) {
	v := loadVector(t)
	var raw struct {
		SharedSecret string `json:"shared_secret"`
	}
	vb, err := os.ReadFile("testdata/p256-sha256-aes256gcm.json")
	must(t, err)
	must(t, json.Unmarshal(vb, &raw))
	s := *boxSuites[2]
	s.Info = unhex(v.Info) // the vector's info, not ours
	key, nonce, err := hpkeKeyNonce(&s, unhex(raw.SharedSecret))
	if err != nil {
		t.Fatal(err)
	}
	e := v.Encryptions[0] // sequence 0: nonce = base_nonce
	blk, _ := aes.NewCipher(key)
	g, _ := cipher.NewGCM(blk)
	pt, err := g.Open(nil, nonce, unhex(e.Ct), unhex(e.Aad))
	if err != nil || !bytes.Equal(pt, unhex(e.Pt)) {
		t.Fatalf("key schedule disagrees with RFC 9180: %v", err)
	}
}

func newFileKey(t *testing.T) *fileKey {
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	must(t, err)
	return &fileKey{k}
}

// web/pair.js + web/crypto.js against pair.go: Go plays the CLI (and fixes
// the tab's ephemeral key so one run checks both directions), Node plays the
// tab with a non-extractable account key, as the app does.
const pairJS = `
import * as C from "./web/crypto.js";
import * as P from "./web/pair.js";
const d = C.b64u.decode;
const [acctPkcs8, acctPub, box, tabPkcs8, incomingJSON, m0] = process.argv.slice(1);
const priv = await crypto.subtle.importKey("pkcs8", d(acctPkcs8), { name: "ECDH", namedCurve: "P-256" }, false, ["deriveBits"]);
const x = P.decodeIncoming(JSON.parse(incomingJSON));

// The vault MACs the device record at approval; a tampered record must fail.
const newAmk = () => crypto.subtle.generateKey({ name: "AES-GCM", length: 256 }, true, ["encrypt"]);
const macKey = await C.deviceMacKey(await newAmk());
x.device.mac = await C.deviceMac(macKey, x.device);
const verified = await P.verifyIncoming(macKey, x);
const relabeled = await P.verifyIncoming(macKey, { ...x, device: { ...x.device, label: "evil" } });
const otherVault = await P.verifyIncoming(await C.deviceMacKey(await newAmk()), x);
const swappedKey = await P.verifyIncoming(macKey, { ...x, cliPub: x.device.pub });

// Tab side of the handshake, with the ephemeral key Go chose.
const tab = await crypto.subtle.importKey("pkcs8", d(tabPkcs8), { name: "ECDH", namedCurve: "P-256" }, true, ["deriveBits"]);
const jwk = await crypto.subtle.exportKey("jwk", tab);
const tabPub = new Uint8Array(await crypto.subtle.exportKey("raw",
  await crypto.subtle.importKey("jwk", { kty: jwk.kty, crv: jwk.crv, x: jwk.x, y: jwk.y }, { name: "ECDH", namedCurve: "P-256" }, true, [])));
const cli = await crypto.subtle.importKey("raw", x.cliPub, { name: "ECDH", namedCurve: "P-256" }, false, []);
const eph = new Uint8Array(await crypto.subtle.deriveBits({ name: "ECDH", public: cli }, tab, 256));
const stat = new Uint8Array(await crypto.subtle.deriveBits({ name: "ECDH", public: cli }, priv, 256));
const k = await P.deriveKeys(x.id, x.device.pub, x.cliPub, tabPub, d(acctPub), eph, stat);
const req = await P.openMsg(k.fromCli, k.th, 0, JSON.parse(m0));
let replayed = false;
try { await P.openMsg(k.fromCli, k.th, 1, JSON.parse(m0)); replayed = true; } catch {}
const { suite, secret } = await C.boxSecret(priv, d(acctPub), d(box));
const reply = await P.sealMsg(k.toCli, k.th, 0, { type: "key", id: req.id, suite, secret: C.b64u.encode(secret) });
console.log(JSON.stringify({ proof: C.b64u.encode(k.proof), verified, relabeled, otherVault, swappedKey, req, replayed, reply,
  enroll: P.parseEnrollLink("#enroll=abcdefghijklmnop.0123456789abcdef0123"), badEnroll: P.parseEnrollLink("#enroll=x.y") }));
`

func TestPairInteropWithBrowser(t *testing.T) {
	if _, err := exec.LookPath("node"); err != nil {
		t.Skip("node not installed")
	}
	acct, _ := ecdh.P256().GenerateKey(rand.Reader)
	acctPKCS8, _ := x509.MarshalPKCS8PrivateKey(acct)
	acctPub := acct.PublicKey().Bytes()
	box, err := seal(boxSuites[2], acctPub, SealMeta{Name: "secret-plan.txt"}, []byte("opened without the key"))
	must(t, err)

	devKey := newFileKey(t)
	cli, _ := ecdh.P256().GenerateKey(rand.Reader)
	tab, _ := ecdh.P256().GenerateKey(rand.Reader)
	tabPKCS8, _ := x509.MarshalPKCS8PrivateKey(tab)
	devID, pairID := "device-test-id-0001", "pair-test-id"
	sig, err := devKey.Sign(pairCLIMessage(devID, cli.PublicKey().Bytes()))
	must(t, err)
	incoming, _ := json.Marshal(map[string]any{
		"id": pairID, "cliPub": b64u(cli.PublicKey().Bytes()), "sig": b64u(sig),
		"device": map[string]any{"id": devID, "label": "studio-mac", "storage": "secure-enclave", "pub": b64u(devKey.Public()), "mac": ""},
	})

	eph, _ := cli.ECDH(tab.PublicKey())
	static, _ := cli.ECDH(acct.PublicKey())
	keys, err := derivePairKeys(pairID, devKey.Public(), cli.PublicKey().Bytes(), tab.PublicKey().Bytes(), acctPub, eph, static)
	must(t, err)
	out, in := newPairCipher(keys.cliToTab, keys.th), newPairCipher(keys.tabToCli, keys.th)
	m0, _ := json.Marshal(out.seal(pairMsg{Type: "open", ID: 7}))

	res, err := exec.Command("node", "--input-type=module", "-e", pairJS,
		b64u(acctPKCS8), b64u(acctPub), b64u(box), b64u(tabPKCS8), string(incoming), string(m0)).CombinedOutput()
	if err != nil {
		t.Fatalf("node: %v\n%s", err, res)
	}
	var r struct {
		Proof                                       string
		Verified, Relabeled, OtherVault, SwappedKey *string
		Req                                         pairMsg
		Replayed                                    bool
		Reply                                       pairWire
		Enroll, BadEnroll                           map[string]string
	}
	if err := json.Unmarshal(res, &r); err != nil {
		t.Fatalf("%v: %s", err, res)
	}
	if r.Verified != nil {
		t.Fatalf("a genuine device was rejected: %s", *r.Verified)
	}
	if r.Relabeled == nil || r.OtherVault == nil || r.SwappedKey == nil {
		t.Fatal("tab accepted a tampered device record, another vault's device, or an unsigned CLI key")
	}
	if r.Proof != b64u(tabProof(keys)) {
		t.Fatal("tab's hello proof differs from Go's")
	}
	if r.Req.Type != "open" || r.Req.ID != 7 || r.Replayed {
		t.Fatalf("JS side: %+v", r)
	}
	if r.Enroll["fingerprint"] != "0123456789abcdef0123" || r.BadEnroll != nil {
		t.Fatalf("enroll link parsing: %+v %+v", r.Enroll, r.BadEnroll)
	}
	var reply pairMsg
	must(t, in.open(r.Reply, &reply))
	if err := in.open(r.Reply, &reply); err == nil {
		t.Fatal("Go accepted a replayed message")
	}
	ss, _ := unb64u(reply.Secret)
	meta, content, err := openWithSecret(box, ss)
	if err != nil || string(content) != "opened without the key" || meta.Name != "secret-plan.txt" {
		t.Fatalf("openWithSecret: %v %q", err, content)
	}
	other, _ := seal(boxSuites[2], acctPub, SealMeta{Name: "other"}, []byte("x"))
	if _, _, err := openWithSecret(other, ss); err == nil {
		t.Fatal("one box's secret opened another box")
	}
}

type testServer struct {
	t     *testing.T
	ts    *httptest.Server
	srv   *Server
	store *Store
}

// do: auth "prf_…"/"dev_…" is a bearer token, anything else a session id.
func (s *testServer) do(method, path, auth string, body any, out any) int {
	var rd io.Reader
	switch b := body.(type) {
	case nil:
	case []byte:
		rd = bytes.NewReader(b)
	default:
		j, _ := json.Marshal(b)
		rd = bytes.NewReader(j)
	}
	req, _ := http.NewRequest(method, s.ts.URL+path, rd)
	if len(auth) > 4 && (auth[:4] == "prf_" || auth[:4] == "dev_" || auth[:4] == "run_") {
		req.Header.Set("Authorization", "Bearer "+auth)
	} else if auth != "" {
		req.AddCookie(&http.Cookie{Name: "prfect_sid", Value: auth})
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		s.t.Fatal(err)
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(resp.Body)
	if out != nil {
		if bp, ok := out.(*[]byte); ok {
			*bp = b
		} else {
			json.Unmarshal(b, out)
		}
	}
	return resp.StatusCode
}

func newTestServer(t *testing.T) *testServer {
	store, err := OpenStore(filepath.Join(t.TempDir(), "t.db"))
	must(t, err)
	blobs, err := NewFileStore(t.TempDir())
	must(t, err)
	srv, err := NewServer(store, blobs, "localhost", []string{"http://localhost"})
	must(t, err)
	ts := httptest.NewServer(srv.Routes())
	t.Cleanup(ts.Close)
	return &testServer{t, ts, srv, store}
}

// signIn runs the device challenge-response and returns a dev_ token.
func (s *testServer) signIn(id string, key deviceKey) (string, int) {
	var ch struct{ Nonce string }
	s.do("POST", "/api/devices/challenge", "", nil, &ch)
	sig, _ := key.Sign(deviceAuthMessage(ch.Nonce, id))
	var auth struct{ Token string }
	code := s.do("POST", "/api/devices/auth", "", map[string]any{"device": id, "nonce": ch.Nonce, "sig": b64u(sig)}, &auth)
	return auth.Token, code
}

func TestDeviceEnrollmentAndSignIn(t *testing.T) {
	s := newTestServer(t)
	acct, _ := ecdh.P256().GenerateKey(rand.Reader)
	alice := &User{Handle: []byte("a"), Name: "alice"}
	must(t, s.store.CreateUser(alice))
	must(t, s.store.SetupAccount(alice.ID, defaultSuite, acct.PublicKey().Bytes(), []byte("w"), []byte("r"), []byte("a")))
	must(t, s.store.AddSession("alice", alice.ID))

	key := newFileKey(t)
	if code := s.do("POST", "/api/enroll", "", map[string]any{"pub": b64u([]byte("nope")), "storage": "file"}, nil); code != 400 {
		t.Fatalf("enrolled a non-key: %d", code)
	}
	var started struct{ ID, Fingerprint string }
	if code := s.do("POST", "/api/enroll", "", map[string]any{"pub": b64u(key.Public()), "storage": "file", "info": DeviceInfo{Host: "studio"}}, &started); code != 200 {
		t.Fatalf("enroll: %d", code)
	}
	if started.Fingerprint != fingerprint(key.Public()) {
		t.Fatal("fingerprint mismatch")
	}
	var st map[string]any
	s.do("GET", "/api/enroll/"+started.ID+"/status", "", nil, &st)
	if st["status"] != "pending" || st["accountPub"] != nil {
		t.Fatalf("pending status leaks: %v", st)
	}
	if code := s.do("GET", "/api/enroll/"+started.ID, "", nil, nil); code != 401 {
		t.Fatalf("signed-out read of an enrollment: %d", code)
	}
	if _, code := s.signIn(started.ID, key); code != 401 {
		t.Fatalf("signed in before approval: %d", code)
	}
	if code := s.do("POST", "/api/enroll/"+started.ID+"/approve", "alice", map[string]any{"label": "studio", "mac": b64u(make([]byte, 32))}, nil); code != 200 {
		t.Fatalf("approve: %d", code)
	}
	if code := s.do("POST", "/api/enroll/"+started.ID+"/approve", "alice", map[string]any{"label": "again", "mac": b64u(make([]byte, 32))}, nil); code != 409 {
		t.Fatalf("approved twice: %d", code)
	}
	s.do("GET", "/api/enroll/"+started.ID+"/status", "", nil, &st)
	if st["status"] != "approved" || st["user"] != "alice" || st["accountPub"] != b64u(acct.PublicKey().Bytes()) {
		t.Fatalf("approved status: %v", st)
	}

	tok, code := s.signIn(started.ID, key)
	if code != 200 || len(tok) < 10 {
		t.Fatalf("device sign-in: %d", code)
	}
	if _, code := s.signIn(started.ID, newFileKey(t)); code != 401 {
		t.Fatalf("another key signed in as the device: %d", code)
	}
	var ch struct{ Nonce string }
	s.do("POST", "/api/devices/challenge", "", nil, &ch)
	sig, _ := key.Sign(deviceAuthMessage(ch.Nonce, started.ID))
	body := map[string]any{"device": started.ID, "nonce": ch.Nonce, "sig": b64u(sig)}
	s.do("POST", "/api/devices/auth", "", body, nil)
	if code := s.do("POST", "/api/devices/auth", "", body, nil); code != 401 {
		t.Fatalf("a challenge was used twice: %d", code)
	}

	// The device token works for ingest...
	box, _ := seal(boxSuites[2], acct.PublicKey().Bytes(), SealMeta{Name: "a"}, []byte("x"))
	if code := s.do("POST", "/api/blobs", tok, box, nil); code != 200 {
		t.Fatalf("device upload: %d", code)
	}
	// ...but not for reading, and it dies with the device.
	if code := s.do("GET", "/api/blobs/1", tok, nil, nil); code != 401 {
		t.Fatalf("device token read a blob directly: %d", code)
	}
	if code := s.do("DELETE", "/api/devices/"+started.ID, "alice", nil, nil); code != 200 {
		t.Fatalf("remove device: %d", code)
	}
	if code := s.do("POST", "/api/blobs", tok, box, nil); code != 401 {
		t.Fatalf("removed device's token still works: %d", code)
	}
	if _, code := s.signIn(started.ID, key); code != 401 {
		t.Fatalf("removed device signed in: %d", code)
	}
}

func TestPairRelay(t *testing.T) {
	s := newTestServer(t)
	acct, _ := ecdh.P256().GenerateKey(rand.Reader)
	alice := &User{Handle: []byte("a"), Name: "alice"}
	bob := &User{Handle: []byte("b"), Name: "bob"}
	must(t, s.store.CreateUser(alice))
	must(t, s.store.CreateUser(bob))
	must(t, s.store.SetupAccount(alice.ID, defaultSuite, acct.PublicKey().Bytes(), []byte("w"), []byte("r"), []byte("a")))
	must(t, s.store.AddToken(alice.ID, "cron", "prf_alice"))
	must(t, s.store.AddSession("alice", alice.ID))
	must(t, s.store.AddSession("bob", bob.ID))
	keyA, keyB := newFileKey(t), newFileKey(t)
	must(t, s.store.AddDevice(&Device{ID: "dev-a-000000000000", UserID: alice.ID, Label: "a", Pub: keyA.Public(), Storage: "file", MAC: make([]byte, 32)}))
	must(t, s.store.AddDevice(&Device{ID: "dev-b-000000000000", UserID: alice.ID, Label: "b", Pub: keyB.Public(), Storage: "file", MAC: make([]byte, 32)}))
	tokA, _ := s.signIn("dev-a-000000000000", keyA)
	tokB, _ := s.signIn("dev-b-000000000000", keyB)

	cli, _ := ecdh.P256().GenerateKey(rand.Reader)
	sig, _ := keyA.Sign(pairCLIMessage("dev-a-000000000000", cli.PublicKey().Bytes()))
	offer := map[string]any{"pub": b64u(cli.PublicKey().Bytes()), "sig": b64u(sig)}
	if code := s.do("POST", "/api/pair", "prf_alice", offer, nil); code != 401 {
		t.Fatalf("an upload token started a pairing: %d", code)
	}
	if code := s.do("POST", "/api/pair", tokB, offer, nil); code != 401 {
		t.Fatalf("device B used device A's signature: %d", code)
	}
	var p struct {
		ID        string
		TabOnline bool `json:"tabOnline"`
	}
	if code := s.do("POST", "/api/pair", tokA, offer, &p); code != 200 || p.ID == "" || p.TabOnline {
		t.Fatalf("create: %d %+v", code, p)
	}
	base := "/api/pair/" + p.ID

	var incoming []map[string]any
	s.do("GET", "/api/pair/incoming", "alice", nil, &incoming)
	if len(incoming) != 1 || incoming[0]["id"] != p.ID || incoming[0]["sig"] != b64u(sig) {
		t.Fatalf("incoming: %v", incoming)
	}
	if !s.srv.pairs.tabOnline(alice.ID) {
		t.Fatal("a listening tab isn't counted as online")
	}
	if code := s.do("POST", base+"/claim", "bob", nil, nil); code != 404 {
		t.Fatalf("another account claimed: %d", code)
	}
	if code := s.do("POST", base+"/tab", "alice", map[string]string{"t": "hello"}, nil); code != 409 {
		t.Fatalf("tab sent before claiming: %d", code)
	}
	if code := s.do("POST", base+"/claim", "alice", nil, nil); code != 200 {
		t.Fatalf("claim: %d", code)
	}
	if code := s.do("POST", base+"/claim", "alice", nil, nil); code != 409 {
		t.Fatalf("claimed twice: %d", code)
	}
	if code := s.do("POST", base+"/tab", "alice", []byte("not json"), nil); code != 400 {
		t.Fatalf("relay accepted junk: %d", code)
	}
	if code := s.do("POST", base+"/tab", "alice", map[string]string{"t": "hello", "pub": "x"}, nil); code != 200 {
		t.Fatalf("tab send: %d", code)
	}
	if code := s.do("GET", base+"/cli", tokB, nil, nil); code != 404 {
		t.Fatalf("another device read the CLI side: %d", code)
	}
	var raw []byte
	if code := s.do("GET", base+"/cli", tokA, nil, &raw); code != 200 || !bytes.Contains(raw, []byte(`"pub":"x"`)) {
		t.Fatalf("cli recv: %d %s", code, raw)
	}

	box, _ := seal(boxSuites[2], acct.PublicKey().Bytes(), SealMeta{Name: "a"}, []byte("data"))
	s.do("POST", "/api/blobs", "prf_alice", box, nil)
	if code := s.do("GET", base+"/blobs/1", tokA, nil, nil); code != 403 {
		t.Fatalf("download before approval: %d", code)
	}
	if code := s.do("POST", base+"/grant", tokA, map[string]int{"blob": 1}, nil); code != 401 {
		t.Fatalf("the CLI granted itself: %d", code)
	}
	if code := s.do("POST", base+"/grant", "alice", map[string]int{"blob": 99}, nil); code != 404 {
		t.Fatalf("granted a missing blob: %d", code)
	}
	s.do("POST", base+"/grant", "alice", map[string]int{"blob": 1}, nil)
	if code := s.do("GET", base+"/blobs/1", tokA, nil, &raw); code != 200 || !bytes.Equal(raw, box) {
		t.Fatalf("approved download: %d", code)
	}
	if code := s.do("GET", base+"/blobs/1", tokA, nil, nil); code != 403 {
		t.Fatalf("a grant was used twice: %d", code)
	}

	// Removing the device ends its pairings.
	s.do("DELETE", "/api/devices/dev-a-000000000000", "alice", nil, nil)
	if code := s.do("GET", base+"/tab", "alice", nil, nil); code != 404 {
		t.Fatalf("pairing survived its device: %d", code)
	}
}

// PRFECT_TEST_SE=1 go test -run SecureEnclave: compiles se.swift and checks a
// real Secure Enclave key signs in a format the server (and WebCrypto) verify.
func TestSecureEnclaveKey(t *testing.T) {
	if os.Getenv("PRFECT_TEST_SE") == "" {
		t.Skip("set PRFECT_TEST_SE=1 on a Mac to exercise the Secure Enclave")
	}
	t.Setenv("HOME", t.TempDir()) // build the helper into a scratch config dir
	key, kf, err := newDeviceKey("secure-enclave", false)
	must(t, err)
	if key.Storage() != "secure-enclave" || len(key.Public()) != 65 {
		t.Fatalf("got %s key, %d-byte pub", key.Storage(), len(key.Public()))
	}
	msg := deviceAuthMessage("nonce", "device")
	sig, err := key.Sign(msg)
	must(t, err)
	if !verifyDeviceSig(key.Public(), msg, sig) {
		t.Fatal("Secure Enclave signature didn't verify")
	}
	// The handle written to disk works in a fresh process, and the private key
	// isn't in it in usable form (it's wrapped by this Mac's Secure Enclave).
	path := filepath.Join(t.TempDir(), "k")
	b, _ := json.Marshal(kf)
	must(t, os.WriteFile(path, b, 0o600))
	again, err := loadDeviceKey(path)
	must(t, err)
	sig2, err := again.Sign(msg)
	must(t, err)
	if !verifyDeviceSig(key.Public(), msg, sig2) {
		t.Fatal("reloaded Secure Enclave key didn't verify")
	}
	t.Logf("Secure Enclave key ok: handle %d bytes, fingerprint %s", len(kf.Key), fingerprint(key.Public()))
}
