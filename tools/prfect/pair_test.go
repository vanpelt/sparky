package main

import (
	"bufio"
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/ecdh"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/hmac"
	"crypto/hpke"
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
	"time"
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

// newFileKey makes a software device key as newDeviceKey does: P-384.
func newFileKey(t *testing.T) *fileKey { return newCurveKey(t, elliptic.P384()) }

func newCurveKey(t *testing.T, c elliptic.Curve) *fileKey {
	k, err := ecdsa.GenerateKey(c, rand.Reader)
	must(t, err)
	return &fileKey{k}
}

// web/pair.js + web/crypto.js against pair.go: Go plays the CLI, and Node
// plays the tab through the real Pairing.connect (its relay calls stubbed),
// with a non-extractable P-256 account key and an X-Wing key from its seed, as
// the app does. They talk over stdin/stdout: the tab's hello, then one message
// each way.
const pairJS = `
import * as C from "./web/crypto.js";
import * as P from "./web/pair.js";
import { createInterface } from "node:readline";
const d = C.b64u.decode;
const [acctPkcs8, acctPub, pqSeed, box, incomingJSON] = process.argv.slice(1);
const priv = await crypto.subtle.importKey("pkcs8", d(acctPkcs8), { name: "ECDH", namedCurve: "P-256" }, false, ["deriveBits"]);
const xw = C.SUITES[3].cs.kem;
const pqKey = await xw.generateKeyPairDerand(d(pqSeed));
const pqPub = new Uint8Array(await xw.serializePublicKey(pqKey.publicKey));
const x = P.decodeIncoming(JSON.parse(incomingJSON));

// The vault MACs the device record at approval; a tampered record must fail.
const newAmk = () => crypto.subtle.generateKey({ name: "AES-GCM", length: 256 }, true, ["encrypt"]);
const macKey = await C.deviceMacKey(await newAmk());
x.device.mac = await C.deviceMac(macKey, x.device);
const verified = await P.verifyIncoming(macKey, x);
const relabeled = await P.verifyIncoming(macKey, { ...x, device: { ...x.device, label: "evil" } });
const otherVault = await P.verifyIncoming(await C.deviceMacKey(await newAmk()), x);
const swappedKey = await P.verifyIncoming(macKey, { ...x, cliPub: x.device.pub });
const swappedEnc = await P.verifyIncoming(macKey, { ...x, cliPQEnc: x.cliPQEnc.map((b, i) => (i ? b : b ^ 1)) });
const noPQ = await P.verifyIncoming(macKey, { ...x, cliPQ: null, cliPQEnc: null });

// The tab's side of the handshake: Pairing.connect, with the relay stubbed.
const sent = [];
const pair = new P.Pairing(x, { priv, pub: d(acctPub), pqPriv: pqKey.privateKey, pqPub });
pair.call = async (method, path, body) => { if (path === "tab") sent.push(body); return {}; };
await pair.connect();
console.log(JSON.stringify({ hello: sent[0], verified, relabeled, otherVault, swappedKey, swappedEnc, noPQ }));

const lines = createInterface({ input: process.stdin })[Symbol.asyncIterator]();
const m0 = JSON.parse((await lines.next()).value);
const req = await P.openMsg(pair.keys.fromCli, pair.keys.th, 0, m0);
let replayed = false;
try { await P.openMsg(pair.keys.fromCli, pair.keys.th, 1, m0); replayed = true; } catch {}
const { suite, secret } = await C.boxSecret(priv, d(acctPub), d(box));
await pair.send({ type: "key", id: req.id, suite, secret: C.b64u.encode(secret) });
console.log(JSON.stringify({ req, replayed, reply: sent[1],
  enroll: P.parseEnrollLink("#enroll=abcdefghijklmnop.0123456789abcdef0123"), badEnroll: P.parseEnrollLink("#enroll=x.y") }));
process.exit(0);
`

// newCLIOffer makes what the CLI sends in step 1, signed by devKey.
type cliOffer struct {
	c          *ecdh.PrivateKey
	e          hpke.PrivateKey
	acctEnc, s []byte // encQ and sQ
	sig        []byte
}

func newCLIOffer(t *testing.T, devID string, devKey deviceKey, accountPQ []byte) cliOffer {
	c, _ := ecdh.P256().GenerateKey(rand.Reader)
	e, err := boxSuites[pqSuite].KEM.GenerateKey()
	must(t, err)
	enc, sQ, err := pqEncap(accountPQ, pairInfoAcct)
	must(t, err)
	sig, err := devKey.Sign(pairCLIMessage(devID, c.PublicKey().Bytes(), e.PublicKey().Bytes(), enc))
	must(t, err)
	return cliOffer{c, e, enc, sQ, sig}
}

func (o cliOffer) fields() map[string]any {
	return map[string]any{"pub": b64u(o.c.PublicKey().Bytes()), "pqPub": b64u(o.e.PublicKey().Bytes()), "pqEnc": b64u(o.acctEnc), "sig": b64u(o.sig)}
}

// goTab computes the tab's side of the handshake in Go, as pair.js does, with
// whatever account keys it's given: the CLI's keys only match a tab that
// holds both of the keys the device pinned.
func goTab(t *testing.T, id string, devPub []byte, o cliOffer, a *ecdh.PrivateKey, aPub []byte, q hpke.PrivateKey, qPub []byte) (pairKeys, []byte, []byte) {
	tab, _ := ecdh.P256().GenerateKey(rand.Reader)
	eph, _ := tab.ECDH(o.c.PublicKey())
	static, _ := a.ECDH(o.c.PublicKey())
	ephEnc, sE, err := pqEncap(o.e.PublicKey().Bytes(), pairInfoEph)
	must(t, err)
	sQ, err := pqDecap(q, o.acctEnc, pairInfoAcct)
	must(t, err)
	k, err := derivePairKeys(pairTranscript{ID: id, DevicePub: devPub, CLIPub: o.c.PublicKey().Bytes(), TabPub: tab.PublicKey().Bytes(), Account: aPub,
		CLIPQPub: o.e.PublicKey().Bytes(), AccountPQ: qPub, AcctEnc: o.acctEnc, EphEnc: ephEnc},
		pairSecrets{Ephemeral: eph, Static: static, PQEphemeral: sE, PQAccount: sQ})
	must(t, err)
	return k, tab.PublicKey().Bytes(), ephEnc
}

// cliKeys is the CLI's side, from the tab's hello.
func cliKeys(t *testing.T, id string, devPub []byte, o cliOffer, aPub, qPub, tabPub, ephEnc []byte) pairKeys {
	tpk, err := ecdh.P256().NewPublicKey(tabPub)
	must(t, err)
	apk, _ := ecdh.P256().NewPublicKey(aPub)
	eph, _ := o.c.ECDH(tpk)
	static, _ := o.c.ECDH(apk)
	sE, err := pqDecap(o.e, ephEnc, pairInfoEph)
	must(t, err)
	k, err := derivePairKeys(pairTranscript{ID: id, DevicePub: devPub, CLIPub: o.c.PublicKey().Bytes(), TabPub: tabPub, Account: aPub,
		CLIPQPub: o.e.PublicKey().Bytes(), AccountPQ: qPub, AcctEnc: o.acctEnc, EphEnc: ephEnc},
		pairSecrets{Ephemeral: eph, Static: static, PQEphemeral: sE, PQAccount: o.s})
	must(t, err)
	return k
}

// The hybrid handshake authenticates the tab with both account keys: a
// stand-in that has only one of them (say, it broke P-256 but not ML-KEM, or
// the reverse) can't produce the hello's proof.
func TestPairNeedsBothAccountKeys(t *testing.T) {
	a, _ := ecdh.P256().GenerateKey(rand.Reader)
	q, _ := boxSuites[pqSuite].KEM.GenerateKey()
	otherA, _ := ecdh.P256().GenerateKey(rand.Reader)
	otherQ, _ := boxSuites[pqSuite].KEM.GenerateKey()
	aPub, qPub := a.PublicKey().Bytes(), q.PublicKey().Bytes()
	dev := newFileKey(t)
	o := newCLIOffer(t, "dev-1", dev, qPub)
	for _, c := range []struct {
		name string
		a    *ecdh.PrivateKey
		q    hpke.PrivateKey
		ok   bool
	}{{"the real tab", a, q, true}, {"P-256 key only", a, otherQ, false}, {"X-Wing key only", otherA, q, false}} {
		tk, tabPub, ephEnc := goTab(t, "p1", dev.Public(), o, c.a, aPub, c.q, qPub)
		ck := cliKeys(t, "p1", dev.Public(), o, aPub, qPub, tabPub, ephEnc)
		if got := hmac.Equal(tabProof(tk), tabProof(ck)); got != c.ok {
			t.Errorf("%s: proof accepted = %v, want %v", c.name, got, c.ok)
		}
	}
	if _, err := derivePairKeys(pairTranscript{}, pairSecrets{Ephemeral: make([]byte, 32), Static: make([]byte, 32)}); err == nil {
		t.Error("derivePairKeys accepted a handshake without its post-quantum secrets")
	}
}

// Both device curves: P-256 (Secure Enclave) and P-384 (software key file).
func TestPairInteropWithBrowser(t *testing.T) {
	if _, err := exec.LookPath("node"); err != nil {
		t.Skip("node not installed")
	}
	for _, c := range []elliptic.Curve{elliptic.P256(), elliptic.P384()} {
		t.Run(c.Params().Name, func(t *testing.T) { pairInterop(t, newCurveKey(t, c)) })
	}
}

func pairInterop(t *testing.T, devKey *fileKey) {
	acct, _ := ecdh.P256().GenerateKey(rand.Reader)
	acctPKCS8, _ := x509.MarshalPKCS8PrivateKey(acct)
	acctPub := acct.PublicKey().Bytes()
	q, _ := boxSuites[pqSuite].KEM.GenerateKey()
	qSeed, _ := q.Bytes()
	qPub := q.PublicKey().Bytes()
	box, err := seal(boxSuites[2], acctPub, SealMeta{Name: "secret-plan.txt"}, []byte("opened without the key"))
	must(t, err)

	devID, pairID := "device-test-id-0001", "pair-test-id"
	o := newCLIOffer(t, devID, devKey, qPub)
	inc := o.fields()
	inc["id"], inc["cliPub"], inc["cliPQ"], inc["cliPQEnc"] = pairID, inc["pub"], inc["pqPub"], inc["pqEnc"]
	inc["device"] = map[string]any{"id": devID, "label": "studio-mac", "storage": "secure-enclave", "pub": b64u(devKey.Public()), "mac": ""}
	incoming, _ := json.Marshal(inc)

	cmd := exec.Command("node", "--input-type=module", "-e", pairJS, b64u(acctPKCS8), b64u(acctPub), b64u(qSeed), b64u(box), string(incoming))
	stdin, _ := cmd.StdinPipe()
	stdout, _ := cmd.StdoutPipe()
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	must(t, cmd.Start())
	lines := bufio.NewScanner(stdout)
	lines.Buffer(nil, 1<<20)
	next := func(v any) {
		if !lines.Scan() {
			t.Fatalf("node said nothing more: %s", stderr.String())
		}
		if err := json.Unmarshal(lines.Bytes(), v); err != nil {
			t.Fatalf("%v: %s", err, lines.Bytes())
		}
	}
	var r1 struct {
		Hello                                                         pairWire
		Verified, Relabeled, OtherVault, SwappedKey, SwappedEnc, NoPQ *string
	}
	next(&r1)
	if r1.Verified != nil {
		t.Fatalf("a genuine device was rejected: %s", *r1.Verified)
	}
	if r1.Relabeled == nil || r1.OtherVault == nil || r1.SwappedKey == nil || r1.SwappedEnc == nil || r1.NoPQ == nil {
		t.Fatalf("tab accepted a tampered device record, another vault's device, an unsigned CLI key or encapsulation, or a classical-only CLI: %+v", r1)
	}
	tabPub, _ := unb64u(r1.Hello.Pub)
	ephEnc, _ := unb64u(r1.Hello.PQEnc)
	keys := cliKeys(t, pairID, devKey.Public(), o, acctPub, qPub, tabPub, ephEnc)
	if r1.Hello.T != "hello" || r1.Hello.MAC != b64u(tabProof(keys)) {
		t.Fatal("tab's hello proof differs from Go's")
	}
	out, in := newPairCipher(keys.cliToTab, keys.th), newPairCipher(keys.tabToCli, keys.th)
	m0, _ := json.Marshal(out.seal(pairMsg{Type: "open", ID: 7}))
	stdin.Write(append(m0, '\n'))

	var r struct {
		Req               pairMsg
		Replayed          bool
		Reply             pairWire
		Enroll, BadEnroll map[string]string
	}
	next(&r)
	cmd.Wait()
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

	q, _ := boxSuites[pqSuite].KEM.GenerateKey()
	o := newCLIOffer(t, "dev-a-000000000000", keyA, q.PublicKey().Bytes())
	offer, sig := o.fields(), o.sig
	classic := map[string]any{"pub": offer["pub"], "sig": offer["sig"]}
	if code := s.do("POST", "/api/pair", tokA, classic, nil); code != 400 {
		t.Fatalf("the relay took a pairing without the post-quantum half: %d", code)
	}
	tampered := o.fields()
	tampered["pqEnc"] = b64u(make([]byte, boxSuites[pqSuite].EncLen))
	if code := s.do("POST", "/api/pair", tokA, tampered, nil); code != 401 {
		t.Fatalf("the relay took an encapsulation the device didn't sign: %d", code)
	}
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
	s.do("GET", "/api/pair/incoming?tab=t1&build="+webBuild, "alice", nil, &incoming)
	if len(incoming) != 1 || incoming[0]["id"] != p.ID || incoming[0]["sig"] != b64u(sig) || incoming[0]["cliPQEnc"] != offer["pqEnc"] {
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
	if code := s.do("POST", base+"/claim?tab=t1", "alice", nil, nil); code != 200 {
		t.Fatalf("claim: %d", code)
	}
	if code := s.do("POST", base+"/claim?tab=t1", "alice", nil, nil); code != 409 {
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

// With tabs open in two browsers, the one focused last claims a new pairing;
// another may only once the grace is over, so a leader that went quiet costs
// seconds, not the pairing.
func TestPairLeaderClaimsFirst(t *testing.T) {
	h := newPairHub()
	now := time.Now().UnixMilli()
	listening(h, 1, "safari", now-60_000) // left a minute ago
	listening(h, 1, "chrome", now-1_000)  // you just clicked it
	listening(h, 2, "other", now+10_000)  // someone else's tab: never counts for user 1
	p, err := h.create(1, func(*pairSession) {})
	must(t, err)
	if err := h.claim(p, "safari"); err != errNotLeader {
		t.Fatalf("a tab used earlier claimed during the grace: %v", err)
	}
	if err := h.claim(p, "chrome"); err != nil {
		t.Fatalf("the tab used last couldn't claim: %v", err)
	}
	if err := h.claim(p, "chrome"); err != errClaimed {
		t.Fatalf("claimed twice: %v", err)
	}

	q, _ := h.create(1, func(*pairSession) {})
	q.created = time.Now().Add(-pairLeaderGrace - time.Second)
	if err := h.claim(q, "safari"); err != nil {
		t.Fatalf("after the grace any tab may claim: %v", err)
	}

	h.presence(1, "safari", now+5_000) // you went back to Safari (a clock ahead is clamped to now)
	r, _ := h.create(1, func(*pairSession) {})
	if err := h.claim(r, "chrome"); err != errNotLeader {
		t.Fatalf("focus moved to Safari, but Chrome claimed: %v", err)
	}
	h.mu.Lock()
	h.tabs[1]["safari"].seen = time.Now().Add(-time.Minute) // Safari was closed
	h.mu.Unlock()
	if err := h.claim(r, "chrome"); err != nil {
		t.Fatalf("a closed leader still blocked the claim: %v", err)
	}
	s, _ := h.create(1, func(*pairSession) {})
	if err := h.claim(s, ""); err != errStaleTab { // a page from before tab ids: older than any build
		t.Fatalf("a tab without an id claimed: %v", err)
	}
}

// listening is a tab's long poll of /api/pair/incoming, running this
// server's web build.
func listening(h *pairHub, user int64, tab string, focus int64) {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.present(user, tab, focus, webBuild)
}

// A tab loaded before a deploy runs code that may not know a request (it
// would take it and say nothing): it can't lead or claim, and doesn't count
// as an open tab, so the CLI opens a fresh one; focusing it changes nothing.
func TestPairStaleTabStepsAside(t *testing.T) {
	h := newPairHub()
	now := time.Now().UnixMilli()
	h.mu.Lock()
	h.present(1, "old", now, "0ldbu1ld0000") // focused just now, but out of date
	h.mu.Unlock()
	h.presence(1, "old", now+1) // a focus report keeps the build it listened with
	if h.tabOnline(1) {
		t.Fatal("an out-of-date tab counted as online")
	}
	p, _ := h.create(1, func(*pairSession) {})
	p.created = time.Now().Add(-pairLeaderGrace - time.Second)
	if err := h.claim(p, "old"); err != errStaleTab {
		t.Fatalf("an out-of-date tab claimed: %v", err)
	}
	listening(h, 1, "fresh", now-60_000) // focused long ago, but current
	q, _ := h.create(1, func(*pairSession) {})
	if err := h.claim(q, "fresh"); err != nil {
		t.Fatalf("the current tab couldn't claim past a stale leader: %v", err)
	}
}

// The Mac app may use this site's passkeys: Apple reads this file.
func TestAppSiteAssociation(t *testing.T) {
	s := newTestServer(t)
	res, err := http.Get(s.ts.URL + "/.well-known/apple-app-site-association")
	must(t, err)
	defer res.Body.Close()
	var aasa struct {
		Webcredentials struct{ Apps []string } `json:"webcredentials"`
	}
	must(t, json.NewDecoder(res.Body).Decode(&aasa))
	if res.StatusCode != 200 || res.Header.Get("Content-Type") != "application/json" || len(aasa.Webcredentials.Apps) != 1 || aasa.Webcredentials.Apps[0] != "QCUUU7QVF7.sh.cvp.prfect.app" {
		t.Fatalf("%d %q %+v", res.StatusCode, res.Header.Get("Content-Type"), aasa)
	}
}
