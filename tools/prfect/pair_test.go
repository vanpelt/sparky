package main

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/ecdh"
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

// web/pair.js and web/crypto.js against pair.go, with Go playing the CLI and
// Node playing the tab. Go fixes the tab's ephemeral key so it can check both
// directions in one run.
const pairJS = `
import * as C from "./web/crypto.js";
import * as P from "./web/pair.js";
const [pkcs8, pub, box, tabPkcs8, hash, m0] = process.argv.slice(1);
const d = C.b64u.decode;
const priv = await crypto.subtle.importKey("pkcs8", d(pkcs8), { name: "ECDH", namedCurve: "P-256" }, false, ["deriveBits"]);
const link = P.parseLink(hash);
const tab = await crypto.subtle.importKey("pkcs8", d(tabPkcs8), { name: "ECDH", namedCurve: "P-256" }, true, ["deriveBits"]);
const jwk = await crypto.subtle.exportKey("jwk", tab);
const tabPubKey = await crypto.subtle.importKey("jwk", { kty: jwk.kty, crv: jwk.crv, x: jwk.x, y: jwk.y }, { name: "ECDH", namedCurve: "P-256" }, true, []);
const tabPub = new Uint8Array(await crypto.subtle.exportKey("raw", tabPubKey));
const cli = await crypto.subtle.importKey("raw", link.cliPub, { name: "ECDH", namedCurve: "P-256" }, false, []);
const shared = new Uint8Array(await crypto.subtle.deriveBits({ name: "ECDH", public: cli }, tab, 256));
const k = await P.deriveKeys(link.id, link.secret, link.cliPub, tabPub, shared);
const req = await P.openMsg(k.fromCli, k.th, 0, JSON.parse(m0));
let replayed = false;
try { await P.openMsg(k.fromCli, k.th, 1, JSON.parse(m0)); replayed = true; } catch {}
const { suite, secret } = await C.boxSecret(priv, d(pub), d(box));
const reply = await P.sealMsg(k.toCli, k.th, 0, { type: "key", id: req.id, suite, secret: C.b64u.encode(secret) });
console.log(JSON.stringify({ proof: C.b64u.encode(k.proof), req, replayed, reply, bad: P.parseLink("#pair=x.short.y") }));
`

func TestPairInteropWithBrowser(t *testing.T) {
	if _, err := exec.LookPath("node"); err != nil {
		t.Skip("node not installed")
	}
	acct, _ := ecdh.P256().GenerateKey(rand.Reader)
	acctPKCS8, _ := x509.MarshalPKCS8PrivateKey(acct)
	box, err := seal(boxSuites[2], acct.PublicKey().Bytes(), SealMeta{Name: "secret-plan.txt"}, []byte("opened without the key"))
	if err != nil {
		t.Fatal(err)
	}

	cli, _ := ecdh.P256().GenerateKey(rand.Reader)
	tab, _ := ecdh.P256().GenerateKey(rand.Reader)
	tabPKCS8, _ := x509.MarshalPKCS8PrivateKey(tab)
	secret := make([]byte, 32)
	rand.Read(secret)
	id := "pair-test-id"
	shared, _ := cli.ECDH(tab.PublicKey())
	keys, err := derivePairKeys(id, secret, cli.PublicKey().Bytes(), tab.PublicKey().Bytes(), shared)
	if err != nil {
		t.Fatal(err)
	}
	out, in := newPairCipher(keys.cliToTab, keys.th), newPairCipher(keys.tabToCli, keys.th)
	m0, _ := json.Marshal(out.seal(pairMsg{Type: "open", ID: 7}))
	hash := "#pair=" + id + "." + b64u(secret) + "." + b64u(cli.PublicKey().Bytes())

	res, err := exec.Command("node", "--input-type=module", "-e", pairJS,
		b64u(acctPKCS8), b64u(acct.PublicKey().Bytes()), b64u(box), b64u(tabPKCS8), hash, string(m0)).CombinedOutput()
	if err != nil {
		t.Fatalf("node: %v\n%s", err, res)
	}
	var r struct {
		Proof    string   `json:"proof"`
		Req      pairMsg  `json:"req"`
		Replayed bool     `json:"replayed"`
		Reply    pairWire `json:"reply"`
		Bad      any      `json:"bad"`
	}
	if err := json.Unmarshal(res, &r); err != nil {
		t.Fatalf("%v: %s", err, res)
	}
	if r.Proof != b64u(tabProof(keys)) {
		t.Fatal("tab's hello proof differs from Go's")
	}
	if r.Req.Type != "open" || r.Req.ID != 7 || r.Replayed || r.Bad != nil {
		t.Fatalf("JS side: %+v", r)
	}
	var reply pairMsg
	if err := in.open(r.Reply, &reply); err != nil {
		t.Fatal(err)
	}
	if err := in.open(r.Reply, &reply); err == nil {
		t.Fatal("Go accepted a replayed message")
	}
	ss, _ := unb64u(reply.Secret)
	meta, content, err := openWithSecret(box, ss)
	if err != nil || string(content) != "opened without the key" || meta.Name != "secret-plan.txt" {
		t.Fatalf("openWithSecret: %v %q", err, content)
	}
	// The secret is per box: it must not open another box for the same account.
	other, _ := seal(boxSuites[2], acct.PublicKey().Bytes(), SealMeta{Name: "other"}, []byte("x"))
	if _, _, err := openWithSecret(other, ss); err == nil {
		t.Fatal("one box's secret opened another box")
	}
}

func TestPairRelay(t *testing.T) {
	store, err := OpenStore(filepath.Join(t.TempDir(), "t.db"))
	must(t, err)
	blobs, err := NewFileStore(t.TempDir())
	must(t, err)
	srv, err := NewServer(store, blobs, "localhost", []string{"http://localhost"})
	must(t, err)
	ts := httptest.NewServer(srv.Routes())
	defer ts.Close()

	priv, _ := ecdh.P256().GenerateKey(rand.Reader)
	alice := &User{Handle: []byte("a"), Name: "alice"}
	bob := &User{Handle: []byte("b"), Name: "bob"}
	must(t, store.CreateUser(alice))
	must(t, store.CreateUser(bob))
	must(t, store.SetupAccount(alice.ID, defaultSuite, priv.PublicKey().Bytes(), []byte("w"), []byte("r"), []byte("a")))
	must(t, store.AddToken(alice.ID, "laptop", "prf_alice"))
	srv.sessions["alice"] = alice.ID
	srv.sessions["bob"] = bob.ID

	// auth: "prf_…" is a bearer token, anything else a session id.
	do := func(method, path, auth string, body []byte) (int, []byte) {
		req, _ := http.NewRequest(method, ts.URL+path, bytes.NewReader(body))
		if len(auth) > 4 && auth[:4] == "prf_" {
			req.Header.Set("Authorization", "Bearer "+auth)
		} else if auth != "" {
			req.AddCookie(&http.Cookie{Name: "prfect_sid", Value: auth})
		}
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		b, _ := io.ReadAll(resp.Body)
		resp.Body.Close()
		return resp.StatusCode, b
	}

	if code, _ := do("POST", "/api/pair", "alice", nil); code != 401 {
		t.Fatalf("a browser session created a CLI pairing: %d", code)
	}
	code, b := do("POST", "/api/pair", "prf_alice", nil)
	var p struct{ ID string }
	json.Unmarshal(b, &p)
	if code != 200 || p.ID == "" {
		t.Fatalf("create: %d %s", code, b)
	}
	base := "/api/pair/" + p.ID

	if code, _ := do("POST", base+"/tab", "bob", []byte(`{"t":"hello"}`)); code != 404 {
		t.Fatalf("another account's tab joined: %d", code)
	}
	if code, _ := do("POST", base+"/tab", "alice", []byte(`not json`)); code != 400 {
		t.Fatalf("relay accepted junk: %d", code)
	}
	if code, b := do("POST", base+"/tab", "alice", []byte(`{"t":"hello","pub":"x"}`)); code != 200 {
		t.Fatalf("tab send: %d %s", code, b)
	}
	code, b = do("GET", base+"/cli", "prf_alice", nil)
	if code != 200 || !bytes.Contains(b, []byte(`"pub":"x"`)) {
		t.Fatalf("cli recv: %d %s", code, b)
	}

	box, _ := seal(boxSuites[2], priv.PublicKey().Bytes(), SealMeta{Name: "a"}, []byte("data"))
	if code, b := do("POST", "/api/blobs", "prf_alice", box); code != 200 {
		t.Fatalf("upload: %d %s", code, b)
	}
	if code, _ := do("GET", base+"/blobs/1", "prf_alice", nil); code != 403 {
		t.Fatalf("download before approval: %d", code)
	}
	if code, _ := do("POST", base+"/grant", "prf_alice", []byte(`{"blob":1}`)); code != 401 {
		t.Fatalf("the CLI granted itself: %d", code)
	}
	if code, _ := do("POST", base+"/grant", "alice", []byte(`{"blob":99}`)); code != 404 {
		t.Fatalf("granted a missing blob: %d", code)
	}
	if code, _ := do("POST", base+"/grant", "alice", []byte(`{"blob":1}`)); code != 200 {
		t.Fatalf("grant: %d", code)
	}
	if code, got := do("GET", base+"/blobs/1", "prf_alice", nil); code != 200 || !bytes.Equal(got, box) {
		t.Fatalf("approved download: %d", code)
	}
	if code, _ := do("GET", base+"/blobs/1", "prf_alice", nil); code != 403 {
		t.Fatalf("a grant was used twice: %d", code)
	}

	do("DELETE", base+"/tab", "alice", nil)
	if code, _ := do("GET", base+"/cli", "prf_alice", nil); code != 404 {
		t.Fatalf("ended pairing still reachable: %d", code)
	}
}
