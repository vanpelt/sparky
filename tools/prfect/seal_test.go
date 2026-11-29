package main

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/ecdh"
	"crypto/hkdf"
	"crypto/hpke"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"os"
	"os/exec"
	"reflect"
	"strconv"
	"strings"
	"testing"
)

// testdata/p256-sha256-aes256gcm.json is the RFC 9180 test vector for exactly
// our suite (mode 0, KEM 0x10, KDF 0x01, AEAD 0x02), cut from the CFRG
// test-vectors.json. Both Go and hpke-js must reproduce it.
type rfcVector struct {
	Info        string `json:"info"`
	SkRm        string `json:"skRm"`
	PkRm        string `json:"pkRm"`
	Enc         string `json:"enc"`
	Encryptions []struct {
		Aad string `json:"aad"`
		Ct  string `json:"ct"`
		Pt  string `json:"pt"`
	} `json:"encryptions"`
}

func loadVector(t *testing.T) (v rfcVector) {
	b, err := os.ReadFile("testdata/p256-sha256-aes256gcm.json")
	if err == nil {
		err = json.Unmarshal(b, &v)
	}
	if err != nil {
		t.Fatal(err)
	}
	return v
}

func unhex(s string) []byte { b, _ := hex.DecodeString(s); return b }

func TestRFC9180VectorGo(t *testing.T) {
	v := loadVector(t)
	sk, err := boxSuites[2].KEM.NewPrivateKey(unhex(v.SkRm))
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(sk.PublicKey().Bytes(), unhex(v.PkRm)) {
		t.Fatal("pkRm mismatch")
	}
	r, err := hpke.NewRecipient(unhex(v.Enc), sk, boxSuites[2].KDF, boxSuites[2].AEAD, unhex(v.Info))
	if err != nil {
		t.Fatal(err)
	}
	for i, e := range v.Encryptions {
		pt, err := r.Open(unhex(e.Aad), unhex(e.Ct))
		if err != nil || !bytes.Equal(pt, unhex(e.Pt)) {
			t.Fatalf("encryption %d: %v", i, err)
		}
	}
}

const vectorJS = `
import { suite } from "./web/crypto.js";
import { readFileSync } from "node:fs";
const v = JSON.parse(readFileSync("testdata/p256-sha256-aes256gcm.json", "utf8"));
const hex = (s) => Uint8Array.from(s.match(/../g) ?? [], (b) => parseInt(b, 16));
const sk = await suite.kem.deserializePrivateKey(hex(v.skRm));
const pk = await suite.kem.deserializePublicKey(hex(v.pkRm));
const ctx = await suite.createRecipientContext({ recipientKey: { privateKey: sk, publicKey: pk }, enc: hex(v.enc), info: hex(v.info) });
let n = 0;
for (const e of v.encryptions) {
  const pt = new Uint8Array(await ctx.open(hex(e.ct), hex(e.aad)));
  if (Buffer.from(pt).toString("hex") !== e.pt) throw new Error("mismatch at " + n);
  n++;
}
console.log("ok " + n);
`

func TestRFC9180VectorJS(t *testing.T) {
	if _, err := exec.LookPath("node"); err != nil {
		t.Skip("node not installed")
	}
	out, err := exec.Command("node", "--input-type=module", "-e", vectorJS).CombinedOutput()
	if err != nil || !bytes.HasPrefix(out, []byte("ok 3")) {
		t.Fatalf("hpke-js vs RFC 9180: %v\n%s", err, out)
	}
}

// The Node half exercises web/crypto.js unmodified via Node's WebCrypto.
const interopJS = `
import * as C from "./web/crypto.js";
const [pkcs8, pub, box1] = process.argv.slice(1).map(C.b64u.decode);
// extractable=false, exactly like the app's IndexedDB-cached key
const priv = await crypto.subtle.importKey("pkcs8", pkcs8, { name: "ECDH", namedCurve: "P-256" }, false, ["deriveBits"]);
const opened = await C.open(priv, pub, box1);
const box2 = await C.seal(pub, { name: "from-js.txt", size: 5 }, new TextEncoder().encode("hello"));

// key-slot roundtrips: passkey PRF slot and recovery-code slot unwrap the same AMK
const acct = await C.newAccount();
const prf = crypto.getRandomValues(new Uint8Array(32));
const slot = await C.wrapAMK(acct.amk, await C.kekFromPRF(prf));
const amk2 = await C.unwrapAMK(slot, await C.kekFromPRF(prf));
const code = C.newRecoveryCode();
const rk = await C.recoveryKeys(code.toLowerCase().replaceAll("-", " "));
const amk3 = await C.unwrapAMK(await C.wrapAMK(acct.amk, (await C.recoveryKeys(code)).kek), rk.kek);
const priv2 = await C.openAccount(amk3, acct.wrappedPriv);
const box3 = await C.seal(acct.pub, { name: "x" }, new Uint8Array([1, 2, 3]));
const back = await C.open(priv2, acct.pub, box3);
let wrongOk = false;
try { await C.unwrapAMK(slot, await C.kekFromPRF(new Uint8Array(32))); wrongOk = true; } catch {}

console.log(JSON.stringify({
  meta: opened.meta, text: new TextDecoder().decode(opened.content), box2: C.b64u.encode(box2),
  slotLen: slot.length, amkSame: !!amk2, code, roundtrip: [...back.content].join(","), wrongOk,
}));
`

func TestInteropWithBrowserCrypto(t *testing.T) {
	if _, err := exec.LookPath("node"); err != nil {
		t.Skip("node not installed")
	}
	priv, _ := ecdh.P256().GenerateKey(rand.Reader)
	pkcs8, _ := x509.MarshalPKCS8PrivateKey(priv)
	box1, err := seal(boxSuites[2], priv.PublicKey().Bytes(), SealMeta{Name: "from-go.txt", Size: 9}, []byte("hi from go"))
	if err != nil {
		t.Fatal(err)
	}
	enc := base64.RawURLEncoding.EncodeToString
	out, err := exec.Command("node", "--input-type=module", "-e", interopJS,
		enc(pkcs8), enc(priv.PublicKey().Bytes()), enc(box1)).CombinedOutput()
	if err != nil {
		t.Fatalf("node: %v\n%s", err, out)
	}
	var res struct {
		Meta      SealMeta `json:"meta"`
		Text      string   `json:"text"`
		Box2      string   `json:"box2"`
		SlotLen   int      `json:"slotLen"`
		AmkSame   bool     `json:"amkSame"`
		Code      string   `json:"code"`
		Roundtrip string   `json:"roundtrip"`
		WrongOk   bool     `json:"wrongOk"`
	}
	if err := json.Unmarshal(out, &res); err != nil {
		t.Fatalf("%v: %s", err, out)
	}
	if res.Text != "hi from go" || res.Meta.Name != "from-go.txt" {
		t.Fatalf("JS failed to open Go box: %+v", res)
	}
	box2, _ := base64.RawURLEncoding.DecodeString(res.Box2)
	meta, pt, err := open(dhkemKey(priv), box2)
	if err != nil || !bytes.Equal(pt, []byte("hello")) || meta.Name != "from-js.txt" {
		t.Fatalf("Go failed to open JS box: %v %q %+v", err, pt, meta)
	}
	if res.SlotLen != 40 || !res.AmkSame || res.Roundtrip != "1,2,3" || res.WrongOk {
		t.Fatalf("slot checks failed: %+v", res)
	}
	if len(res.Code) != 39 {
		t.Fatalf("recovery code shape: %q", res.Code)
	}
	t.Logf("recovery code sample: %s", res.Code)
}

// sealV1 is the first prototype's box format, kept only to prove that
// web/crypto.js can still open boxes users uploaded before v2.
func sealV1(recipient *ecdh.PublicKey, meta SealMeta, content []byte) []byte {
	eph, _ := ecdh.P256().GenerateKey(rand.Reader)
	shared, _ := eph.ECDH(recipient)
	epk := eph.PublicKey().Bytes()
	okm, _ := hkdf.Key(sha256.New, shared, append(append([]byte{}, epk...), recipient.Bytes()...), "prfect/v1/seal", 44)
	block, _ := aes.NewCipher(okm[:32])
	gcm, _ := cipher.NewGCM(block)
	mj, _ := json.Marshal(meta)
	pt := binary.BigEndian.AppendUint32(nil, uint32(len(mj)))
	pt = append(append(pt, mj...), content...)
	return gcm.Seal(append([]byte{1}, epk...), okm[32:], pt, nil)
}

func TestBrowserOpensV1(t *testing.T) {
	if _, err := exec.LookPath("node"); err != nil {
		t.Skip("node not installed")
	}
	priv, _ := ecdh.P256().GenerateKey(rand.Reader)
	pkcs8, _ := x509.MarshalPKCS8PrivateKey(priv)
	box := sealV1(priv.PublicKey(), SealMeta{Name: "old.txt"}, []byte("from before v2"))
	enc := base64.RawURLEncoding.EncodeToString
	out, err := exec.Command("node", "--input-type=module", "-e", `
import * as C from "./web/crypto.js";
const [pkcs8, pub, box] = process.argv.slice(1).map(C.b64u.decode);
const priv = await crypto.subtle.importKey("pkcs8", pkcs8, { name: "ECDH", namedCurve: "P-256" }, false, ["deriveBits"]);
const r = await C.open(priv, pub, box);
console.log(r.meta.name + ":" + new TextDecoder().decode(r.content));
`, enc(pkcs8), enc(priv.PublicKey().Bytes()), enc(box)).CombinedOutput()
	if err != nil || strings.TrimSpace(string(out)) != "old.txt:from before v2" {
		t.Fatalf("%v: %s", err, out)
	}
}

// Adding a suite (say the post-quantum one) means touching boxSuites in Go and
// SUITES in crypto.js. This fails if one side gets it and the other doesn't.
const suitesJS = `
import { SUITES, DEFAULT_SUITE } from "./web/crypto.js";
const out = { default: DEFAULT_SUITE, suites: {} };
for (const [id, s] of Object.entries(SUITES))
  out.suites[id] = { kem: s.cs.kem.id, kdf: s.cs.kdf.id, aead: s.cs.aead.id,
    info: new TextDecoder().decode(s.info), pubLen: s.pubLen, encLen: s.encLen };
console.log(JSON.stringify(out));
`

type suiteDesc struct {
	KEM    uint16 `json:"kem"`
	KDF    uint16 `json:"kdf"`
	AEAD   uint16 `json:"aead"`
	Info   string `json:"info"`
	PubLen int    `json:"pubLen"`
	EncLen int    `json:"encLen"`
}

func TestSuitesMatchBrowser(t *testing.T) {
	want := map[string]suiteDesc{}
	for id, s := range boxSuites {
		if s.ID != id {
			t.Fatalf("boxSuites[%d] has ID %d", id, s.ID)
		}
		k, err := s.KEM.GenerateKey()
		if err != nil {
			t.Fatal(err)
		}
		if n := len(k.PublicKey().Bytes()); n != s.PubLen {
			t.Fatalf("suite %d: PubLen %d, KEM gives %d", id, s.PubLen, n)
		}
		box, err := seal(s, k.PublicKey().Bytes(), SealMeta{Name: "x"}, nil)
		if err != nil {
			t.Fatal(err)
		}
		if _, _, err := open(k, box); err != nil {
			t.Fatalf("suite %d roundtrip: %v", id, err)
		}
		mj, _ := json.Marshal(SealMeta{Name: "x"})
		if len(box) != s.MinBox()+4+len(mj) {
			t.Fatalf("suite %d: EncLen %d disagrees with box size %d", id, s.EncLen, len(box))
		}
		want[strconv.Itoa(int(id))] = suiteDesc{s.KEM.ID(), s.KDF.ID(), s.AEAD.ID(), string(s.Info), s.PubLen, s.EncLen}
	}
	if _, err := suiteByID(99); err == nil {
		t.Fatal("unknown suite accepted")
	}
	if _, err := exec.LookPath("node"); err != nil {
		t.Skip("node not installed")
	}
	out, err := exec.Command("node", "--input-type=module", "-e", suitesJS).CombinedOutput()
	if err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
	var got struct {
		Default byte                 `json:"default"`
		Suites  map[string]suiteDesc `json:"suites"`
	}
	if err := json.Unmarshal(out, &got); err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
	if got.Default != defaultSuite {
		t.Errorf("default suite: Go %d, JS %d", defaultSuite, got.Default)
	}
	if !reflect.DeepEqual(got.Suites, want) {
		t.Errorf("suites differ\nGo: %+v\nJS: %+v", want, got.Suites)
	}
}
