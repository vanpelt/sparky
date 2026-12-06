package main

import (
	"bufio"
	"crypto/aes"
	"crypto/cipher"
	"crypto/ecdh"
	"crypto/hkdf"
	"crypto/mlkem"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"
)

// While the Mac app's vault holds a credential, its requests wait for the
// app, which answers with the secret; the tab isn't asked.
func TestDaemonVaultAnswers(t *testing.T) {
	if runtime.GOOS != "darwin" {
		t.Skip("the Mac app's vault is macOS-only (its callers are checked by audit token)")
	}
	r := newDaemonRig(t)
	r.tab.allow = "nobody" // the tab would deny: only the vault can lend
	asApp(t)
	post := func(path string, body any) (int, string) {
		b, _ := json.Marshal(body)
		resp, err := r.ctl.Post("http://d"+path, "application/json", strings.NewReader(string(b)))
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		out, _ := io.ReadAll(resp.Body)
		return resp.StatusCode, string(out)
	}
	pub := make([]byte, 1+65+1184)
	pub[0] = 1
	if code, out := post("/v1/vault", map[string]any{"pub": b64u(pub[:10]), "ids": []int64{7}}); code != 400 {
		t.Fatalf("took a malformed key: %d %s", code, out)
	}
	if code, out := post("/v1/vault", map[string]any{"pub": b64u(pub), "ids": []int64{7}}); code != 200 {
		t.Fatalf("register: %d %s", code, out)
	}

	e := r.env(t, "session:v")
	ua, _ := url.Parse(e["HTTPS_PROXY"])
	pw, _ := ua.User.Password()
	got := make(chan string, 1)
	go func() {
		code, body := r.get(t, r.client(t, "rex-01a2", pw), "api.example.test", "token "+e["GH_TOKEN"])
		got <- strings.TrimSpace(body) + " " + string(rune('0'+code/100))
	}()

	resp, err := r.ctl.Get("http://d/v1/events?session=session:v")
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	sc := bufio.NewScanner(resp.Body)
	sc.Buffer(make([]byte, 1<<20), 1<<24)
	var waiting *waitSnap
	for deadline := time.Now().Add(5 * time.Second); waiting == nil && time.Now().Before(deadline) && sc.Scan(); {
		var st daemonSnapshot
		json.Unmarshal(sc.Bytes(), &st)
		if len(st.Sessions) == 1 && len(st.Sessions[0].Waiting) == 1 {
			waiting = &st.Sessions[0].Waiting[0]
		}
	}
	if waiting == nil || !waiting.Vault {
		t.Fatalf("not waiting for the vault: %+v", waiting)
	}
	// An approval without the secret is refused.
	if code, _ := post("/v1/answer", map[string]any{"session": "session:v", "key": waiting.Key, "ttl": 60}); code != 400 {
		t.Fatalf("approved without a secret: %d", code)
	}
	content, _ := json.Marshal(map[string]any{"v": 1, "secret": testSecret, "hosts": []string{"api.example.test:" + r.port}, "env": "GH_TOKEN"})
	plain, _ := json.Marshal(vaultPlain{Name: "GitHub", Kind: credentialKind, Content: base64.RawURLEncoding.EncodeToString(content)})
	if code, out := post("/v1/answer", map[string]any{"session": "session:v", "key": waiting.Key, "ttl": 60, "secret": b64u(plain)}); code != 200 {
		t.Fatalf("answer: %d %s", code, out)
	}
	select {
	case out := <-got:
		if !strings.Contains(out, testSecret) || !strings.HasSuffix(out, " 2") {
			t.Fatalf("upstream saw %q", out)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("the request wasn't lent")
	}
	r.tab.mu.Lock()
	n := len(r.tab.asked)
	r.tab.mu.Unlock()
	if n != 0 {
		t.Fatalf("the tab was asked %d times", n)
	}

	// Once the app steps aside, the tab answers again.
	req, _ := http.NewRequest("DELETE", "http://d/v1/vault", nil)
	if resp, err := r.ctl.Do(req); err == nil {
		resp.Body.Close()
	}
	if r.d.vaultHas(7) {
		t.Fatal("still held after DELETE")
	}
}

// openDeviceBox opens a device box in Go: an independent reading of the
// format the app (Box.swift) and the tab (sealDeviceBox) share.
func openDeviceBox(xPriv *ecdh.PrivateKey, mPriv *mlkem.DecapsulationKey768, box, aad []byte) ([]byte, error) {
	if len(box) < 1+65+1088+12+16 || box[0] != 1 {
		return nil, errors.New("not a version 1 box")
	}
	ephX, ctM := box[1:66], box[66:66+1088]
	eph, err := ecdh.P256().NewPublicKey(ephX)
	if err != nil {
		return nil, err
	}
	ssX, err := xPriv.ECDH(eph)
	if err != nil {
		return nil, err
	}
	ssM, err := mPriv.Decapsulate(ctM)
	if err != nil {
		return nil, err
	}
	label := []byte("prfect/v1/device-box")
	h := sha256.New()
	for _, p := range [][]byte{label, ephX, ctM, xPriv.PublicKey().Bytes(), mPriv.EncapsulationKey().Bytes()} {
		h.Write(p)
	}
	key, err := hkdf.Key(sha256.New, append(ssM, ssX...), h.Sum(nil), string(label), 32)
	if err != nil {
		return nil, err
	}
	blk, _ := aes.NewCipher(key)
	gcm, _ := cipher.NewGCM(blk)
	rest := box[66+1088:]
	return gcm.Open(nil, rest[:12], rest[12:], aad)
}

// deviceBoxVector is testdata/device-box.json: keys, and a box the tab
// sealed to them. The Swift tests open the same box (VaultTests.swift).
type deviceBoxVector struct {
	P256Priv  string `json:"p256_priv"`  // raw scalar, hex
	MLKEMSeed string `json:"mlkem_seed"` // d ‖ z, hex
	Pub       string `json:"pub"`        // 0x01 ‖ P-256 ‖ ML-KEM, hex
	AAD       string `json:"aad"`
	Plaintext string `json:"plaintext"`
	Box       string `json:"box"` // hex
}

const sealDeviceBoxJS = `
import * as C from "./web/crypto.js";
const [pub, pt, id] = process.argv.slice(1);
const box = await C.sealDeviceBox(Buffer.from(pub, "hex"), new TextEncoder().encode(pt), C.deviceBoxAAD(Number(id)));
console.log(Buffer.from(box).toString("hex"));
`

// The tab's device boxes open with the Mac's keys (here in Go); a box made
// for one id doesn't open as another's, and the frozen vector still opens.
func TestDeviceBoxFromTheTab(t *testing.T) {
	if _, err := exec.LookPath("node"); err != nil {
		t.Skip("node not installed")
	}
	raw, err := os.ReadFile("testdata/device-box.json")
	if err != nil {
		t.Fatal(err)
	}
	var v deviceBoxVector
	if err := json.Unmarshal(raw, &v); err != nil {
		t.Fatal(err)
	}
	unhex := func(s string) []byte { b, _ := hex.DecodeString(s); return b }
	xPriv, err := ecdh.P256().NewPrivateKey(unhex(v.P256Priv))
	if err != nil {
		t.Fatal(err)
	}
	mPriv, err := mlkem.NewDecapsulationKey768(unhex(v.MLKEMSeed))
	if err != nil {
		t.Fatal(err)
	}
	pub := append(append([]byte{1}, xPriv.PublicKey().Bytes()...), mPriv.EncapsulationKey().Bytes()...)
	if hex.EncodeToString(pub) != v.Pub {
		t.Fatal("the vector's pub doesn't match its keys")
	}
	if pt, err := openDeviceBox(xPriv, mPriv, unhex(v.Box), []byte(v.AAD)); err != nil || string(pt) != v.Plaintext {
		t.Fatalf("frozen box: %q %v", pt, err)
	}

	secret := `{"name":"GitHub","kind":"credential","content":"eyJ2IjoxfQ"}`
	out, err := exec.Command("node", "--input-type=module", "-e", sealDeviceBoxJS, v.Pub, secret, "42").CombinedOutput()
	if err != nil {
		t.Fatalf("node: %v\n%s", err, out)
	}
	box := unhex(strings.TrimSpace(string(out)))
	if len(box) != 1+65+1088+12+len(secret)+16 {
		t.Fatalf("box is %d bytes", len(box))
	}
	pt, err := openDeviceBox(xPriv, mPriv, box, []byte("prfect/v1/credential/42"))
	if err != nil || string(pt) != secret {
		t.Fatalf("opened %q %v", pt, err)
	}
	if _, err := openDeviceBox(xPriv, mPriv, box, []byte("prfect/v1/credential/43")); err == nil {
		t.Fatal("opened as another credential's box")
	}
	// A box for someone else's keys doesn't open with these.
	other, _ := mlkem.GenerateKey768()
	otherPub := append(append([]byte{1}, xPriv.PublicKey().Bytes()...), other.EncapsulationKey().Bytes()...)
	out, _ = exec.Command("node", "--input-type=module", "-e", sealDeviceBoxJS, hex.EncodeToString(otherPub), secret, "42").CombinedOutput()
	if _, err := openDeviceBox(xPriv, mPriv, unhex(strings.TrimSpace(string(out))), []byte("prfect/v1/credential/42")); err == nil {
		t.Fatal("opened a box sealed to other keys")
	}
}

// asApp makes every caller pass as the signed prfect app.
func asApp(t *testing.T) {
	old := vaultPeerCheck
	vaultPeerCheck = func([]byte) error { return nil }
	peerChecks.Lock()
	clear(peerChecks.m)
	peerChecks.Unlock()
	t.Cleanup(func() {
		vaultPeerCheck = old
		peerChecks.Lock()
		clear(peerChecks.m)
		peerChecks.Unlock()
	})
}

// A process that isn't the signed prfect app can't register a vault, ask
// for a refresh, or answer a held request with a secret; it can still deny.
func TestDaemonVaultRefusesOtherProcesses(t *testing.T) {
	r := newDaemonRig(t)
	var asked [][]byte
	old := vaultPeerCheck
	vaultPeerCheck = func(tok []byte) error { asked = append(asked, tok); return errors.New("not the prfect app") }
	peerChecks.Lock()
	clear(peerChecks.m)
	peerChecks.Unlock()
	t.Cleanup(func() { vaultPeerCheck = old; peerChecks.Lock(); clear(peerChecks.m); peerChecks.Unlock() })

	call := func(method, path string, body any) (int, string) {
		b, _ := json.Marshal(body)
		req, _ := http.NewRequest(method, "http://d"+path, strings.NewReader(string(b)))
		resp, err := r.ctl.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		out, _ := io.ReadAll(resp.Body)
		return resp.StatusCode, string(out)
	}
	pub := make([]byte, 1+65+1184)
	pub[0] = 1
	for _, c := range []struct{ method, path string }{{"POST", "/v1/vault"}, {"DELETE", "/v1/vault"}, {"POST", "/v1/vault/refresh"}} {
		if code, out := call(c.method, c.path, map[string]any{"pub": b64u(pub), "ids": []int64{7}}); code != 403 || !strings.Contains(out, "only the prfect app") {
			t.Fatalf("%s %s from another process: %d %s", c.method, c.path, code, out)
		}
	}
	if r.d.vaultHas(7) {
		t.Fatal("registered anyway")
	}
	if runtime.GOOS == "darwin" && (len(asked) == 0 || len(asked[0]) != 32) {
		t.Fatalf("the check wasn't given an audit token: %x", asked)
	}

	// A request held for the vault (registered by the app, then the app's
	// gone from the socket): a secret from elsewhere is refused, a deny isn't.
	r.d.mu.Lock()
	r.d.vault = &macVault{pub: pub, ids: map[int64]bool{7: true}, seen: time.Now()}
	r.d.mu.Unlock()
	e := r.env(t, "session:x")
	ua, _ := url.Parse(e["HTTPS_PROXY"])
	pw, _ := ua.User.Password()
	done := make(chan int, 1)
	go func() {
		code, _ := r.get(t, r.client(t, "rex-01a2", pw), "api.example.test", "token "+e["GH_TOKEN"])
		done <- code
	}()
	var key string
	for i := 0; i < 100 && key == ""; i++ {
		for _, s := range r.d.snapshot("session:x", 10).Sessions {
			for _, w := range s.Waiting {
				if w.Vault {
					key = w.Key
				}
			}
		}
		time.Sleep(20 * time.Millisecond)
	}
	if key == "" {
		t.Fatal("not held for the vault")
	}
	if code, out := call("POST", "/v1/answer", map[string]any{"session": "session:x", "key": key, "ttl": 60, "secret": b64u([]byte(`{"name":"x"}`))}); code != 403 {
		t.Fatalf("a secret from another process: %d %s", code, out)
	}
	if code, out := call("POST", "/v1/answer", map[string]any{"session": "session:x", "key": key, "ttl": 0}); code != 200 {
		t.Fatalf("deny: %d %s", code, out)
	}
	select {
	case code := <-done:
		if code == 200 {
			t.Fatal("lent after a deny")
		}
	case <-time.After(5 * time.Second):
		t.Fatal("the deny didn't end the request")
	}
}

// The audit token is this process's own when it talks to itself: the
// kernel's, not something the peer says.
func TestPeerTokenIsTheKernels(t *testing.T) {
	if runtime.GOOS != "darwin" {
		t.Skip("LOCAL_PEERTOKEN is macOS's")
	}
	dir := t.TempDir()
	ln, err := net.Listen("unix", filepath.Join(dir, "s"))
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	go func() {
		c, err := net.Dial("unix", filepath.Join(dir, "s"))
		if err == nil {
			time.Sleep(time.Second)
			c.Close()
		}
	}()
	c, err := ln.Accept()
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	tok, err := peerToken(c.(*net.UnixConn))
	if err != nil {
		t.Fatal(err)
	}
	// audit_token_t: val[5] is the pid.
	if pid := binary.LittleEndian.Uint32(tok[20:24]); int(pid) != os.Getpid() {
		t.Fatalf("token pid %d, want %d", pid, os.Getpid())
	}
	// Outside the app bundle, the real check refuses: no bundled helper.
	if err := checkPeerSignature(tok); err == nil || !strings.Contains(err.Error(), "inside the prfect app") {
		t.Fatalf("checked outside the app: %v", err)
	}
}

// prfect want says where it waits, and status who answers: this Mac's
// vault for what it holds, the approver or the tab for the rest.
func TestWhereRequestsWait(t *testing.T) {
	r := newDaemonRig(t)
	r.env(t, "session:w")
	where := func() string {
		resp, err := r.ctl.Get("http://d/v1/want/where?session=session:w&q=7")
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		b, _ := io.ReadAll(resp.Body)
		return string(b)
	}
	if got := where(); got != "in the prfect tab" {
		t.Fatalf("no vault: %q", got)
	}
	st := r.d.snapshot("", 0)
	if len(st.Vault) != 0 || st.approvedBy() != "approve in your tab" {
		t.Fatalf("no vault: %v %q", st.Vault, st.approvedBy())
	}
	r.d.mu.Lock()
	r.d.vault = &macVault{ids: map[int64]bool{7: true}, seen: time.Now()}
	r.d.mu.Unlock()
	if got := where(); !strings.Contains(got, "Touch ID on this Mac") {
		t.Fatalf("vault: %q", got)
	}
	st = r.d.snapshot("", 0)
	if len(st.Vault) != 1 || !strings.Contains(st.approvedBy(), "Touch ID on this Mac") {
		t.Fatalf("vault: %v %q", st.Vault, st.approvedBy())
	}
	st.Approver = "Touch ID on far-away"
	st.Catalog = append(st.Catalog, catalogEntry{Name: "other"})
	if got := st.approvedBy(); !strings.Contains(got, "for "+st.Vault[0]+"; the rest: Touch ID on far-away") {
		t.Fatalf("mixed: %q", got)
	}
}

func TestBusyCountsLiveLeases(t *testing.T) {
	r := newDaemonRig(t)
	r.env(t, "session:b")
	if r.d.busy() {
		t.Fatal("busy with nothing lent")
	}
	s := r.d.session("session:b")
	s.b.mu.Lock()
	s.b.leases["old"] = &lease{until: time.Now().Add(-time.Minute)}
	s.b.mu.Unlock()
	if r.d.busy() {
		t.Fatal("an expired lease kept it busy")
	}
	s.b.mu.Lock()
	s.b.leases["now"] = &lease{until: time.Now().Add(time.Hour)}
	s.b.mu.Unlock()
	if !r.d.busy() {
		t.Fatal("a live lease didn't")
	}
}
