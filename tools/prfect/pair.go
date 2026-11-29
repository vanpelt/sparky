package main

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/ecdh"
	"crypto/hkdf"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"log"
	"net/http"
	"os"
	"os/exec"
	"os/user"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"time"
)

// CLI <-> browser pairing: `prfect open` decrypts files without ever holding
// the account private key. The user's unlocked browser tab does the one step
// that needs the key, and only after the user approves it there.
//
// Protocol (web/pair.js is the other half; the relay is relay.go):
//
//  1. The CLI asks the server for a pairing session (token auth), makes an
//     ephemeral P-256 key pair c and a 32-byte secret s, and opens
//     <origin>/#pair=<id>.<b64u s>.<b64u c.pub>. The fragment after # never
//     leaves the browser, so the server never learns s.
//  2. The tab (signed in to the same account, and only after the user clicks
//     Connect) makes an ephemeral key pair t and derives
//     th  = SHA-256("prfect/v1/pair" || 0 || id || 0 || c.pub || t.pub)
//     okm = HKDF-SHA256(ikm = ECDH(t, c), salt = s, info = th, 96 bytes)
//     = key CLI->tab || key tab->CLI || confirm key
//     and sends {t:"hello", pub: t.pub, mac: HMAC(confirm, "prfect/v1/pair/tab")}.
//     Only someone holding s can produce that MAC, so the relay can't sit in
//     the middle. The ECDH keeps past sessions safe if s leaks later.
//  3. Everything after that is {t:"msg", n, ct}: AES-256-GCM with a per-direction
//     counter nonce and th as AAD. Messages must arrive in order.
//  4. The CLI asks {type:"open", id}. The tab fetches the box itself, decrypts
//     it to show the user its name, and on approval tells the server to let
//     this pairing download that one blob, then replies with the box's HPKE
//     shared secret. The secret opens that box and nothing else, and the
//     plaintext never crosses the relay.

const (
	pairLabel    = "prfect/v1/pair"
	pairTabProof = "prfect/v1/pair/tab"
)

type pairKeys struct {
	th, cliToTab, tabToCli, confirm []byte
}

func derivePairKeys(id string, secret, cliPub, tabPub, shared []byte) (pairKeys, error) {
	h := sha256.New()
	h.Write([]byte(pairLabel))
	h.Write([]byte{0})
	h.Write([]byte(id))
	h.Write([]byte{0})
	h.Write(cliPub)
	h.Write(tabPub)
	th := h.Sum(nil)
	okm, err := hkdf.Key(sha256.New, shared, secret, string(th), 96)
	if err != nil {
		return pairKeys{}, err
	}
	return pairKeys{th, okm[:32], okm[32:64], okm[64:]}, nil
}

func tabProof(k pairKeys) []byte {
	m := hmac.New(sha256.New, k.confirm)
	m.Write([]byte(pairTabProof))
	return m.Sum(nil)
}

// pairCipher is one direction of the channel.
type pairCipher struct {
	aead cipher.AEAD
	ad   []byte
	n    uint64
}

func newPairCipher(key, th []byte) *pairCipher {
	b, _ := aes.NewCipher(key)
	g, _ := cipher.NewGCM(b)
	return &pairCipher{aead: g, ad: th}
}

func pairNonce(n uint64) []byte {
	nonce := make([]byte, 12)
	binary.BigEndian.PutUint64(nonce[4:], n)
	return nonce
}

type pairWire struct {
	T   string `json:"t"`
	N   uint64 `json:"n,omitempty"`
	CT  string `json:"ct,omitempty"`
	Pub string `json:"pub,omitempty"`
	MAC string `json:"mac,omitempty"`
}

func (c *pairCipher) seal(v any) pairWire {
	pt, _ := json.Marshal(v)
	w := pairWire{T: "msg", N: c.n, CT: b64u(c.aead.Seal(nil, pairNonce(c.n), pt, c.ad))}
	c.n++
	return w
}

func (c *pairCipher) open(w pairWire, v any) error {
	if w.T != "msg" || w.N != c.n {
		return fmt.Errorf("unexpected message %q #%d (want #%d)", w.T, w.N, c.n)
	}
	ct, err := unb64u(w.CT)
	if err != nil {
		return err
	}
	pt, err := c.aead.Open(nil, pairNonce(c.n), ct, c.ad)
	if err != nil {
		return errors.New("pairing message failed to authenticate")
	}
	c.n++
	return json.Unmarshal(pt, v)
}

func b64u(b []byte) string { return base64.RawURLEncoding.EncodeToString(b) }
func unb64u(s string) ([]byte, error) {
	return base64.RawURLEncoding.DecodeString(strings.TrimRight(s, "="))
}

// ---- opening a box with a shared secret from the tab ----

// hpkeKeyNonce runs the RFC 9180 key schedule (base mode, section 5.1) from a
// KEM shared secret. Go's crypto/hpke only starts from a private key, and here
// the private key is in the browser, so this is the remaining half.
func hpkeKeyNonce(s *BoxSuite, sharedSecret []byte) (key, nonce []byte, err error) {
	if s.KDF.ID() != 0x0001 || s.AEAD.ID() != 0x0002 {
		return nil, nil, fmt.Errorf("suite %d: remote open supports HKDF-SHA256/AES-256-GCM only", s.ID)
	}
	suiteID := []byte("HPKE")
	suiteID = binary.BigEndian.AppendUint16(suiteID, s.KEM.ID())
	suiteID = binary.BigEndian.AppendUint16(suiteID, s.KDF.ID())
	suiteID = binary.BigEndian.AppendUint16(suiteID, s.AEAD.ID())
	extract := func(salt []byte, label string, ikm []byte) []byte {
		labeled := append(append(append([]byte("HPKE-v1"), suiteID...), label...), ikm...)
		prk, _ := hkdf.Extract(sha256.New, labeled, salt)
		return prk
	}
	expand := func(prk []byte, label string, info []byte, n int) ([]byte, error) {
		labeled := binary.BigEndian.AppendUint16(nil, uint16(n))
		labeled = append(append(append(append(labeled, "HPKE-v1"...), suiteID...), label...), info...)
		return hkdf.Expand(sha256.New, prk, string(labeled), n)
	}
	ctx := []byte{0x00} // mode_base
	ctx = append(ctx, extract(nil, "psk_id_hash", nil)...)
	ctx = append(ctx, extract(nil, "info_hash", s.Info)...)
	secret := extract(sharedSecret, "secret", nil)
	if key, err = expand(secret, "key", ctx, 32); err != nil {
		return nil, nil, err
	}
	nonce, err = expand(secret, "base_nonce", ctx, 12)
	return key, nonce, err
}

// openWithSecret decrypts a box given its HPKE shared secret, without any
// private key. Single-shot HPKE uses sequence number 0, so the nonce is
// base_nonce itself, and the AAD is empty.
func openWithSecret(box, sharedSecret []byte) (SealMeta, []byte, error) {
	if len(box) == 0 {
		return SealMeta{}, nil, errors.New("empty box")
	}
	suite, err := suiteByID(box[0])
	if err != nil {
		return SealMeta{}, nil, err
	}
	if len(box) < suite.MinBox() {
		return SealMeta{}, nil, errors.New("short box")
	}
	key, nonce, err := hpkeKeyNonce(suite, sharedSecret)
	if err != nil {
		return SealMeta{}, nil, err
	}
	b, _ := aes.NewCipher(key)
	g, _ := cipher.NewGCM(b)
	pt, err := g.Open(nil, nonce, box[1+suite.EncLen:], nil)
	if err != nil {
		return SealMeta{}, nil, errors.New("box didn't decrypt with the secret from the browser")
	}
	return parsePlaintext(pt)
}

// ---- `prfect open` ----

type pairClient struct {
	server, token, id string
	pending           []pairWire
}

func (c *pairClient) do(method, path string, body, out any) error {
	var rd io.Reader
	if body != nil {
		b, _ := json.Marshal(body)
		rd = bytes.NewReader(b)
	}
	req, _ := http.NewRequest(method, c.server+path, rd)
	req.Header.Set("Authorization", "Bearer "+c.token)
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode != 200 {
		var e struct{ Error string }
		json.NewDecoder(resp.Body).Decode(&e)
		return fmt.Errorf("%s %s: %d %s", method, path, resp.StatusCode, e.Error)
	}
	if out != nil {
		return json.NewDecoder(resp.Body).Decode(out)
	}
	return nil
}

// next long-polls until the tab sends something or deadline passes.
func (c *pairClient) next(deadline time.Time) (pairWire, error) {
	for len(c.pending) == 0 {
		if time.Now().After(deadline) {
			return pairWire{}, errors.New("timed out waiting for the browser")
		}
		var r struct {
			Messages []pairWire `json:"messages"`
			Closed   bool       `json:"closed"`
		}
		if err := c.do("GET", "/api/pair/"+c.id+"/cli", nil, &r); err != nil {
			return pairWire{}, err
		}
		c.pending = append(c.pending, r.Messages...)
		if len(c.pending) == 0 && r.Closed {
			return pairWire{}, errors.New("the browser closed the pairing")
		}
	}
	w := c.pending[0]
	c.pending = c.pending[1:]
	return w, nil
}

type pairMsg struct {
	Type   string  `json:"type"`
	ID     int64   `json:"id,omitempty"`
	Suite  byte    `json:"suite,omitempty"`
	Secret string  `json:"secret,omitempty"`
	Reason string  `json:"reason,omitempty"`
	Host   string  `json:"host,omitempty"`
	User   string  `json:"user,omitempty"`
	Cmd    string  `json:"cmd,omitempty"`
	IDs    []int64 `json:"ids,omitempty"`
}

func openCmd(args []string) {
	fs := flag.NewFlagSet("open", flag.ExitOnError)
	server := fs.String("server", "http://localhost:8787", "prfect server URL")
	token := fs.String("token", os.Getenv("PRFECT_TOKEN"), "account token (or $PRFECT_TOKEN)")
	dir := fs.String("dir", ".", "where to write decrypted files")
	force := fs.Bool("force", false, "overwrite existing files")
	browser := fs.Bool("browser", true, "open the pairing link in the default browser")
	fs.Parse(args)
	if *token == "" || fs.NArg() == 0 {
		usage()
	}
	var ids []int64
	for _, a := range fs.Args() {
		id, err := strconv.ParseInt(strings.TrimPrefix(a, "#"), 10, 64)
		if err != nil {
			log.Fatalf("%q is not a blob id (see the numbers in the web vault)", a)
		}
		ids = append(ids, id)
	}
	c := &pairClient{server: strings.TrimRight(*server, "/"), token: *token}

	// 1. Session, ephemeral key, secret, link.
	var created struct{ ID string }
	if err := c.do("POST", "/api/pair", nil, &created); err != nil {
		log.Fatal(err)
	}
	c.id = created.ID
	defer c.do("DELETE", "/api/pair/"+c.id+"/cli", nil, nil)
	priv, _ := ecdh.P256().GenerateKey(rand.Reader)
	secret := make([]byte, 32)
	rand.Read(secret)
	cliPub := priv.PublicKey().Bytes()
	link := fmt.Sprintf("%s/#pair=%s.%s.%s", c.server, c.id, b64u(secret), b64u(cliPub))
	if *browser && launchBrowser(link) == nil {
		fmt.Fprintf(os.Stderr, "Approve in your browser: the prfect tab must be signed in and unlocked.\nIf no tab opened, visit:\n  %s\n", link)
	} else {
		fmt.Fprintf(os.Stderr, "pair-url: %s\n", link)
	}

	// 2. The tab's hello, checked against the secret only we and it know.
	w, err := c.next(time.Now().Add(5 * time.Minute))
	if err != nil {
		log.Fatal(err)
	}
	if w.T == "decline" {
		log.Fatal("declined in the browser")
	}
	tabPub, err := unb64u(w.Pub)
	if w.T != "hello" || err != nil {
		log.Fatalf("unexpected first message %q", w.T)
	}
	tpk, err := ecdh.P256().NewPublicKey(tabPub)
	if err != nil {
		log.Fatal(err)
	}
	shared, err := priv.ECDH(tpk)
	if err != nil {
		log.Fatal(err)
	}
	keys, err := derivePairKeys(c.id, secret, cliPub, tabPub, shared)
	if err != nil {
		log.Fatal(err)
	}
	if mac, _ := unb64u(w.MAC); !hmac.Equal(mac, tabProof(keys)) {
		log.Fatal("REFUSING: the browser's hello doesn't prove it saw the pairing link (relay tampering?)")
	}
	out, in := newPairCipher(keys.cliToTab, keys.th), newPairCipher(keys.tabToCli, keys.th)
	send := func(m pairMsg) {
		if err := c.do("POST", "/api/pair/"+c.id+"/cli", out.seal(m), nil); err != nil {
			log.Fatal(err)
		}
	}
	defer send(pairMsg{Type: "bye"})
	fmt.Fprintln(os.Stderr, "paired with the browser over an end-to-end encrypted channel")

	host, _ := os.Hostname()
	who := ""
	if u, err := user.Current(); err == nil {
		who = u.Username
	}
	argv := []string{"prfect", "open"} // never echo the token
	for _, id := range ids {
		argv = append(argv, strconv.FormatInt(id, 10))
	}
	send(pairMsg{Type: "info", Host: host, User: who, Cmd: strings.Join(argv, " "), IDs: ids})

	// 3. One request per blob; each needs the tab's approval.
	failed := 0
	for _, id := range ids {
		send(pairMsg{Type: "open", ID: id})
		w, err := c.next(time.Now().Add(10 * time.Minute))
		if err != nil {
			log.Fatal(err)
		}
		var reply pairMsg
		if err := in.open(w, &reply); err != nil {
			log.Fatal(err)
		}
		switch {
		case reply.Type == "bye":
			log.Fatal("the browser ended the pairing")
		case reply.Type == "deny" && reply.ID == id:
			fmt.Fprintf(os.Stderr, "#%d: denied in the browser%s\n", id, suffix(reply.Reason))
			failed++
			continue
		case reply.Type != "key" || reply.ID != id:
			log.Fatalf("unexpected reply %q for #%d", reply.Type, reply.ID)
		}
		ss, err := unb64u(reply.Secret)
		if err != nil {
			log.Fatal(err)
		}
		path, n, err := c.fetchAndOpen(id, reply.Suite, ss, *dir, *force)
		if err != nil {
			fmt.Fprintf(os.Stderr, "#%d: %v\n", id, err)
			failed++
			continue
		}
		fmt.Printf("opened #%d -> %s (%d bytes)\n", id, path, n)
	}
	if failed > 0 {
		send(pairMsg{Type: "bye"})
		c.do("DELETE", "/api/pair/"+c.id+"/cli", nil, nil)
		os.Exit(1)
	}
}

func suffix(reason string) string {
	if reason == "" {
		return ""
	}
	return ": " + reason
}

func (c *pairClient) fetchAndOpen(id int64, suite byte, ss []byte, dir string, force bool) (string, int, error) {
	req, _ := http.NewRequest("GET", fmt.Sprintf("%s/api/pair/%s/blobs/%d", c.server, c.id, id), nil)
	req.Header.Set("Authorization", "Bearer "+c.token)
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		return "", 0, err
	}
	box, err := io.ReadAll(io.LimitReader(resp.Body, maxBlob+1))
	resp.Body.Close()
	if err != nil {
		return "", 0, err
	}
	if resp.StatusCode != 200 {
		return "", 0, fmt.Errorf("download: %d %s", resp.StatusCode, bytes.TrimSpace(box))
	}
	if len(box) == 0 || box[0] != suite {
		return "", 0, errors.New("downloaded box doesn't match what the browser opened")
	}
	meta, content, err := openWithSecret(box, ss)
	if err != nil {
		return "", 0, err
	}
	path := outputPath(dir, meta.Name, id, force)
	if err := os.WriteFile(path, content, 0o600); err != nil {
		return "", 0, err
	}
	return path, len(content), nil
}

// outputPath picks a file name from the box's metadata. Whoever sealed the box
// chose that name, so treat it as untrusted: base name only, no dotfiles, and
// never overwrite unless asked.
func outputPath(dir, name string, id int64, force bool) string {
	name = filepath.Base(filepath.Clean("/" + strings.ReplaceAll(name, "\\", "/")))
	if name == "/" || name == "." || name == "" || strings.HasPrefix(name, ".") {
		name = fmt.Sprintf("prfect-%d", id)
	}
	path := filepath.Join(dir, name)
	if force {
		return path
	}
	ext := filepath.Ext(name)
	stem := strings.TrimSuffix(name, ext)
	for i := 1; ; i++ {
		if _, err := os.Lstat(path); errors.Is(err, os.ErrNotExist) {
			return path
		}
		path = filepath.Join(dir, fmt.Sprintf("%s (%d)%s", stem, i, ext))
	}
}

func launchBrowser(url string) error {
	switch runtime.GOOS {
	case "darwin":
		return exec.Command("open", url).Run()
	case "windows":
		return exec.Command("rundll32", "url.dll,FileProtocolHandler", url).Run()
	default:
		return exec.Command("xdg-open", url).Run()
	}
}
