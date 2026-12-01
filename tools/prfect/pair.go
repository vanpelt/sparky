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
	"fmt"
	"io"
	"log"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"time"

	"github.com/spf13/cobra"
)

// CLI <-> browser pairing: `prfect download` decrypts files without ever holding
// the account private key. The user's unlocked browser tab does the one step
// that needs the key, and only after the user approves it there.
//
// Protocol (web/pair.js is the other half; the relay is relay.go). The CLI
// must be a trusted device (`prfect login`, login.go): it holds a device key d
// whose public half the vault holder approved, and it pinned the account
// public key A at enrollment.
//
//  1. The CLI makes an ephemeral P-256 key pair c, signs
//     "prfect/v2/pair-cli" || 0 || device id || 0 || c.pub with d, and creates
//     a pairing. Unlocked tabs are long-polling for exactly this.
//  2. A tab checks the device record's MAC (only the vault holder can make
//     one, see devices.go) and the signature, so it knows c belongs to that
//     device. It makes an ephemeral key pair t and derives
//     th  = SHA-256("prfect/v2/pair" || 0 || id || 0 || d.pub || c.pub || t.pub || A)
//     ikm = ECDH(t, c) || ECDH(a, c)        (a = the account private key)
//     okm = HKDF-SHA256(ikm, salt = "", info = th, 96 bytes)
//     = key CLI->tab || key tab->CLI || confirm key
//     and sends {t:"hello", pub: t.pub, mac: HMAC(confirm, "prfect/v2/pair/tab")}.
//     The CLI computes ECDH(c, A) for the second half, so a valid MAC proves
//     the other end holds the account private key: the relay can't stand in
//     for the tab, and it can't stand in for the CLI without the device key.
//  3. Everything after that is {t:"msg", n, ct}: AES-256-GCM with a per-direction
//     counter nonce and th as AAD. Messages must arrive in order.
//  4. The CLI asks {type:"open", id}. The tab fetches the box itself, decrypts
//     it to show the user its name, and on approval tells the server to let
//     this pairing download that one blob, then replies with the box's HPKE
//     shared secret. The secret opens that box and nothing else, and the
//     plaintext never crosses the relay. Suite-3 (X-Wing) boxes work the same
//     way: the secret is X-Wing's shared secret, and the key schedule below
//     takes the KEM id from the box's suite.
//  5. `prfect upload --pq` asks {type:"pqkey"} and gets {type:"pqkey",
//     suite: 3, pub}: the account's post-quantum public key, from the tab's
//     own keyring, so the server can't substitute one (pq.go).

const (
	pairLabel    = "prfect/v2/pair"
	pairTabProof = "prfect/v2/pair/tab"
)

func pairCLIMessage(deviceID string, cliPub []byte) []byte {
	return append([]byte("prfect/v2/pair-cli\x00"+deviceID+"\x00"), cliPub...)
}

type pairKeys struct {
	th, cliToTab, tabToCli, confirm []byte
}

// derivePairKeys: ephemeral is ECDH(c, t), static is ECDH(c, A) = ECDH(a, c).
func derivePairKeys(id string, devicePub, cliPub, tabPub, accountPub, ephemeral, static []byte) (pairKeys, error) {
	h := sha256.New()
	h.Write([]byte(pairLabel))
	h.Write([]byte{0})
	h.Write([]byte(id))
	h.Write([]byte{0})
	for _, b := range [][]byte{devicePub, cliPub, tabPub, accountPub} {
		h.Write(b)
	}
	th := h.Sum(nil)
	ikm := append(append([]byte{}, ephemeral...), static...)
	okm, err := hkdf.Key(sha256.New, ikm, nil, string(th), 96)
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
	// Caps (hello only) is what the tab supports beyond the base protocol:
	// "pin" (confirmPin). It isn't authenticated; a relay that strips it only
	// costs the device a hand-off key, never a wrong pin.
	Caps []string `json:"caps,omitempty"`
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

// ---- `prfect download` ----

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
	req.Header.Set("User-Agent", fmt.Sprintf("prfect-cli (%s; %s)", runtime.GOOS, runtime.GOARCH))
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
	Pub    string  `json:"pub,omitempty"` // pqkey: the suite-3 public key (pq.go); pin: the current default account key
	Reason string  `json:"reason,omitempty"`
	Cmd    string  `json:"cmd,omitempty"`
	IDs    []int64 `json:"ids,omitempty"`
	TTL    int64   `json:"ttl,omitempty"`    // open, for credentials: seconds the run asks for (0: until its command exits)
	Follow string  `json:"follow,omitempty"` // pin: this device's rotation hand-off key (follow.go)
	From   string  `json:"from,omitempty"`   // key: where the item lives, "" for your own vault, else e.g. team “infra” (run.go: your own credentials win)
}

// tabLink is an approved, end-to-end encrypted channel to the open tab.
// `prfect download` and `prfect run` both use one.
type tabLink struct {
	c       *pairClient
	in, out *pairCipher
	dev     *deviceConfig // who we signed in as (run reports seal to its pinned account key)
}

// errDenied means the tab said no to one item; the session stays usable.
type errDenied struct{ reason string }

func (e errDenied) Error() string { return "denied in the browser" + suffix(e.reason) }

// startPairing signs in as this device, offers a pairing signed by the device
// key, and waits for a tab's hello, which only the account key can produce.
// cmd is what the tab shows as the command asking.
func startPairing(srv, cmd string, ids []int64, browser bool) (*tabLink, error) {
	return startPairingWith(srv, cmd, ids, pairOpts{browser: browser, wait: 5 * time.Minute})
}

type pairOpts struct {
	browser bool          // open prfect in the browser if no tab is listening
	wait    time.Duration // for the tab's hello
	online  bool          // only if a tab is already listening (else errNoTab)
}

var errNoTab = errors.New("no unlocked prfect tab is open")

func startPairingWith(srv, cmd string, ids []int64, o pairOpts) (*tabLink, error) {
	dev, key, token, err := deviceSession(srv)
	var moved *errPinMoved
	if errors.As(err, &moved) {
		// The key was rotated and no statement verified (no hand-off key yet).
		// Pair with the key we pinned: only a tab holding it can answer, and
		// that tab confirms the new key over the channel (confirmPin).
		notef("The account key changed since this device pinned it. Asking your prfect tab to confirm the new one…")
	} else if err != nil {
		return nil, err
	}
	c := &pairClient{server: srv, token: token}
	accountPub, _ := unb64u(dev.AccountPub)
	acct, err := ecdh.P256().NewPublicKey(accountPub)
	if err != nil {
		return nil, err
	}
	priv, _ := ecdh.P256().GenerateKey(rand.Reader)
	cliPub := priv.PublicKey().Bytes()
	sig, err := key.Sign(pairCLIMessage(dev.ID, cliPub))
	if err != nil {
		return nil, err
	}
	var created struct {
		ID        string
		TabOnline bool `json:"tabOnline"`
	}
	// pinned tells the tab which keyring key to answer with (a device that
	// hasn't followed a rotation yet pinned a retired one).
	if err := c.do("POST", "/api/pair", map[string]string{"pub": b64u(cliPub), "sig": b64u(sig), "pinned": dev.AccountPub}, &created); err != nil {
		return nil, err
	}
	c.id = created.ID
	s := &tabLink{c: c, dev: dev}
	fail := func(err error) (*tabLink, error) { c.do("DELETE", "/api/pair/"+c.id+"/cli", nil, nil); return nil, err }
	switch {
	case o.online && !created.TabOnline:
		return fail(errNoTab)
	case created.TabOnline:
		notef("Waiting for your prfect tab to answer…")
	case o.browser && launchBrowser(srv+"/") == nil:
		notef("Opened prfect in your browser: sign in or unlock it to answer.")
	default:
		notef("Open %s in your browser and unlock it to answer.", srv)
	}

	w, err := c.next(time.Now().Add(o.wait))
	if err != nil {
		return fail(err)
	}
	if w.T == "decline" {
		return fail(errors.New("declined in the browser"))
	}
	tabPub, err := unb64u(w.Pub)
	if w.T != "hello" || err != nil {
		return fail(fmt.Errorf("unexpected first message %q", w.T))
	}
	tpk, err := ecdh.P256().NewPublicKey(tabPub)
	if err != nil {
		return fail(err)
	}
	eph, err := priv.ECDH(tpk)
	if err != nil {
		return fail(err)
	}
	static, err := priv.ECDH(acct)
	if err != nil {
		return fail(err)
	}
	keys, err := derivePairKeys(c.id, key.Public(), cliPub, tabPub, accountPub, eph, static)
	if err != nil {
		return fail(err)
	}
	if mac, _ := unb64u(w.MAC); !hmac.Equal(mac, tabProof(keys)) {
		return fail(errors.New("REFUSING: the answer didn't come from a holder of your account key (relay tampering?)"))
	}
	s.out, s.in = newPairCipher(keys.cliToTab, keys.th), newPairCipher(keys.tabToCli, keys.th)
	notef("%s", dimStyle.Render("connected to your browser over an end-to-end encrypted channel"))
	if err := s.send(pairMsg{Type: "info", Cmd: cmd, IDs: ids}); err != nil {
		return fail(err)
	}
	// A tab that offers "pin" tells this device the current account key and
	// its rotation hand-off key (follow.go). Ask when we lack either.
	if slicesContains(w.Caps, "pin") && (moved != nil || dev.Follow == "") {
		if err := s.confirmPin(srv, moved); err != nil {
			return fail(err)
		}
	} else if moved != nil {
		return fail(moved)
	}
	return s, nil
}

func slicesContains(v []string, x string) bool {
	for _, s := range v {
		if s == x {
			return true
		}
	}
	return false
}

// confirmPin asks the tab, which just proved it holds the pinned account key,
// for the current default key and this device's hand-off key, and re-pins.
// moved (if set) is what the server claims the key is now: the tab must agree.
func (s *tabLink) confirmPin(srv string, moved *errPinMoved) error {
	if err := s.send(pairMsg{Type: "pin"}); err != nil {
		return err
	}
	w, err := s.c.next(time.Now().Add(time.Minute))
	if err != nil {
		return err
	}
	var reply pairMsg
	if err := s.in.open(w, &reply); err != nil {
		return err
	}
	if reply.Type != "pin" {
		return fmt.Errorf("unexpected reply %q to a pin request", reply.Type)
	}
	pub, err := unb64u(reply.Pub)
	if err != nil {
		return err
	}
	suite, err := suiteByID(reply.Suite)
	if err != nil {
		return fmt.Errorf("%v: the account moved to a newer format, so update prfect (prfect upgrade)", err)
	}
	if _, err := suite.PublicKey(pub); err != nil {
		return err
	}
	if fk, err := unb64u(reply.Follow); err != nil || len(fk) != 32 {
		return errors.New("the tab sent a malformed hand-off key")
	}
	if moved != nil && reply.Pub != moved.server {
		return fmt.Errorf("REFUSING: your tab says the account key is %s, but the server says %s", fingerprint(pub), fingerprint(mustB64(moved.server)))
	}
	d := s.dev
	changed := reply.Pub != d.AccountPub
	d.AccountPub, d.Suite, d.Follow = reply.Pub, reply.Suite, reply.Follow
	devs := loadDevices()
	devs[srv] = d
	if err := saveDevices(devs); err != nil {
		return err
	}
	if changed {
		okf("re-pinned the new account key %s %s", boldStyle.Render(fingerprint(pub)), dimStyle.Render("(confirmed by your tab, which proved it holds the old one)"))
	}
	return nil
}

func mustB64(s string) []byte { b, _ := unb64u(s); return b }

func (s *tabLink) send(m pairMsg) error {
	return s.c.do("POST", "/api/pair/"+s.c.id+"/cli", s.out.seal(m), nil)
}

// close says goodbye and removes the pairing from the relay.
func (s *tabLink) close() {
	if s.out != nil {
		s.send(pairMsg{Type: "bye"})
	}
	s.c.do("DELETE", "/api/pair/"+s.c.id+"/cli", nil, nil)
}

// open asks the tab for one item. On approval the tab sends that box's HPKE
// secret; this downloads the box and decrypts it here.
func (s *tabLink) open(id int64) (SealMeta, []byte, error) {
	return s.openFor(id, 0)
}

// openFor is open for credentials: ttl is how long the run asks to use them,
// for the tab to show (0: until the command exits).
func (s *tabLink) openFor(id int64, ttl time.Duration) (SealMeta, []byte, error) {
	meta, content, _, err := s.openFrom(id, ttl)
	return meta, content, err
}

// openFrom is openFor, plus where the tab says the item lives: "" for your
// own vault, else a team or the account that shared it.
func (s *tabLink) openFrom(id int64, ttl time.Duration) (SealMeta, []byte, string, error) {
	fail := func(err error) (SealMeta, []byte, string, error) { return SealMeta{}, nil, "", err }
	if err := s.send(pairMsg{Type: "open", ID: id, TTL: int64(ttl / time.Second)}); err != nil {
		return fail(err)
	}
	w, err := s.c.next(time.Now().Add(10 * time.Minute))
	if err != nil {
		return fail(err)
	}
	var reply pairMsg
	if err := s.in.open(w, &reply); err != nil {
		return fail(err)
	}
	switch {
	case reply.Type == "bye":
		return fail(errors.New("the browser ended the pairing"))
	case reply.Type == "deny" && reply.ID == id:
		return fail(errDenied{reply.Reason})
	case reply.Type != "key" || reply.ID != id:
		return fail(fmt.Errorf("unexpected reply %q for #%d", reply.Type, reply.ID))
	}
	ss, err := unb64u(reply.Secret)
	if err != nil {
		return fail(err)
	}
	meta, content, err := s.c.fetchAndOpen(id, reply.Suite, ss)
	return meta, content, reply.From, err
}

func parseIDs(args []string) []int64 {
	var ids []int64
	for _, a := range args {
		id, err := strconv.ParseInt(strings.TrimPrefix(a, "#"), 10, 64)
		if err != nil {
			log.Fatalf("%q is not an item id (see the numbers in the web vault)", a)
		}
		ids = append(ids, id)
	}
	return ids
}

func downloadCommand() *cobra.Command {
	c := &cobra.Command{
		Use:     "download [flags] <id>...",
		Aliases: []string{"open"},
		Short:   "Decrypt items from your vault",
		Long: `Decrypt items through your open prfect tab. The tab decrypts with your
passkey and hands the files to this trusted device over an encrypted
channel; the passkey never leaves the browser.

Item ids are the numbers shown in the vault. Folders are restored as folders.`,
		Example: `prfect download 42
prfect download --dir ~/Desktop 42 43`,
		GroupID: "vault",
		Args:    needArgs("item id"),
	}
	f := c.Flags()
	server := serverFlag(c)
	dir := f.String("dir", ".", "write files here")
	force := f.Bool("force", false, "overwrite existing files")
	browser := f.Bool("browser", true, "open prfect in your browser if no tab is open")
	c.Run = func(_ *cobra.Command, args []string) {
		ids := parseIDs(args)
		argv := []string{"prfect", "download"}
		for _, id := range ids {
			argv = append(argv, strconv.FormatInt(id, 10))
		}
		s, err := startPairing(strings.TrimRight(*server, "/"), strings.Join(argv, " "), ids, *browser)
		if err != nil {
			log.Fatal(err)
		}
		// One request per item; each needs the tab's approval.
		failed := 0
		for _, id := range ids {
			meta, content, err := s.open(id)
			if err != nil && !isItemErr(err) { // the channel itself broke
				s.close()
				log.Fatal(err)
			} else if err != nil {
				warnf("#%d: %v", id, err)
				failed++
				continue
			}
			path, n, err := writeItem(meta, content, id, *dir, *force)
			if err != nil {
				warnf("#%d: %v", id, err)
				failed++
				continue
			}
			unit := "bytes"
			if strings.HasSuffix(path, string(os.PathSeparator)) {
				unit = "files"
			}
			okf("opened #%d → %s %s", id, path, dimStyle.Render(fmt.Sprintf("(%d %s)", n, unit)))
		}
		s.close()
		if failed > 0 {
			os.Exit(1)
		}
	}
	return c
}

func suffix(reason string) string {
	if reason == "" {
		return ""
	}
	return ": " + reason
}

// boxErr marks a failure fetching or opening one box: that item failed, but
// the session is fine, so `download` carries on with the rest.
type boxErr struct{ error }

// isItemErr: this one item failed (denied, or its box wouldn't download or open).
func isItemErr(err error) bool {
	var b boxErr
	var d errDenied
	return errors.As(err, &b) || errors.As(err, &d)
}

func (c *pairClient) fetchAndOpen(id int64, suite byte, ss []byte) (SealMeta, []byte, error) {
	req, _ := http.NewRequest("GET", fmt.Sprintf("%s/api/pair/%s/blobs/%d", c.server, c.id, id), nil)
	req.Header.Set("Authorization", "Bearer "+c.token)
	req.Header.Set("User-Agent", fmt.Sprintf("prfect-cli (%s; %s)", runtime.GOOS, runtime.GOARCH))
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		return SealMeta{}, nil, boxErr{err}
	}
	box, err := io.ReadAll(io.LimitReader(resp.Body, maxBlob+1))
	resp.Body.Close()
	if err != nil {
		return SealMeta{}, nil, boxErr{err}
	}
	if resp.StatusCode != 200 {
		return SealMeta{}, nil, boxErr{fmt.Errorf("download: %d %s", resp.StatusCode, bytes.TrimSpace(box))}
	}
	if len(box) == 0 || box[0] != suite {
		return SealMeta{}, nil, boxErr{errors.New("downloaded box doesn't match what the browser opened")}
	}
	meta, content, err := openWithSecret(box, ss)
	if err != nil {
		return SealMeta{}, nil, boxErr{err}
	}
	return meta, content, nil
}

// writeItem saves a decrypted item: a file, or a folder extracted in place.
func writeItem(meta SealMeta, content []byte, id int64, dir string, force bool) (string, int, error) {
	path := outputPath(dir, meta.Name, id, force)
	if meta.Kind == "folder" {
		// Extract into a fresh directory named after the folder.
		if err := os.MkdirAll(path, 0o700); err != nil {
			return "", 0, err
		}
		n, err := extractTar(content, path)
		if err != nil {
			return "", 0, fmt.Errorf("extracting folder: %v", err)
		}
		return path + string(os.PathSeparator), n, nil
	}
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
