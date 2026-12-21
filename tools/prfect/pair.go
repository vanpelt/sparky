package main

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/ecdh"
	"crypto/hkdf"
	"crypto/hmac"
	"crypto/hpke"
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
	"sync"
	"time"

	"github.com/spf13/cobra"
)

// CLI <-> browser pairing: `prfect download` decrypts files without ever holding
// the account private key. The user's unlocked browser tab does the one step
// that needs the key, and only after the user approves it there.
//
// Protocol v3 (web/pair.js is the other half; the relay is relay.go). The CLI
// must be a trusted device (`prfect login`, login.go): it holds a device key d
// whose public half the vault holder approved, and at enrollment it pinned the
// account's P-256 identity key A and its post-quantum (X-Wing) key Q.
//
// The handshake is hybrid: every secret has a P-256 half and an X-Wing half,
// so the channel stays confidential, and the tab stays authenticated, as long
// as either P-256 or ML-KEM-768 holds (docs/POST-QUANTUM.md). The X-Wing halves
// are HPKE base-mode exporter secrets (RFC 9180 section 5.3), which both Go
// and hpke-js already implement: no hand-rolled KEM code.
//
//  1. The CLI makes an ephemeral P-256 key pair c and an ephemeral X-Wing key
//     pair e, and encapsulates to Q: encQ, with secret
//     sQ = HPKE(Q, info "prfect/v3/pair/account").Export("prfect/v3/pair", 32).
//     It signs "prfect/v3/pair-cli" || 0 || device id || 0 || c.pub || e.pub || encQ
//     with d, and creates a pairing. Unlocked tabs are long-polling for it.
//  2. A tab checks the device record's MAC (only the vault holder can make
//     one, see devices.go) and the signature, so it knows c, e and encQ come
//     from that device. It makes an ephemeral P-256 key pair t, encapsulates
//     to e (encE, secret sE, info "prfect/v3/pair/ephemeral"), decapsulates
//     encQ with Q's private key (sQ), and derives
//     th  = SHA-256("prfect/v3/pair" || 0 || id || 0 || d.pub || c.pub || t.pub || A
//                   || e.pub || Q || encQ || encE)
//     ikm = ECDH(t, c) || ECDH(a, c) || sE || sQ        (a = A's private key)
//     okm = HKDF-SHA256(ikm, salt = "", info = th, 96 bytes)
//     = key CLI->tab || key tab->CLI || confirm key
//     and sends {t:"hello", pub: t.pub, pqEnc: encE, mac: HMAC(confirm, "prfect/v3/pair/tab")}.
//     A valid MAC proves the other end holds both of the account's private
//     keys, a and Q's: the relay can't stand in for the tab even if it could
//     break one of them, and it can't stand in for the CLI without the device
//     key. Every field has a fixed length, so th's concatenation is unambiguous.
//  3. Everything after that is {t:"msg", n, ct}: AES-256-GCM with a per-direction
//     counter nonce and th as AAD. Messages must arrive in order.
//  4. The CLI asks {type:"open", id}. The tab fetches the box itself, decrypts
//     it to show the user its name, and on approval tells the server to let
//     this pairing download that one blob, then replies with the box's HPKE
//     shared secret. The secret opens that box and nothing else, and the
//     plaintext never crosses the relay. Suite-3 (X-Wing) boxes work the same
//     way: the secret is X-Wing's shared secret, and the key schedule below
//     takes the KEM id from the box's suite.
//  5. `prfect upload` asks {type:"pqkey"} and gets {type:"pqkey",
//     suite: 3, pub}: the account's post-quantum public key, from the tab's
//     own keyring, so the server can't substitute one (pq.go).

const (
	pairLabel      = "prfect/v3/pair"
	pairTabProof   = "prfect/v3/pair/tab"
	pairInfoAcct   = "prfect/v3/pair/account"   // HPKE info: the CLI's encapsulation to Q
	pairInfoEph    = "prfect/v3/pair/ephemeral" // HPKE info: the tab's encapsulation to e
	pairExportCtx  = "prfect/v3/pair"           // HPKE exporter context for both
	pairExportSize = 32
)

func pairCLIMessage(deviceID string, cliPub, pqPub, pqEnc []byte) []byte {
	m := []byte("prfect/v3/pair-cli\x00" + deviceID + "\x00")
	for _, b := range [][]byte{cliPub, pqPub, pqEnc} {
		m = append(m, b...)
	}
	return m
}

type pairKeys struct {
	th, cliToTab, tabToCli, confirm []byte
}

// pairTranscript is everything both ends agree on, in th's order.
type pairTranscript struct {
	ID                                   string
	DevicePub, CLIPub, TabPub, Account   []byte // P-256: d, c, t, A
	CLIPQPub, AccountPQ, AcctEnc, EphEnc []byte // X-Wing: e, Q, encQ, encE
}

// pairSecrets: Ephemeral is ECDH(c, t), Static is ECDH(c, A) = ECDH(a, c),
// PQEphemeral is sE (encapsulated to e), PQAccount is sQ (encapsulated to Q).
type pairSecrets struct{ Ephemeral, Static, PQEphemeral, PQAccount []byte }

func derivePairKeys(t pairTranscript, s pairSecrets) (pairKeys, error) {
	h := sha256.New()
	h.Write([]byte(pairLabel))
	h.Write([]byte{0})
	h.Write([]byte(t.ID))
	h.Write([]byte{0})
	for _, b := range [][]byte{t.DevicePub, t.CLIPub, t.TabPub, t.Account, t.CLIPQPub, t.AccountPQ, t.AcctEnc, t.EphEnc} {
		h.Write(b)
	}
	th := h.Sum(nil)
	var ikm []byte
	for _, b := range [][]byte{s.Ephemeral, s.Static, s.PQEphemeral, s.PQAccount} {
		if len(b) != 32 {
			return pairKeys{}, errors.New("pairing: a shared secret is missing")
		}
		ikm = append(ikm, b...)
	}
	okm, err := hkdf.Key(sha256.New, ikm, nil, string(th), 96)
	if err != nil {
		return pairKeys{}, err
	}
	return pairKeys{th, okm[:32], okm[32:64], okm[64:]}, nil
}

// pqEncap encapsulates to an X-Wing public key and returns HPKE's exporter
// secret: the post-quantum half of a pairing secret.
func pqEncap(pub []byte, info string) (enc, secret []byte, err error) {
	pk, err := boxSuites[pqSuite].PublicKey(pub)
	if err != nil {
		return nil, nil, err
	}
	enc, s, err := hpke.NewSender(pk, hpke.HKDFSHA256(), hpke.AES256GCM(), []byte(info))
	if err != nil {
		return nil, nil, err
	}
	secret, err = s.Export(pairExportCtx, pairExportSize)
	return enc, secret, err
}

// pqDecap is pqEncap's other end.
func pqDecap(priv hpke.PrivateKey, enc []byte, info string) ([]byte, error) {
	if len(enc) != boxSuites[pqSuite].EncLen {
		return nil, errors.New("pairing: malformed post-quantum encapsulation")
	}
	r, err := hpke.NewRecipient(enc, priv, hpke.HKDFSHA256(), hpke.AES256GCM(), []byte(info))
	if err != nil {
		return nil, err
	}
	return r.Export(pairExportCtx, pairExportSize)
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

// browserHint is what a tab said its browser is, kept short and printable.
func browserHint(b string) string {
	b = strings.Map(func(r rune) rune {
		if r < ' ' || r == 0x7f || r == 0x1b {
			return -1
		}
		return r
	}, b)
	if b == "" || len(b) > 24 {
		return "your browser"
	}
	return b
}

type pairWire struct {
	T   string `json:"t"`
	N   uint64 `json:"n,omitempty"`
	CT  string `json:"ct,omitempty"`
	Pub string `json:"pub,omitempty"`
	MAC string `json:"mac,omitempty"`
	// PQEnc (hello only) is the tab's X-Wing encapsulation to the CLI's
	// ephemeral key: encE in the protocol above.
	PQEnc string `json:"pqEnc,omitempty"`
	// Reason (decline only) says why the tab won't pair.
	Reason string `json:"reason,omitempty"`
	// Caps (hello only) is what the tab supports beyond the base protocol:
	// "pin" (confirmPin). It isn't authenticated; a relay that strips it only
	// costs the device a hand-off key, never a wrong pin.
	Caps []string `json:"caps,omitempty"`
	// Browser (hello only) names the tab's browser ("Safari"), so the
	// terminal can say where to look. A hint, unauthenticated like Caps.
	Browser string `json:"browser,omitempty"`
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

	// The Rex session broker (rex.go):
	Purpose string         `json:"purpose,omitempty"` // info: why it's asking, in the requester's words
	Rex     *rexInfo       `json:"rex,omitempty"`     // info: the Rex session and pane asking; the tab offers "for this session"
	Catalog []catalogEntry `json:"catalog,omitempty"` // catalog reply: your credentials' names and hosts, never a secret
	Boxes   []vaultBox     `json:"boxes,omitempty"`   // vault reply: each credential sealed to the Mac app's vault keys (vault.go)

	// GitHub Apps (github.go): "sign" asks for a JWT for these repositories
	// and permissions; "jwt" is the answer. Lease names an approval the tab
	// already gave, so a renewal doesn't ask again.
	Repos []string          `json:"repos,omitempty"`
	Perms map[string]string `json:"perms,omitempty"`
	JWT   string            `json:"jwt,omitempty"`
	Lease string            `json:"lease,omitempty"`
	// Pane approvals (approve.go): "open" and "sign" carry a one-time Nonce;
	// "decide" answers it from the prfect pane: TTL seconds (-1: the
	// session; 0: deny), with Sig, the approver key's Touch ID signature.
	Nonce string `json:"nonce,omitempty"`
	Sig   string `json:"sig,omitempty"`

	// "open" for a Rex session: prfect's classifiers (classify.go) want
	// you asked, though the credential doesn't require it, and why; and
	// who's asking, as they see it. A tab that doesn't know these lends
	// as the credential says.
	Ask     bool     `json:"ask,omitempty"`
	Who     string   `json:"who,omitempty"`
	Reasons []string `json:"reasons,omitempty"`
}

// tabLink is an approved, end-to-end encrypted channel to the open tab.
// `prfect download` and `prfect run` both use one.
type tabLink struct {
	sendMu  sync.Mutex // the pane's decision is sent while a reply is awaited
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
	browser bool                 // open prfect in the browser if no tab is listening
	wait    time.Duration        // for the tab's hello
	online  bool                 // only if a tab is already listening (else errNoTab)
	purpose string               // shown in the dialog (rex.go)
	rex     *rexInfo             // the Rex session and pane asking (rex.go)
	onHello func(browser string) // the tab answered (its browser), before anything is asked of it
	as      *deviceConfig        // sign in as this device (prfect login --remote); nil: pickDevice
}

var errNoTab = errors.New("no unlocked prfect tab is open")

// errNoPQPin: pairing authenticates the tab with the account's post-quantum
// key too, and this device never pinned one (it enrolled before its account
// had one). Enrollment is the one place that pin can come from without
// trusting P-256: the approving tab MACs it with a secret the server never sees.
var errNoPQPin = errors.New("this device hasn't pinned your account's post-quantum key, which pairing now needs: run `prfect login --force` once to enroll it again (unlock your vault with your passkey first, so the account has that key)")

func startPairingWith(srv, cmd string, ids []int64, o pairOpts) (*tabLink, error) {
	// The device key can't sign while the screen is locked (lock.go):
	// wait for someone to unlock it, rather than fail with -25308. A
	// remote key signs for it meanwhile, while a forwarded approver is in
	// control (remotekey.go).
	as := o.as
	if as == nil {
		var err error
		if as, err = waitSigner(srv, o.wait, func() {
			notef("This Mac's screen is locked: waiting for someone to unlock it, so its device key can sign…")
		}); err != nil {
			return nil, err
		}
	}
	dev, key, token, err := deviceSessionAs(srv, as)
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
	accountPQ, err := unb64u(dev.PQPub)
	if err != nil || dev.PQPub == "" {
		return nil, errNoPQPin
	}
	priv, _ := ecdh.P256().GenerateKey(rand.Reader)
	cliPub := priv.PublicKey().Bytes()
	pqPriv, err := boxSuites[pqSuite].KEM.GenerateKey()
	if err != nil {
		return nil, err
	}
	pqPub := pqPriv.PublicKey().Bytes()
	acctEnc, sQ, err := pqEncap(accountPQ, pairInfoAcct)
	if err != nil {
		return nil, fmt.Errorf("the post-quantum key this device pinned: %w", err)
	}
	sig, err := key.Sign(pairCLIMessage(dev.ID, cliPub, pqPub, acctEnc))
	if err != nil {
		return nil, err
	}
	var created struct {
		ID        string
		TabOnline bool `json:"tabOnline"`
	}
	// pinned and pinnedPQ tell the tab which keyring keys to answer with (a
	// device that hasn't followed a rotation yet pinned a retired one).
	offer := map[string]string{"pub": b64u(cliPub), "pqPub": b64u(pqPub), "pqEnc": b64u(acctEnc), "sig": b64u(sig),
		"pinned": dev.AccountPub, "pinnedPQ": dev.PQPub}
	if err := c.do("POST", "/api/pair", offer, &created); err != nil {
		return nil, err
	}
	c.id = created.ID
	s := &tabLink{c: c, dev: dev}
	fail := func(err error) (*tabLink, error) { c.do("DELETE", "/api/pair/"+c.id+"/cli", nil, nil); return nil, err }
	switch {
	case o.online && !created.TabOnline:
		return fail(errNoTab)
	case created.TabOnline:
		notef("Waiting for your prfect tab: the one you used last answers")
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
		return fail(errors.New("declined in the browser" + suffix(w.Reason)))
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
	ephEnc, err := unb64u(w.PQEnc)
	if err != nil || len(ephEnc) == 0 {
		return fail(errors.New("this prfect tab doesn't speak the post-quantum handshake: reload it, then try again"))
	}
	sE, err := pqDecap(pqPriv, ephEnc, pairInfoEph)
	if err != nil {
		return fail(err)
	}
	keys, err := derivePairKeys(pairTranscript{ID: c.id, DevicePub: key.Public(), CLIPub: cliPub, TabPub: tabPub, Account: accountPub,
		CLIPQPub: pqPub, AccountPQ: accountPQ, AcctEnc: acctEnc, EphEnc: ephEnc},
		pairSecrets{Ephemeral: eph, Static: static, PQEphemeral: sE, PQAccount: sQ})
	if err != nil {
		return fail(err)
	}
	if mac, _ := unb64u(w.MAC); !hmac.Equal(mac, tabProof(keys)) {
		return fail(errors.New("REFUSING: the answer didn't come from a holder of your account key (relay tampering?)"))
	}
	s.out, s.in = newPairCipher(keys.cliToTab, keys.th), newPairCipher(keys.tabToCli, keys.th)
	if o.onHello != nil {
		o.onHello(browserHint(w.Browser))
	}
	notef("%s", dimStyle.Render("connected to your browser over an end-to-end encrypted channel"))
	notef("Answer in your prfect tab in %s: it shows a notification, and its title starts with ● while it waits", browserHint(w.Browser))
	if err := s.send(pairMsg{Type: "info", Cmd: cmd, IDs: ids, Purpose: o.purpose, Rex: o.rex}); err != nil {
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
	if err := saveDevice(srv, d); err != nil {
		return err
	}
	if changed {
		okf("re-pinned the new account key %s %s", boldStyle.Render(fingerprint(pub)), dimStyle.Render("(confirmed by your tab, which proved it holds the old one)"))
	}
	return nil
}

func mustB64(s string) []byte { b, _ := unb64u(s); return b }

func (s *tabLink) send(m pairMsg) error {
	s.sendMu.Lock()
	defer s.sendMu.Unlock()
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
	meta, content, reply, err := s.openReply(id, ttl)
	return meta, content, reply.From, err
}

// openReply is openFrom with the tab's whole answer: for the Rex broker, its
// TTL is how long you allowed (0: as asked; -1: for the Rex session).
//
// extra: the approval nonce, then the one repository a GitHub token is lent
// for (the tab shows it, and the pane's signature covers it).
func (s *tabLink) openReply(id int64, ttl time.Duration, extra ...string) (SealMeta, []byte, pairMsg, error) {
	m := pairMsg{Type: "open", ID: id, TTL: int64(ttl / time.Second)}
	if len(extra) > 0 {
		m.Nonce = extra[0]
	}
	if len(extra) > 1 && extra[1] != "" {
		m.Repos = []string{extra[1]}
	}
	return s.openWith(m)
}

// openWith sends an "open" and reads the tab's answer.
func (s *tabLink) openWith(m pairMsg) (SealMeta, []byte, pairMsg, error) {
	fail := func(err error) (SealMeta, []byte, pairMsg, error) { return SealMeta{}, nil, pairMsg{}, err }
	id := m.ID
	if err := s.send(m); err != nil {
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
	return meta, content, reply, err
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
	// In a Rex pane, open it where you are: Rex opens URLs on the computer
	// running the Rex app, which may not be this one (a session on a devbox).
	if rexOpen(url) == nil {
		return nil
	}
	switch runtime.GOOS {
	case "darwin":
		return exec.Command("open", url).Run()
	case "windows":
		return exec.Command("rundll32", "url.dll,FileProtocolHandler", url).Run()
	default:
		return exec.Command("xdg-open", url).Run()
	}
}
