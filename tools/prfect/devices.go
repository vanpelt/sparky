package main

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/sha256"
	"crypto/sha512"
	"encoding/binary"
	"errors"
	"math/big"
	"net/http"
	"strings"
	"sync"
	"time"
)

// Trusted devices: a CLI enrolls once (`prfect login`), and from then on it
// signs in with a device key that never leaves it, ideally inside the
// Secure Enclave (se.swift). No more tokens to copy around.
//
// Enrollment:
//  1. The CLI makes its device key and posts the public half (no auth). It
//     prints the key's fingerprint and opens <origin>/#enroll=<id>.<fp>.
//  2. The tab fetches the request, checks the fingerprint in its own URL
//     matches the key the server returned (so the server can't swap in its
//     own key), and shows a full-screen warning with everything known about
//     the device. Approving takes a fresh passkey Touch ID.
//  3. That Touch ID unwraps the master key, from which the tab derives the
//     device-MAC key and MACs the device record. The server stores the MAC
//     but can't compute one, so it can't add a device of its own: every tab
//     re-checks the MAC before trusting a device (web/crypto.js deviceMac).
//
// Sign-in: GET a nonce, sign it with the device key, get a 30-minute bearer
// token (dev_…) that works wherever ingest tokens do, plus pairing.

const (
	enrollTTL   = 10 * time.Minute
	devTokenTTL = 30 * time.Minute
	maxPending  = 256
)

type enrollment struct {
	ID      string     `json:"id"`
	Pub     b64        `json:"pub"`
	Storage string     `json:"storage"`
	Info    DeviceInfo `json:"info"`
	IP      string     `json:"ip"`
	UA      string     `json:"userAgent"`
	Created int64      `json:"createdAt"`
	Status  string     `json:"status"` // pending | approved | denied
	userID  int64
	pin     *enrollPin // the account keys as the approving tab vouched for them
}

// enrollPin is the account key the approving tab tells a new device to pin,
// MAC'd with a secret from the enrollment link's #fragment, which the server
// never sees (login.go checkEnrollPin). The server only relays it.
type enrollPin struct {
	Suite byte `json:"suite"`
	Pub   b64  `json:"pub"`
	PQPub b64  `json:"pqPub,omitempty"` // the suite-3 key, if the account has one (pq.go)
	MAC   b64  `json:"mac"`
}

// enrollPinMessage is what the MAC covers. Must match crypto.js enrollPinStatement.
func enrollPinMessage(id string, suite byte, pub, pqPub []byte) []byte {
	m := []byte("prfect/v1/enroll-pin\x00" + id + "\x00")
	m = append(m, suite)
	m = binary.BigEndian.AppendUint16(m, uint16(len(pub)))
	m = append(m, pub...)
	m = binary.BigEndian.AppendUint16(m, uint16(len(pqPub)))
	return append(m, pqPub...)
}

type devToken struct {
	userID   int64
	deviceID string
	label    string
	expires  time.Time
}

type deviceAuth struct {
	mu      sync.Mutex
	enrolls map[string]*enrollment
	nonces  map[string]time.Time
	tokens  map[string]*devToken
}

func newDeviceAuth() *deviceAuth {
	return &deviceAuth{enrolls: map[string]*enrollment{}, nonces: map[string]time.Time{}, tokens: map[string]*devToken{}}
}

// sweep drops expired state. Callers hold mu.
func (d *deviceAuth) sweep() {
	now := time.Now()
	for k, e := range d.enrolls {
		if now.Sub(time.Unix(e.Created, 0)) > enrollTTL {
			delete(d.enrolls, k)
		}
	}
	for k, t := range d.nonces {
		if now.After(t) {
			delete(d.nonces, k)
		}
	}
	for k, t := range d.tokens {
		if now.After(t.expires) {
			delete(d.tokens, k)
		}
	}
}

func (s *Server) deviceRoutes(mux *http.ServeMux) {
	mux.HandleFunc("POST /api/enroll", s.enrollStart)
	mux.HandleFunc("GET /api/enroll/{id}/status", s.enrollStatus)
	mux.HandleFunc("GET /api/enroll/{id}", s.authed(s.enrollGet))
	mux.HandleFunc("POST /api/enroll/{id}/approve", s.authed(s.enrollApprove))
	mux.HandleFunc("POST /api/enroll/{id}/deny", s.authed(s.enrollDeny))
	mux.HandleFunc("POST /api/devices/challenge", s.deviceChallenge)
	mux.HandleFunc("POST /api/devices/auth", s.deviceSignIn)
	mux.HandleFunc("DELETE /api/devices/{id}", s.authed(s.deviceDelete))
}

// parseDeviceKey accepts an uncompressed P-256 point (the Secure Enclave's
// only curve) or P-384 point (software key files, see POST-QUANTUM.md).
func parseDeviceKey(pub []byte) (*ecdsa.PublicKey, error) {
	if len(pub) == 97 {
		return ecdsa.ParseUncompressedPublicKey(elliptic.P384(), pub)
	}
	return ecdsa.ParseUncompressedPublicKey(elliptic.P256(), pub)
}

// deviceDigest hashes msg the way the key's curve signs: SHA-256 for P-256
// (CryptoKit, WebCrypto), SHA-384 for P-384.
func deviceDigest(c elliptic.Curve, msg []byte) []byte {
	if c == elliptic.P384() {
		h := sha512.Sum384(msg)
		return h[:]
	}
	h := sha256.Sum256(msg)
	return h[:]
}

// verifyDeviceSig checks a raw r||s ECDSA signature (64 bytes for P-256, 96
// for P-384), the format CryptoKit and WebCrypto produce.
func verifyDeviceSig(pub []byte, msg, sig []byte) bool {
	k, err := parseDeviceKey(pub)
	if err != nil {
		return false
	}
	n := (k.Curve.Params().BitSize + 7) / 8
	if len(sig) != 2*n {
		return false
	}
	r, ss := new(big.Int).SetBytes(sig[:n]), new(big.Int).SetBytes(sig[n:])
	return ecdsa.Verify(k, deviceDigest(k.Curve, msg), r, ss)
}

func deviceAuthMessage(nonce, deviceID string) []byte {
	return []byte("prfect/v1/device-auth\x00" + nonce + "\x00" + deviceID)
}

func (s *Server) enrollStart(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Pub     b64        `json:"pub"`
		Storage string     `json:"storage"`
		Info    DeviceInfo `json:"info"`
	}
	if err := readJSON(r, &req); err != nil {
		fail(w, 400, "bad request")
		return
	}
	if _, err := parseDeviceKey(req.Pub); err != nil {
		fail(w, 400, "device key must be an uncompressed P-256 or P-384 point")
		return
	}
	if req.Storage != "secure-enclave" && req.Storage != storageRemote && req.Storage != storageBroker && req.Storage != "file" {
		fail(w, 400, "storage must be secure-enclave, "+storageRemote+", file or "+storageBroker)
		return
	}
	if req.Storage != "file" && req.Storage != storageBroker && len(req.Pub) != 65 {
		fail(w, 400, "a Secure Enclave key is P-256") // so the tab never labels a software key as hardware
		return
	}
	trim := func(v string) string {
		if len(v) > 80 {
			return v[:80]
		}
		return v
	}
	req.Info = DeviceInfo{trim(req.Info.Host), trim(req.Info.User), trim(req.Info.OS), trim(req.Info.Arch)}
	ua := r.UserAgent()
	if len(ua) > 160 {
		ua = ua[:160]
	}
	e := &enrollment{ID: randID(), Pub: req.Pub, Storage: req.Storage, Info: req.Info,
		IP: clientIP(r), UA: ua, Created: time.Now().Unix(), Status: "pending"}
	d := s.devs
	d.mu.Lock()
	defer d.mu.Unlock()
	d.sweep()
	if len(d.enrolls) >= maxPending {
		fail(w, 429, "too many pending enrollments")
		return
	}
	d.enrolls[e.ID] = e
	writeJSON(w, 200, map[string]any{"id": e.ID, "fingerprint": fingerprint(req.Pub)})
}

func (s *Server) enrollment(id string) (*enrollment, bool) {
	s.devs.mu.Lock()
	defer s.devs.mu.Unlock()
	s.devs.sweep()
	e, ok := s.devs.enrolls[id]
	return e, ok
}

// enrollStatus is how the waiting CLI learns the outcome. Knowing the random
// id is the only credential; approval itself was guarded by a passkey.
func (s *Server) enrollStatus(w http.ResponseWriter, r *http.Request) {
	e, ok := s.enrollment(r.PathValue("id"))
	if !ok {
		fail(w, 404, "no such enrollment (expired?)")
		return
	}
	s.devs.mu.Lock()
	status, uid := e.Status, e.userID
	s.devs.mu.Unlock()
	resp := map[string]any{"status": status}
	if status == "approved" {
		u, err := s.store.UserByID(uid)
		if err != nil {
			fail(w, 500, err.Error())
			return
		}
		resp["user"] = u.Name
		resp["deviceId"] = e.ID
		resp["suite"] = u.AccountSuite
		resp["accountPub"] = b64(u.AccountPub)
		if e.pin != nil {
			resp["pin"] = e.pin
		}
	}
	writeJSON(w, 200, resp)
}

func (s *Server) enrollGet(w http.ResponseWriter, r *http.Request, u *User) {
	e, ok := s.enrollment(r.PathValue("id"))
	if !ok {
		fail(w, 404, "no such enrollment (expired?)")
		return
	}
	writeJSON(w, 200, map[string]any{"request": e, "fingerprint": fingerprint(e.Pub),
		"yourIP": clientIP(r), "sameIP": clientIP(r) == e.IP})
}

func (s *Server) enrollApprove(w http.ResponseWriter, r *http.Request, u *User) {
	var req struct {
		Label string     `json:"label"`
		MAC   b64        `json:"mac"`
		Pin   *enrollPin `json:"pin"` // optional; the CLI insists on it (login.go)
	}
	if err := readJSON(r, &req); err != nil || len(req.MAC) != 32 || (req.Pin != nil && (len(req.Pin.MAC) != 32 || len(req.Pin.Pub) > 4096 || len(req.Pin.PQPub) > 4096)) {
		fail(w, 400, "bad request")
		return
	}
	req.Label = strings.TrimSpace(req.Label)
	if req.Label == "" || len(req.Label) > 60 {
		fail(w, 400, "label must be 1-60 characters")
		return
	}
	if u.AccountPub == nil {
		fail(w, 409, "account has no key yet")
		return
	}
	e, ok := s.enrollment(r.PathValue("id"))
	if !ok {
		fail(w, 404, "no such enrollment (expired?)")
		return
	}
	s.devs.mu.Lock()
	if e.Status != "pending" {
		s.devs.mu.Unlock()
		fail(w, 409, "already "+e.Status)
		return
	}
	e.Status, e.userID, e.pin = "approved", u.ID, req.Pin
	s.devs.mu.Unlock()
	dev := &Device{ID: e.ID, UserID: u.ID, Label: req.Label, Pub: e.Pub, Storage: e.Storage, Info: e.Info, MAC: req.MAC}
	if err := s.store.AddDevice(dev); err != nil {
		fail(w, 500, err.Error())
		return
	}
	s.store.TouchDevice(dev.ID, e.IP)
	writeJSON(w, 200, map[string]bool{"ok": true})
}

func (s *Server) enrollDeny(w http.ResponseWriter, r *http.Request, u *User) {
	if e, ok := s.enrollment(r.PathValue("id")); ok {
		s.devs.mu.Lock()
		if e.Status == "pending" {
			e.Status = "denied"
		}
		s.devs.mu.Unlock()
	}
	writeJSON(w, 200, map[string]bool{"ok": true})
}

func (s *Server) deviceChallenge(w http.ResponseWriter, r *http.Request) {
	n := randID()
	s.devs.mu.Lock()
	defer s.devs.mu.Unlock()
	s.devs.sweep()
	if len(s.devs.nonces) >= 4096 {
		fail(w, 429, "busy")
		return
	}
	s.devs.nonces[n] = time.Now().Add(2 * time.Minute)
	writeJSON(w, 200, map[string]string{"nonce": n})
}

func (s *Server) deviceSignIn(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Device string `json:"device"`
		Nonce  string `json:"nonce"`
		Sig    b64    `json:"sig"`
	}
	if err := readJSON(r, &req); err != nil {
		fail(w, 400, "bad request")
		return
	}
	s.devs.mu.Lock()
	exp, ok := s.devs.nonces[req.Nonce]
	delete(s.devs.nonces, req.Nonce) // single use, whatever happens next
	s.devs.mu.Unlock()
	if !ok || time.Now().After(exp) {
		fail(w, 401, "challenge expired")
		return
	}
	dev, err := s.store.DeviceByID(req.Device)
	if err != nil || !verifyDeviceSig(dev.Pub, deviceAuthMessage(req.Nonce, dev.ID), req.Sig) {
		fail(w, 401, "unknown device or bad signature (was it removed from the vault?)")
		return
	}
	u, err := s.store.UserByID(dev.UserID)
	if err != nil {
		fail(w, 401, "unknown user")
		return
	}
	s.store.TouchDevice(dev.ID, clientIP(r))
	tok := "dev_" + randID()
	s.devs.mu.Lock()
	s.devs.tokens[tok] = &devToken{userID: u.ID, deviceID: dev.ID, label: dev.Label, expires: time.Now().Add(devTokenTTL)}
	s.devs.mu.Unlock()
	resp := map[string]any{"token": tok, "expiresIn": int(devTokenTTL / time.Second),
		"user": u.Name, "label": dev.Label, "suite": u.AccountSuite, "accountPub": b64(u.AccountPub)}
	if k := u.ActiveKey(pqSuite); k != nil {
		resp["pqPub"] = b64(k.Pub) // so the device follows a rotation of it too (follow.go)
	}
	writeJSON(w, 200, resp)
}

// deviceToken resolves a dev_ bearer token.
func (s *Server) deviceToken(r *http.Request) (*devToken, bool) {
	tok, ok := strings.CutPrefix(r.Header.Get("Authorization"), "Bearer ")
	if !ok || !strings.HasPrefix(tok, "dev_") {
		return nil, false
	}
	s.devs.mu.Lock()
	defer s.devs.mu.Unlock()
	t, ok := s.devs.tokens[tok]
	if !ok || time.Now().After(t.expires) {
		return nil, false
	}
	return t, true
}

func (s *Server) deviceDelete(w http.ResponseWriter, r *http.Request, u *User) {
	id := r.PathValue("id")
	if err := s.store.DeleteDevice(u.ID, id); err != nil {
		fail(w, 404, "no such device")
		return
	}
	s.devs.mu.Lock()
	for k, t := range s.devs.tokens {
		if t.deviceID == id {
			delete(s.devs.tokens, k)
		}
	}
	s.devs.mu.Unlock()
	s.pairs.endDevice(id)
	s.runs.endDevice(id)
	writeJSON(w, 200, map[string]bool{"ok": true})
}

var errNoDevice = errors.New("this needs a trusted device: run `prfect login` first")
