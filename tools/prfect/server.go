package main

import (
	"bufio"
	"bytes"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"embed"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"log"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/go-webauthn/webauthn/protocol"
	"github.com/go-webauthn/webauthn/webauthn"
)

//go:embed web
var webFS embed.FS

// webBuild names the web app this server serves: a hash of its files, so it
// changes with every deploy that changes the page (relay.go, tab freshness).
var webBuild = func() string {
	h := sha256.New()
	fs.WalkDir(webFS, "web", func(path string, d fs.DirEntry, err error) error {
		if err == nil && !d.IsDir() {
			b, _ := webFS.ReadFile(path)
			fmt.Fprintf(h, "%s %d\n", path, len(b))
			h.Write(b)
		}
		return nil
	})
	return hex.EncodeToString(h.Sum(nil))[:12]
}()

// installScript is served at /install (curl -fsSL https://prfect.cvp.sh/install | sh).
// On Cloudflare the Worker serves the same file itself (cloud/worker.ts).
//
//go:embed install.sh
var installScript []byte

type b64 = protocol.URLEncodedBase64

// The PRF salts, and their rotation, are in rotation.go (prfSalts).

type ceremony struct {
	data    webauthn.SessionData
	user    *User // registration: the (possibly not-yet-persisted) user
	isNew   bool
	label   string
	expires time.Time
}

type Server struct {
	store *Store
	blobs BlobStore
	wa    *webauthn.WebAuthn

	mu         sync.Mutex
	ceremonies map[string]*ceremony
	pairs      *pairHub     // CLI <-> browser relay (relay.go)
	devs       *deviceAuth  // enrollments, challenges, device tokens (devices.go)
	runs       *runRegistry // `prfect run`s the tab can see and stop (runreg.go)
	secure     bool         // served over https: HSTS, Secure cookies
}

func NewServer(store *Store, blobs BlobStore, rpID string, origins []string) (*Server, error) {
	wa, err := webauthn.New(&webauthn.Config{
		RPID:          rpID,
		RPDisplayName: "prfect",
		RPOrigins:     origins,
	})
	if err != nil {
		return nil, err
	}
	return &Server{store: store, blobs: blobs, wa: wa, ceremonies: map[string]*ceremony{}, pairs: newPairHub(), devs: newDeviceAuth(), runs: newRunRegistry(),
		secure: strings.HasPrefix(origins[0], "https://")}, nil
}

func randID() string {
	b := make([]byte, 24)
	rand.Read(b)
	return base64.RawURLEncoding.EncodeToString(b)
}

func (s *Server) Routes() http.Handler {
	mux := http.NewServeMux()
	static, _ := fs.Sub(webFS, "web")
	mux.Handle("GET /", http.FileServerFS(static))

	mux.HandleFunc("POST /api/register/begin", s.registerBegin)
	mux.HandleFunc("POST /api/register/finish", s.registerFinish)
	mux.HandleFunc("POST /api/login/begin", s.loginBegin)
	mux.HandleFunc("POST /api/login/finish", s.loginFinish)
	mux.HandleFunc("POST /api/recover", s.recover)
	mux.HandleFunc("POST /api/logout", s.logout)

	mux.HandleFunc("GET /api/me", s.authed(s.me))
	mux.HandleFunc("POST /api/setup", s.authed(s.setup))
	mux.HandleFunc("POST /api/account/keys", s.authed(s.addAccountKey))
	mux.HandleFunc("POST /api/slots", s.authed(s.addSlot))
	mux.HandleFunc("POST /api/cache-share", s.authed(s.ensureCacheShare)) // cacheshare.go
	mux.HandleFunc("GET /api/cache-share", s.authed(s.getCacheShare))
	mux.HandleFunc("DELETE /api/cache-share", s.authed(s.deleteCacheShare))
	mux.HandleFunc("DELETE /api/cache-shares", s.authed(s.deleteCacheShares))
	mux.HandleFunc("POST /api/recovery", s.authed(s.rotateRecovery))
	mux.HandleFunc("DELETE /api/credentials/{id}", s.authed(s.deleteCredential))
	mux.HandleFunc("GET /api/blobs", s.authed(s.listBlobs))
	mux.HandleFunc("GET /api/blobs/{id}", s.authed(s.getBlob))
	mux.HandleFunc("DELETE /api/blobs/{id}", s.authed(s.deleteBlob))
	mux.HandleFunc("PATCH /api/blobs/{id}", s.authed(s.relabelBlob))
	mux.HandleFunc("PUT /api/blobs/{id}", s.authed(s.replaceBlob))
	mux.HandleFunc("POST /api/tokens", s.authed(s.createToken))
	mux.HandleFunc("DELETE /api/tokens/{id}", s.authed(s.deleteToken))
	mux.HandleFunc("GET /api/debug/rows", s.authed(s.rawRows))

	// Session or ingest token: the ingest path only ever needs these two.
	mux.HandleFunc("GET /api/pubkey", s.pubkey)
	mux.HandleFunc("POST /api/blobs", s.uploadBlob)

	s.pairRoutes(mux)
	s.deviceRoutes(mux)
	s.rotationRoutes(mux)
	s.settingsRoutes(mux)
	s.runRoutes(mux)
	s.teamRoutes(mux) // teams.go: team vaults and shared items
	mux.HandleFunc("GET /.well-known/apple-app-site-association", serveAppSiteAssociation)
	mux.HandleFunc("GET "+oauthCIMDPath, serveCIMD) // prfect's OAuth client (oauth.go)
	mux.HandleFunc("GET /install", serveInstall)
	mux.HandleFunc("GET /install.sh", serveInstall)
	mux.HandleFunc("GET /healthz", func(w http.ResponseWriter, r *http.Request) { w.Write([]byte("ok")) })
	return logRequests(s.securityHeaders(mux))
}

// ---- helpers ----

func writeJSON(w http.ResponseWriter, code int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(code)
	json.NewEncoder(w).Encode(v)
}

func fail(w http.ResponseWriter, code int, msg string) {
	writeJSON(w, code, map[string]string{"error": msg})
}

func readJSON(r *http.Request, v any) error {
	return json.NewDecoder(io.LimitReader(r.Body, 1<<20)).Decode(v)
}

func logRequests(h http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		t := time.Now()
		h.ServeHTTP(w, r)
		if strings.HasPrefix(r.URL.Path, "/api/") {
			log.Printf("%s %s %s", r.Method, r.URL.Path, time.Since(t).Round(time.Millisecond))
		}
	})
}

func (s *Server) sessionUser(r *http.Request) (int64, bool) {
	c, err := r.Cookie("prfect_sid")
	if err != nil {
		return 0, false
	}
	return s.store.SessionUser(c.Value)
}

func (s *Server) startSession(w http.ResponseWriter, r *http.Request, uid int64) {
	// The new cookie replaces this browser's old one, so end the old session
	// too: else it (and its device-cache share, cacheshare.go) would live on
	// for anyone holding a copy of the old cookie.
	if old := sessionID(r); old != "" {
		s.store.DeleteSession(old)
	}
	sid := randID()
	if err := s.store.AddSession(sid, uid); err != nil {
		log.Printf("session: %v", err)
	}
	// Sessions live in SQLite, so restarting the server doesn't sign anyone out.
	http.SetCookie(w, &http.Cookie{Name: "prfect_sid", Value: sid, Path: "/", HttpOnly: true, Secure: s.secure,
		SameSite: http.SameSiteStrictMode, MaxAge: int(sessionTTL / time.Second)})
}

func (s *Server) authed(h func(http.ResponseWriter, *http.Request, *User)) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		uid, ok := s.sessionUser(r)
		if !ok {
			fail(w, 401, "not signed in")
			return
		}
		u, err := s.store.UserByID(uid)
		if err != nil {
			fail(w, 401, "unknown user")
			return
		}
		h(w, r, u)
	}
}

// tokenOrSession resolves either an ingest bearer token or a browser session.
func (s *Server) tokenOrSession(r *http.Request) (*User, string, error) {
	if t, ok := s.deviceToken(r); ok {
		u, err := s.store.UserByID(t.userID)
		return u, t.label, err
	}
	if tok, ok := strings.CutPrefix(r.Header.Get("Authorization"), "Bearer "); ok {
		if err := checkTokenShape(tok); err != nil {
			return nil, "", err
		}
		uid, label, err := s.store.TokenUser(tok)
		if err != nil {
			return nil, "", errors.New("bad token")
		}
		if exp, err := s.store.tokenUse(tok); err != nil {
			return nil, "", fmt.Errorf("this upload token expired on %s: make a new one in the vault", time.Unix(exp, 0).UTC().Format("2 Jan 2006"))
		}
		u, err := s.store.UserByID(uid)
		return u, label, err
	}
	if uid, ok := s.sessionUser(r); ok {
		u, err := s.store.UserByID(uid)
		return u, "web", err
	}
	return nil, "", errors.New("not signed in")
}

func (s *Server) putCeremony(c *ceremony) string {
	id := randID()
	c.expires = time.Now().Add(5 * time.Minute)
	s.mu.Lock()
	defer s.mu.Unlock()
	for k, v := range s.ceremonies {
		if time.Now().After(v.expires) {
			delete(s.ceremonies, k)
		}
	}
	s.ceremonies[id] = c
	return id
}

func (s *Server) takeCeremony(r *http.Request) (*ceremony, bool) {
	id := r.URL.Query().Get("c")
	s.mu.Lock()
	defer s.mu.Unlock()
	c, ok := s.ceremonies[id]
	delete(s.ceremonies, id)
	if !ok || time.Now().After(c.expires) {
		return nil, false
	}
	return c, true
}

// prfValues: registration wraps the new slot under the current salt.
func prfValues() protocol.PRFValues { return protocol.PRFValues{First: prfSalts[prfSaltVersion]} }

// ---- WebAuthn ceremonies ----

// registerBegin creates a passkey: for a new account when signed out, or an
// additional passkey (= additional key slot) when signed in.
func (s *Server) registerBegin(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Username string `json:"username"`
		Label    string `json:"label"`
	}
	if err := readJSON(r, &req); err != nil {
		fail(w, 400, "bad request")
		return
	}
	c := &ceremony{label: strings.TrimSpace(req.Label)}
	var signedIn *User
	if uid, ok := s.sessionUser(r); ok {
		signedIn, _ = s.store.UserByID(uid) // a stale session just means signed out
	}
	if signedIn != nil {
		c.user = signedIn
	} else {
		name := strings.TrimSpace(req.Username)
		if name == "" {
			fail(w, 400, "pick a username")
			return
		}
		if !validUsername.MatchString(name) {
			fail(w, 400, "a username is 2 to 64 letters, digits, and . _ - @ +, starting with a letter or digit")
			return
		}
		if _, err := s.store.UserByName(name); err == nil {
			fail(w, 409, "that username is taken")
			return
		}
		handle := make([]byte, 32)
		rand.Read(handle)
		c.user, c.isNew = &User{Handle: handle, Name: name}, true
	}
	if c.label == "" {
		c.label = "passkey " + strconv.Itoa(len(c.user.creds)+1)
	}

	var exclude []protocol.CredentialDescriptor
	for _, cr := range c.user.creds {
		exclude = append(exclude, cr.Descriptor())
	}
	opts, data, err := s.wa.BeginRegistration(c.user,
		webauthn.WithResidentKeyRequirement(protocol.ResidentKeyRequirementRequired),
		webauthn.WithAuthenticatorSelection(protocol.AuthenticatorSelection{
			ResidentKey:      protocol.ResidentKeyRequirementRequired,
			UserVerification: protocol.VerificationRequired,
		}),
		webauthn.WithExclusions(exclude),
		webauthn.WithExtensions(webauthn.WithExtensionPRF(prfValues())),
	)
	if err != nil {
		fail(w, 500, err.Error())
		return
	}
	c.data = *data
	writeJSON(w, 200, map[string]any{"ceremony": s.putCeremony(c), "options": opts, "prfSaltVersion": prfSaltVersion})
}

func (s *Server) registerFinish(w http.ResponseWriter, r *http.Request) {
	c, ok := s.takeCeremony(r)
	if !ok {
		fail(w, 400, "ceremony expired")
		return
	}
	cred, err := s.wa.FinishRegistration(c.user, c.data, r)
	if err != nil {
		fail(w, 400, "registration failed: "+protocolDetail(err))
		return
	}
	if c.isNew {
		if err := s.store.CreateUser(c.user); err != nil {
			fail(w, 409, "could not create user (taken?)")
			return
		}
	}
	if err := s.store.AddCredential(c.user.ID, c.label, cred); err != nil {
		fail(w, 500, err.Error())
		return
	}
	if c.isNew {
		s.startSession(w, r, c.user.ID)
	}
	writeJSON(w, 200, map[string]any{"credentialId": b64(cred.ID), "isNew": c.isNew})
}

func (s *Server) loginBegin(w http.ResponseWriter, r *http.Request) {
	var req struct {
		CredentialID b64    `json:"credentialId"` // optional: pin the ceremony to one passkey
		Username     string `json:"username"`     // optional: offer only this account's passkeys
	}
	_ = readJSON(r, &req)
	var known *User
	if len(req.CredentialID) == 0 && req.Username != "" {
		known, _ = s.store.UserByName(req.Username)
	}
	// PRF first is the current salt; second is the other one, while a slot
	// that may answer still uses it (rotation.go).
	salts := s.loginPRF(req.CredentialID, known)
	opts := []webauthn.LoginOption{
		webauthn.WithUserVerification(protocol.VerificationRequired),
		webauthn.WithAssertionExtensions(webauthn.WithExtensionPRF(protocol.PRFValues{First: salts.first, Second: salts.second})),
	}
	var allow []protocol.CredentialDescriptor
	if len(req.CredentialID) > 0 {
		allow = append(allow, protocol.CredentialDescriptor{Type: protocol.PublicKeyCredentialType, CredentialID: req.CredentialID})
	} else if u := known; u != nil {
		// Remembered user: the browser can go straight to their passkey. (This
		// reveals which credential ids an account has, as allowCredentials always does.)
		for _, c := range u.WebAuthnCredentials() {
			allow = append(allow, c.Descriptor())
		}
	}
	if len(allow) > 0 {
		opts = append(opts, webauthn.WithAllowedCredentials(allow))
	}
	assertion, data, err := s.wa.BeginDiscoverableLogin(opts...)
	if err != nil {
		fail(w, 500, err.Error())
		return
	}
	writeJSON(w, 200, map[string]any{"ceremony": s.putCeremony(&ceremony{data: *data}), "options": assertion, "prfSaltVersion": prfSaltVersion})
}

// accountKeys is "account" in /api/me, login and recovery. Suite, PublicKey
// and WrappedPriv are the default write key (the users mirror); Keys is the
// whole keyring, active first and then retired, newest first.
type accountKeys struct {
	Suite       byte         `json:"suite"` // the default suite; seal with this one unless told otherwise
	PublicKey   b64          `json:"publicKey"`
	WrappedPriv b64          `json:"wrappedPriv"`
	Keys        []AccountKey `json:"keys"`
}

func account(u *User) *accountKeys {
	if u.AccountPub == nil {
		return nil
	}
	return &accountKeys{u.AccountSuite, u.AccountPub, u.WrappedPriv, u.Keys}
}

func (s *Server) loginFinish(w http.ResponseWriter, r *http.Request) {
	c, ok := s.takeCeremony(r)
	if !ok {
		fail(w, 400, "ceremony expired")
		return
	}
	user, cred, err := s.wa.FinishPasskeyLogin(func(rawID, handle []byte) (webauthn.User, error) {
		return s.store.UserByHandle(handle)
	}, c.data, r)
	if err != nil {
		fail(w, 400, "sign-in failed: "+protocolDetail(err))
		return
	}
	u := user.(*User)
	_ = s.store.UpdateCredential(cred)
	row, err := s.store.Credential(cred.ID)
	if err != nil {
		fail(w, 500, err.Error())
		return
	}
	s.startSession(w, r, u.ID)
	var slot b64
	if row.Slot != nil {
		slot = row.Slot
	}
	writeJSON(w, 200, map[string]any{
		"user": u.Name, "credentialId": b64(cred.ID), "label": row.Label,
		"slot": slot, "saltVersion": s.store.CredentialSaltVersion(cred.ID), "account": account(u),
	})
}

func protocolDetail(err error) string {
	var pe *protocol.Error
	if errors.As(err, &pe) && pe.DevInfo != "" {
		return pe.Details + " (" + pe.DevInfo + ")"
	}
	return err.Error()
}

// recover: the recovery code derives both a KEK (client-only) and an auth
// secret. The server stores sha256(auth) and hands back the wrapped AMK.
func (s *Server) recover(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Username string `json:"username"`
		Auth     b64    `json:"auth"`
	}
	if err := readJSON(r, &req); err != nil {
		fail(w, 400, "bad request")
		return
	}
	u, err := s.store.UserByName(strings.TrimSpace(req.Username))
	sum := sha256.Sum256(req.Auth)
	if err != nil || u.RecoveryAuth == nil || subtle.ConstantTimeCompare(sum[:], u.RecoveryAuth) != 1 {
		time.Sleep(500 * time.Millisecond)
		fail(w, 403, "wrong username or recovery code")
		return
	}
	s.startSession(w, r, u.ID)
	writeJSON(w, 200, map[string]any{"user": u.Name, "slot": b64(u.RecoverySlot), "account": account(u)})
}

func (s *Server) logout(w http.ResponseWriter, r *http.Request) {
	if c, err := r.Cookie("prfect_sid"); err == nil {
		s.store.DeleteSession(c.Value)
	}
	http.SetCookie(w, &http.Cookie{Name: "prfect_sid", Path: "/", MaxAge: -1})
	writeJSON(w, 200, map[string]bool{"ok": true})
}

// ---- account / key slots ----

func (s *Server) me(w http.ResponseWriter, r *http.Request, u *User) {
	creds, _ := s.store.Credentials(u.ID)
	cs := []map[string]any{}
	for _, c := range creds {
		cs = append(cs, map[string]any{
			"id": b64(c.ID), "label": c.Label, "createdAt": c.CreatedAt, "hasSlot": c.Slot != nil,
			"synced": c.Cred.Flags.BackupState, "aaguid": b64(c.Cred.Authenticator.AAGUID),
			"saltVersion": s.store.CredentialSaltVersion(c.ID),
		})
	}
	tokens, _ := s.store.Tokens(u.ID)
	devices, _ := s.store.Devices(u.ID)
	resp := map[string]any{
		"user": u.Name, "id": u.ID, "credentials": cs, "hasRecovery": u.RecoverySlot != nil,
		"tokens": tokens, "devices": devices, "account": account(u),
	}
	if u.AccountPub != nil {
		resp["fingerprint"] = fingerprint(u.AccountPub)
		suite, pub := u.SealKey() // what others pin for you: your link and QR code show it (teams.go)
		resp["sealKey"] = map[string]any{"suite": suite, "publicKey": b64(pub), "fingerprint": fingerprint(pub)}
	}
	resp["prfSaltVersion"] = prfSaltVersion
	resp["cachedBrowsers"] = s.store.CacheShareCount(u.ID) // cacheshare.go
	resp["rotations"], _ = s.store.Rotations(u.ID, "")     // rotation.go
	writeJSON(w, 200, resp)
}

func (s *Server) setup(w http.ResponseWriter, r *http.Request, u *User) {
	var req struct {
		Suite        byte `json:"suite"` // optional: defaults to defaultSuite
		PublicKey    b64  `json:"publicKey"`
		WrappedPriv  b64  `json:"wrappedPriv"`
		CredentialID b64  `json:"credentialId"`
		Slot         b64  `json:"slot"`
		RecoverySlot b64  `json:"recoverySlot"`
		RecoveryAuth b64  `json:"recoveryAuth"`
		SaltVersion  int  `json:"saltVersion"` // the PRF salt the slot is wrapped under (0: current)
	}
	if err := readJSON(r, &req); err != nil {
		fail(w, 400, "bad request")
		return
	}
	saltVersion, err := slotSaltVersion(req.SaltVersion)
	if err != nil {
		fail(w, 400, err.Error())
		return
	}
	if req.Suite == 0 {
		req.Suite = defaultSuite
	}
	suite, err := suiteByID(req.Suite)
	if err != nil {
		fail(w, 400, err.Error())
		return
	}
	if _, err := suite.PublicKey(req.PublicKey); err != nil || len(req.WrappedPriv) < minWrappedPriv || len(req.Slot) != 40 || len(req.RecoverySlot) != 40 || len(req.RecoveryAuth) != 32 {
		fail(w, 400, "malformed keys")
		return
	}
	auth := sha256.Sum256(req.RecoveryAuth)
	if err := s.store.SetupAccount(u.ID, suite.ID, req.PublicKey, req.WrappedPriv, req.RecoverySlot, auth[:]); err != nil {
		fail(w, 409, err.Error())
		return
	}
	if err := s.store.SetSlot(u.ID, req.CredentialID, req.Slot); err != nil {
		fail(w, 400, "unknown credential")
		return
	}
	s.store.SetSlotVersion(u.ID, req.CredentialID, saltVersion)
	writeJSON(w, 200, map[string]any{"fingerprint": fingerprint(req.PublicKey)})
}

// minWrappedPriv: an AES-GCM iv (12) and tag (16) around at least one byte.
const minWrappedPriv = 12 + 16 + 1

// addAccountKey adds a key pair to the keyring (key rotation, or a key for
// another suite). It retires that suite's active key, and with makeDefault
// (or when the suite already is the default) makes it the default write key.
// Like the other session POSTs it relies on the SameSite=Strict cookie.
func (s *Server) addAccountKey(w http.ResponseWriter, r *http.Request, u *User) {
	var req struct {
		Suite       byte         `json:"suite"`
		Pub         b64          `json:"pub"`
		WrappedPriv b64          `json:"wrappedPriv"`
		MakeDefault bool         `json:"makeDefault"`
		Rotation    *rotationReq `json:"rotation"` // optional: the statement followers verify (rotation.go)
	}
	if err := readJSON(r, &req); err != nil {
		fail(w, 400, "bad request")
		return
	}
	suite, err := suiteByID(req.Suite)
	if err != nil {
		fail(w, 400, err.Error())
		return
	}
	if _, err := suite.PublicKey(req.Pub); err != nil || len(req.WrappedPriv) < minWrappedPriv {
		fail(w, 400, "malformed keys")
		return
	}
	var kid int64
	if req.Rotation != nil {
		kid, err = s.store.RotateAccountKey(u.ID, suite.ID, req.Pub, req.WrappedPriv, req.MakeDefault, req.Rotation)
	} else {
		kid, err = s.store.AddAccountKey(u.ID, suite.ID, req.Pub, req.WrappedPriv, req.MakeDefault)
	}
	if err != nil {
		fail(w, 409, err.Error())
		return
	}
	writeJSON(w, 200, map[string]any{"kid": kid, "fingerprint": fingerprint(req.Pub)})
}

// addSlot stores a passkey's slot: a new passkey's, or one re-wrapped under
// the current PRF salt during sign-in (rotation.go).
func (s *Server) addSlot(w http.ResponseWriter, r *http.Request, u *User) {
	var req struct {
		CredentialID b64 `json:"credentialId"`
		Slot         b64 `json:"slot"`
		SaltVersion  int `json:"saltVersion"` // 0: current
	}
	if err := readJSON(r, &req); err != nil || len(req.Slot) != 40 {
		fail(w, 400, "bad request")
		return
	}
	saltVersion, err := slotSaltVersion(req.SaltVersion)
	if err != nil {
		fail(w, 400, err.Error())
		return
	}
	if err := s.store.SetSlot(u.ID, req.CredentialID, req.Slot); err != nil {
		fail(w, 404, "unknown credential")
		return
	}
	s.store.SetSlotVersion(u.ID, req.CredentialID, saltVersion)
	writeJSON(w, 200, map[string]bool{"ok": true})
}

func (s *Server) rotateRecovery(w http.ResponseWriter, r *http.Request, u *User) {
	var req struct {
		Slot b64 `json:"slot"`
		Auth b64 `json:"auth"`
	}
	if err := readJSON(r, &req); err != nil || len(req.Slot) != 40 || len(req.Auth) != 32 {
		fail(w, 400, "bad request")
		return
	}
	auth := sha256.Sum256(req.Auth)
	if err := s.store.SetRecovery(u.ID, req.Slot, auth[:]); err != nil {
		fail(w, 500, err.Error())
		return
	}
	writeJSON(w, 200, map[string]bool{"ok": true})
}

func (s *Server) deleteCredential(w http.ResponseWriter, r *http.Request, u *User) {
	id, err := base64.RawURLEncoding.DecodeString(strings.TrimRight(r.PathValue("id"), "="))
	if err != nil {
		fail(w, 400, "bad id")
		return
	}
	creds, _ := s.store.Credentials(u.ID)
	others := 0
	for _, c := range creds {
		if c.Slot != nil && string(c.ID) != string(id) {
			others++
		}
	}
	if u.RecoverySlot != nil {
		others++
	}
	if others == 0 {
		fail(w, 409, "this is your last way to unlock; add another passkey or a recovery code first")
		return
	}
	if err := s.store.DeleteCredential(u.ID, id); err != nil {
		fail(w, 500, err.Error())
		return
	}
	writeJSON(w, 200, map[string]bool{"ok": true})
}

// ---- encrypted blobs ----

func (s *Server) pubkey(w http.ResponseWriter, r *http.Request) {
	u, _, err := s.tokenOrSession(r)
	if err != nil {
		fail(w, 401, err.Error())
		return
	}
	if u.AccountPub == nil {
		fail(w, 409, "account has no key yet")
		return
	}
	// suite/publicKey: the default write key (what pins are taken on). keys: the
	// active keys, one per suite, so a writer can choose a suite the account has.
	type pubKey struct {
		KID   int64 `json:"kid"`
		Suite byte  `json:"suite"`
		Pub   b64   `json:"pub"`
	}
	keys := []pubKey{}
	for _, k := range u.Keys {
		if k.Retired == nil {
			keys = append(keys, pubKey{k.KID, k.Suite, k.Pub})
		}
	}
	resp := map[string]any{"user": u.Name, "suite": u.AccountSuite,
		"publicKey": b64(u.AccountPub), "fingerprint": fingerprint(u.AccountPub), "keys": keys}
	if tok, ok := strings.CutPrefix(r.Header.Get("Authorization"), "Bearer "); ok && strings.HasPrefix(tok, "prf_") {
		if exp, _ := s.store.tokenUse(tok); exp > 0 {
			resp["tokenExpires"] = exp // so the CLI can warn before the token stops working
		}
	}
	writeJSON(w, 200, resp)
}

// writeSuite is the suite of a box (or label) that u may store: one the
// account has an ACTIVE key for. Retired keys only open old boxes. This also
// refuses a client too old to know the account moved to a new suite.
func writeSuite(u *User, first byte) (*BoxSuite, error) { return writeSuiteIn(userSuites(u), first) }

// writeSuiteIn is writeSuite for any keyring: suites are those it has an
// active key for (an account's, or a team's: teams.go).
func writeSuiteIn(suites []byte, first byte) (*BoxSuite, error) {
	suite, err := suiteByID(first)
	if err != nil || !slices.Contains(suites, first) {
		var want []string
		for _, s := range suites {
			want = append(want, strconv.Itoa(int(s)))
		}
		return nil, fmt.Errorf("not a sealed box for this vault (want suite %s)", strings.Join(want, " or "))
	}
	return suite, nil
}

// userSuites are the suites an account has an active key for.
func userSuites(u *User) []byte {
	var out []byte
	for _, k := range u.Keys {
		if k.Retired == nil {
			out = append(out, k.Suite)
		}
	}
	return out
}

// itemSuites are the suites an item may be (re)sealed with: its team's
// active keys for a team item, else its owner's.
func (s *Server) itemSuites(u *User, a Access) []byte {
	if a.TeamID != 0 {
		return s.store.TeamSuites(a.TeamID)
	}
	return userSuites(u)
}

const maxBlob = 64 << 20

// uploadBlob streams the request body straight into the BlobStore. The server
// can't check the contents, only that the envelope has the right shape.
func (s *Server) uploadBlob(w http.ResponseWriter, r *http.Request) {
	u, source, err := s.tokenOrSession(r)
	if err != nil {
		fail(w, 401, err.Error())
		return
	}
	if u.AccountPub == nil {
		fail(w, 409, "account has no key yet")
		return
	}
	key, size, label, ok := s.storeBox(w, r, userSuites(u), 0)
	if !ok {
		return
	}
	id, err := s.store.AddBlob(u.ID, source, key, size, label)
	if err != nil {
		s.blobs.Delete(r.Context(), key)
		fail(w, 500, err.Error())
		return
	}
	writeJSON(w, 200, map[string]any{"id": id, "version": 1})
}

// storeBox checks a request body is a sealed box for a vault whose active
// keys are for suites (an account's, or a team's) and streams it into the
// BlobStore under a fresh random key. It writes the error itself. want, if not
// 0, is the suite the box must have: a new version of an item keeps its suite
// (see itemSuite).
func (s *Server) storeBox(w http.ResponseWriter, r *http.Request, suites []byte, want byte) (key string, size int64, label []byte, ok bool) {
	size = r.ContentLength
	switch {
	case size < 0:
		fail(w, 411, "Content-Length required")
		return
	case size > maxBlob:
		fail(w, 413, "too large")
		return
	}
	if len(suites) == 0 {
		fail(w, 409, "this vault has no key yet")
		return
	}
	// A box must be sealed to a suite the account has an active key for, and
	// be at least that suite's minimum size.
	body := bufio.NewReader(http.MaxBytesReader(w, r.Body, size))
	first, err := body.Peek(1)
	if err != nil {
		fail(w, 400, "empty box")
		return
	}
	suite, err := writeSuiteIn(suites, first[0])
	if err != nil {
		fail(w, 400, err.Error())
		return
	}
	if _, err := body.Peek(suite.MinBox()); err != nil {
		fail(w, 400, "short box")
		return
	}
	if want != 0 && suite.ID != want {
		fail(w, 400, fmt.Sprintf("this item is sealed with suite %d: a new version must keep it (got suite %d)", want, suite.ID))
		return
	}
	if label, err = parseLabel(suites, r.Header.Get("X-Prfect-Label")); err != nil {
		fail(w, 400, err.Error())
		return
	}
	if label != nil && label[0] != suite.ID {
		fail(w, 400, "the label must be sealed with the same suite as its item")
		return
	}
	key = newObjectKey()
	if err := s.blobs.Put(r.Context(), key, body, size); err != nil {
		log.Printf("blob put %s: %v", key, err)
		fail(w, 502, "storing the object failed")
		return
	}
	return key, size, label, true
}

// replaceBlob saves a new version of an item (a database snapshot, say).
// If-Match carries the version the client started from, and a stale one gets
// 409 with the current version, so two tabs can't silently overwrite each
// other ("*" overwrites on purpose). The new object is stored before the row
// is swapped, and the old object is deleted only after, so a failure at any
// step leaves the previous version intact.
func (s *Server) replaceBlob(w http.ResponseWriter, r *http.Request, u *User) {
	id, _ := strconv.ParseInt(r.PathValue("id"), 10, 64)
	a, ok := s.writable(w, u, id) // its owner or its team (teams.go); anyone else learns nothing more
	if !ok {
		return
	}
	match := strings.Trim(r.Header.Get("If-Match"), `"`)
	expect := int64(-1)
	if match != "*" {
		v, err := strconv.ParseInt(match, 10, 64)
		if err != nil {
			fail(w, 428, `If-Match: <version> (or "*") required`)
			return
		}
		expect = v
	}
	want, err := s.itemSuite(r, id)
	if err != nil {
		fail(w, 404, "not found")
		return
	}
	suites := s.itemSuites(u, a)
	if a.TeamID != 0 && want == defaultSuite && !bytes.Contains(suites, []byte{want}) {
		// The team moved to post-quantum and its P-256 key retired: a new
		// version goes to the team's X-Wing key (writeSuiteIn checks it has one).
		want = 0
	}
	key, size, label, ok := s.storeBox(w, r, suites, want)
	if !ok {
		return
	}
	oldKey, version, err := s.store.ReplaceItem(id, expect, key, size, label)
	if err != nil {
		s.blobs.Delete(r.Context(), key)
		if errors.Is(err, ErrConflict) {
			writeJSON(w, 409, map[string]any{"error": "changed elsewhere since you opened it", "version": version})
			return
		}
		fail(w, 404, "not found")
		return
	}
	if err := s.blobs.Delete(r.Context(), oldKey); err != nil {
		log.Printf("blob delete %s (orphaned): %v", oldKey, err)
	}
	writeJSON(w, 200, map[string]any{"id": id, "version": version})
}

const maxLabel = 4 << 10

// parseLabel checks an item's sealed label: base64url, small, and a box for
// a suite its vault has an active key for (the same rule as the item). The
// server can't read it, only check its shape.
func parseLabel(suites []byte, v string) ([]byte, error) {
	if v == "" {
		return nil, nil
	}
	b, err := unb64u(v)
	bad := errors.New("label must be a small sealed box for this vault")
	if err != nil || len(b) == 0 || len(b) > maxLabel {
		return nil, bad
	}
	if suite, err := writeSuiteIn(suites, b[0]); err != nil || len(b) < suite.MinBox() {
		return nil, bad
	}
	return b, nil
}

// relabelBlob replaces an item's sealed label (rename) without touching the item.
func (s *Server) relabelBlob(w http.ResponseWriter, r *http.Request, u *User) {
	id, _ := strconv.ParseInt(r.PathValue("id"), 10, 64)
	var req struct {
		Label string `json:"label"`
	}
	if readJSON(r, &req) != nil {
		fail(w, 400, "bad request")
		return
	}
	a, ok := s.writable(w, u, id)
	if !ok {
		return
	}
	label, err := parseLabel(s.itemSuites(u, a), req.Label)
	if err != nil || label == nil {
		fail(w, 400, "label must be a small sealed box for this vault")
		return
	}
	if want, err := s.itemSuite(r, id); err != nil {
		fail(w, 404, "not found")
		return
	} else if label[0] != want {
		fail(w, 400, "the label must be sealed with the same suite as its item")
		return
	}
	if err := s.store.SetItemLabel(id, label); err != nil {
		fail(w, 404, "not found")
		return
	}
	writeJSON(w, 200, map[string]bool{"ok": true})
}

// itemSuite is the suite an item is sealed with: its object's first byte
// (legacy v1 boxes count as 2, the suite that replaced them). Saves and
// labels keep it, so a buggy or old client can't quietly move a
// post-quantum item back to P-256, or the other way. Re-sealing an item
// with another suite on purpose would need its own request.
func (s *Server) itemSuite(r *http.Request, id int64) (byte, error) {
	key, _, err := s.store.ItemKey(id)
	if err != nil {
		return 0, err
	}
	obj, err := s.blobs.Get(r.Context(), key)
	if err != nil {
		return 0, err
	}
	defer obj.Close()
	var b [1]byte
	if _, err := io.ReadFull(obj, b[:]); err != nil {
		return 0, err
	}
	if b[0] == 1 {
		return 2, nil
	}
	return b[0], nil
}

func (s *Server) listBlobs(w http.ResponseWriter, r *http.Request, u *User) {
	blobs, err := s.store.Blobs(u.ID)
	if err != nil {
		fail(w, 500, err.Error())
		return
	}
	writeJSON(w, 200, blobs)
}

// getBlob serves an item to anyone who may read it: its owner, its team, or
// someone it's shared with (teams.go).
func (s *Server) getBlob(w http.ResponseWriter, r *http.Request, u *User) {
	id, _ := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if _, err := s.store.BlobAccess(u.ID, id); err != nil {
		fail(w, 404, "not found")
		return
	}
	s.serveBlob(w, r, id)
}

// writable is the caller's access to an item they may write (replace or
// relabel): its owner, or a member of its team. It writes the error itself.
func (s *Server) writable(w http.ResponseWriter, u *User, id int64) (Access, bool) {
	a, err := s.store.BlobAccess(u.ID, id)
	if err != nil {
		fail(w, 404, "not found")
		return a, false
	}
	if !a.canWrite() {
		fail(w, 403, "shared with you read-only")
		return a, false
	}
	return a, true
}

// serveBlob streams an item's box. Callers check access first.
func (s *Server) serveBlob(w http.ResponseWriter, r *http.Request, id int64) {
	key, size, err := s.store.ItemKey(id)
	if err != nil {
		fail(w, 404, "not found")
		return
	}
	obj, err := s.blobs.Get(r.Context(), key)
	if err != nil {
		log.Printf("blob get %s: %v", key, err)
		fail(w, 502, "object missing from the blob store")
		return
	}
	defer obj.Close()
	w.Header().Set("Content-Type", "application/octet-stream")
	w.Header().Set("Content-Length", strconv.FormatInt(size, 10))
	if v, err := s.store.ItemVersion(id); err == nil {
		w.Header().Set("X-Prfect-Version", strconv.FormatInt(v, 10)) // what to send back as If-Match
	}
	io.Copy(w, obj)
}

// deleteBlob drops the row first: if the object delete then fails, the result
// is an orphaned ciphertext object (harmless; a sweep can collect it), never a
// row pointing at nothing.
func (s *Server) deleteBlob(w http.ResponseWriter, r *http.Request, u *User) {
	id, _ := strconv.ParseInt(r.PathValue("id"), 10, 64)
	a, err := s.store.BlobAccess(u.ID, id)
	if err != nil {
		writeJSON(w, 200, map[string]bool{"ok": true}) // as before: deleting what isn't there is a no-op
		return
	}
	if !a.canDelete(u.ID) {
		fail(w, 403, "only its owner, whoever added it, or a team admin can delete it")
		return
	}
	key, err := s.store.DeleteItem(id)
	if err == nil {
		if err := s.blobs.Delete(r.Context(), key); err != nil {
			log.Printf("blob delete %s (orphaned): %v", key, err)
		}
	}
	writeJSON(w, 200, map[string]bool{"ok": true})
}

func (s *Server) createToken(w http.ResponseWriter, r *http.Request, u *User) {
	var req struct {
		Label string `json:"label"`
		Days  *int   `json:"days"` // absent: 1 year; 0: never expires (rotation.go)
	}
	_ = readJSON(r, &req)
	if strings.TrimSpace(req.Label) == "" {
		req.Label = "ingest"
	}
	days := tokenDefaultDays
	if req.Days != nil {
		days = *req.Days
	}
	if days < 0 || days > 3650 {
		fail(w, 400, "days must be 0 (never) to 3650")
		return
	}
	tok := "prf_" + randID()
	if err := s.store.AddTokenTTL(u.ID, strings.TrimSpace(req.Label), tok, time.Duration(days)*24*time.Hour); err != nil {
		fail(w, 500, err.Error())
		return
	}
	// id names the token's rotation hand-off key, which the tab appends after a dot.
	writeJSON(w, 200, map[string]string{"token": tok, "id": tokenID(tok)})
}

func (s *Server) deleteToken(w http.ResponseWriter, r *http.Request, u *User) {
	_ = s.store.DeleteToken(u.ID, r.PathValue("id"))
	writeJSON(w, 200, map[string]bool{"ok": true})
}

func (s *Server) rawRows(w http.ResponseWriter, r *http.Request, u *User) {
	rows, err := s.store.RawRows(u.ID)
	if err != nil {
		fail(w, 500, err.Error())
		return
	}
	// Show the first bytes of each object as the blob store holds them.
	for _, b := range rows["blobs"].([]map[string]any) {
		if obj, err := s.blobs.Get(r.Context(), b["object_key"].(string)); err == nil {
			head := make([]byte, 96)
			n, _ := io.ReadFull(obj, head)
			obj.Close()
			b["head"] = head[:n]
		}
	}
	rows["blobStore"] = s.blobs.String()
	writeJSON(w, 200, rows)
}

// appleApp is the prfect Mac app: Dolores Labs' team id, then its bundle id.
const appleApp = "QCUUU7QVF7.sh.cvp.prfect.app"

// serveAppSiteAssociation lets the prfect Mac app use this site's passkeys
// (docs/VAULT-APP.md, "Signing in natively"). Apple fetches it through its
// CDN when the app is installed: JSON, at this exact path, no redirect.
// Only an app signed by that team, with this domain in its entitlement, is
// let in, so it names nobody else's app.
func serveAppSiteAssociation(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, 200, map[string]any{"webcredentials": map[string]any{"apps": []string{appleApp}}})
}

func serveInstall(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	w.Write(installScript)
}
