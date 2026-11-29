# prfect

**The passkey is the key.** This is a prototype of end-to-end encryption where users never manage a secret key. The WebAuthn **PRF extension** derives a key-encryption key from the passkey itself, so the key syncs wherever the passkey syncs (iCloud Keychain, Google Password Manager, 1Password). The server stores only public keys, wrapped keys and ciphertext.

```
passkey ──PRF(salt)──▶ 32 bytes ──HKDF──▶ KEK ─┐
recovery code ──────────────────HKDF──▶ KEK ─┼─AES-KW─▶ master key (AMK, random)
(next: Secure Enclave device key ─ECDH▶ KEK) ─┘              │ AES-GCM
                                                             ▼
ingest CLI / browser ──HPKE seal(account PUBLIC key)──▶ blob store ◀── account private key (P-256)
```

## Run it

```sh
go run . serve                      # http://localhost:8787
```

Sealed boxes go in `prfect.blobs/` next to the database. SQLite holds only metadata and object keys. To use an object store instead:

```sh
# Cloudflare R2 (any S3-compatible store works: AWS S3, MinIO, ...)
S3_ENDPOINT=https://<account-id>.r2.cloudflarestorage.com AWS_REGION=auto \
AWS_ACCESS_KEY_ID=… AWS_SECRET_ACCESS_KEY=… \
go run . serve -blobs s3://my-bucket/prfect
```

For a walkthrough with diagrams of every layer, the standards involved, and what's next (rotation, sharing, post-quantum), open http://localhost:8787/how.html.

Open http://localhost:8787 in Safari 18+ or Chrome and create an account. Your passkey provider must support PRF. iCloud Keychain, Google Password Manager, 1Password and most recent FIDO2 keys do. WebAuthn treats `localhost` as a secure context, so no TLS is needed for local testing. To use a real domain, set `-rp-id example.com -origin https://example.com`.

**Ingest from another machine.** In the web UI, create a token, then:

```sh
go run . ingest -server http://localhost:8787 -token prf_… -pin <fingerprint> file…
```

The ingest side only ever has the account **public** key. It can seal files, but it can't open anything, including what it uploaded itself. It pins the key's fingerprint on first use (`~/Library/Application Support/prfect/pins.json`) and refuses to seal if the server ever returns a different key. That check is what stops a malicious server from quietly swapping in its own key.

**Decrypt from the command line, without the key.** `prfect open` borrows your unlocked browser tab instead of holding a private key:

```sh
go run . open -server http://localhost:8787 -token prf_… 42 43   # writes the files to -dir (default .)
```

1. The CLI opens a pairing link in your browser. The link carries a one-time secret after the `#`, which browsers never send to the server.
2. You click **Connect** in the tab.
3. The CLI and the tab set up an end-to-end encrypted channel. It combines ECDH with that secret, so the relaying server can't read or alter it.
4. For each file, the tab decrypts the box locally and shows you its name, and you click Allow or Deny.
5. On Allow, the tab gives the CLI that one box's HPKE shared secret, and the server lets the pairing download that box once.
6. The CLI runs the rest of the HPKE key schedule itself (`hpkeKeyNonce` in `pair.go`).

The secret opens that box and no other, the private key never leaves the tab, and the plaintext never crosses the server. Both ends must be the same account: the CLI side needs a token, and the tab side needs a signed-in session. A pairing link someone sends you is useless without your token. The protocol is documented at the top of `pair.go`, and the relay is `relay.go`.

## Design

| Piece | What it is | Where it lives |
|---|---|---|
| **AMK** (account master key) | random AES-256 | wrapped once per unlock method ("key slots", like LUKS) |
| **Passkey slot** | AMK wrapped with AES-KW under `HKDF(PRF(passkey, salt))` | `credentials.slot` |
| **Recovery slot** | AMK wrapped under `HKDF(code, "…/amk-wrap/recovery")` | `users.recovery_slot` |
| **Recovery auth** | `sha256(HKDF(code, "…/recovery-auth"))` lets the server check the code without learning the KEK | `users.recovery_auth` |
| **Account keypair** | P-256 ECDH. P-256 rather than X25519 because it's the Secure Enclave's curve. | public: `users.account_pub`; private: AES-GCM under the AMK |
| **Sealed box** | `suite (0x02) ‖ HPKE.Seal(accountPub, info="prfect/v2/box", meta ‖ content)`, RFC 9180 base mode, DHKEM(P-256, HKDF-SHA256) / HKDF-SHA256 / AES-256-GCM; filename and type are inside the ciphertext | `BlobStore` object at a random key; `blobs` row holds key + size |

- **Signing in and unlocking are one ceremony.** The same `navigator.credentials.get()` authenticates to the server and evaluates the PRF. The PRF *results* are stripped before the response is posted (`webauthn.js`).
- **Adding a passkey** wraps the same AMK under the new passkey's PRF. No data is re-encrypted. Removing one deletes only its slot. The server refuses to remove the last unlock method. Where supported, it also calls `PublicKeyCredential.signalUnknownCredential`, so the passkey disappears from the user's password manager too.
- **Device cache.** After unlock, the account private key is re-imported as a **non-extractable** `CryptoKey` and stored in IndexedDB. A reload stays unlocked without another Touch ID, and script on the page can use the key but can't read its bytes. The AMK stays in memory only, so after a reload, adding a passkey or rotating recovery asks for one more Touch ID.
- **PRF at registration.** Some platforms return PRF results from `create()` and others only report `enabled`. When there are no results, the client runs one immediate `get()` pinned to the new credential.
- **HPKE on both sides.** Go uses the standard library's `crypto/hpke`. The browser uses [hpke-js](https://github.com/dajiaji/hpke-js), vendored unminified at `web/vendor/hpke.js` (rebuild it with `hpke-build/`). hpke-js does the work with WebCrypto and gets the key pair, so it uses the cached private key only for ECDH `deriveBits`, and that key stays non-extractable. Both implementations are tested against the RFC 9180 test vector for this ciphersuite (`testdata/`).
- **Blob storage.** `BlobStore` is a small interface (`Put`/`Get`/`Delete`) with directory and S3-compatible implementations. Uploads stream through the server into the store, and they need a `Content-Length`. Object keys are random, so listing the bucket shows nothing about who owns what. A leaked bucket exposes only ciphertext, sizes and timestamps. Delete removes the row before the object, so a failure leaves an orphaned ciphertext object, never a dangling row.
- **Swappable box suites.** The first byte of a box names its suite (`boxSuites` in `seal.go`, `SUITES` in `crypto.js`, kept identical by a test). Each account records its suite (`users.account_suite`), and the server and ingest CLI refuse suites they don't know. That makes the post-quantum upgrade a new suite rather than a new format. See [POST-QUANTUM.md](POST-QUANTUM.md).
- **Versioned everything.** HKDF info strings (`prfect/v1/…`), the PRF salt and the box format all carry `v1`, so they can be rotated. To rotate the PRF salt, evaluate `first` (old) and `second` (new) in one ceremony and re-wrap.

## Files

- `server.go`: HTTP API and WebAuthn ceremonies (go-webauthn). `store.go`: SQLite metadata (modernc, pure Go). `blobstore.go`: directory and S3 (minio-go) blob stores. `seal.go`: the sealed-box format.
- `web/crypto.js`: all key handling (WebCrypto, plus hpke-js for the box format). `web/webauthn.js`: ceremonies plus PRF. `web/app.js`: UI. `web/how.html`: the How it works page.
- `main.go`: `serve`, `ingest`, `open`, `selftest`. `pair.go`: the CLI side of pairing and remote open. `relay.go`: the server's pairing relay. `web/pair.js`: the tab side.
- `SSH.md`: design notes (not built) for Secure Enclave SSH keys: SSH-signed uploads, keys vouching for account keys, an ssh-agent that can decrypt, scp through a relay, an SSH CA.
- `POST-QUANTUM.md`: what is exposed to quantum attacks, the upgrade seams, and the checklist for a hybrid ML-KEM suite.

## Tests

```sh
go test ./...   # RFC 9180 vector (Go + hpke-js), Go ⇄ web/crypto.js interop, slot roundtrips, pairing
                # channel Go ⇄ web/pair.js, remote open's key schedule, the relay's access rules,
                # both blob stores (S3 against an in-process gofakes3), HTTP upload/download/delete on S3
go build -o /tmp/prfect . && node e2e.mjs /tmp/prfect   # E2E_SHOTS=dir also saves the pairing prompt
```

`e2e.mjs` drives the real UI in headless Chrome with a PRF-capable **virtual authenticator** over CDP. It covers:

- creating an account
- uploading from the browser, plus a CLI ingest with key pinning
- checking that the server's view holds no plaintext
- a reload that stays unlocked from the device cache
- adding a second passkey, then unlocking with only that one
- recovering with the code after every passkey is lost
- `prfect open` through the tab: Allow, Deny, a missing item, and the pairing secret leaving the address bar

## Known gaps (it's a prototype)

- **Web E2E's trust problem.** The server serves the JS that receives the PRF output, so a malicious or compromised server could ship code that exfiltrates it. Mitigations: do decryption in a signed native app, use strict CSP and Trusted Types, or adopt code-transparency approaches (WEBCAT, Code Verify).
- **Uploads go through the server.** With an object store, the next step is presigned PUT/GET URLs, so ciphertext goes straight between the client and the bucket and the server handles only metadata and authorization.
- **No orphan sweep yet** for objects whose row is gone.
- **Pairing limits.**
  - The host and command the tab shows are what the CLI says about itself; they aren't verified. What *is* verified: the CLI holds one of your tokens, and it got the link's secret.
  - Messages go through the server by HTTP long-polling and live only in memory. WebRTC could later add a direct path for big transfers, but it wouldn't add security, because its handshake would also travel through the server.
  - "Allow all for 10 min" trusts the CLI for that window.
- **Server state is minimal.** Sessions and ceremonies live in memory (a restart signs everyone out). There's no rate limiting beyond a delay on failed recovery, no CSRF tokens beyond `SameSite=Strict`, and a stolen ingest token can still fill the vault with junk.
- **Next steps:**
  - a Swift ingest agent whose Secure Enclave key (`SecureEnclave.P256.KeyAgreement`) gets its own slot
  - per-object data keys, so items can be shared by wrapping a key to another account's public key
  - PRF salt rotation in the UI
