# prfect

**The passkey is the key.** This is a prototype of end-to-end encryption where users never manage a secret key. The WebAuthn **PRF extension** derives a key-encryption key from the passkey itself, so the key syncs wherever the passkey syncs (iCloud Keychain, Google Password Manager, 1Password). The server stores only public keys, wrapped keys and ciphertext.

```
passkey ──PRF(salt)──▶ 32 bytes ──HKDF──▶ KEK ─┐
recovery code ──────────────────HKDF──▶ KEK ─┼─AES-KW─▶ master key (AMK, random)
(next: Secure Enclave device key ─ECDH▶ KEK) ─┘              │ AES-GCM
                                                             ▼
ingest CLI / browser ──HPKE seal(account PUBLIC key)──▶ blob store ◀── account private key (P-256)
```

## Install the CLI

```sh
curl -fsSL https://prfect.cvp.sh/install | sh     # macOS (signed, notarized) and Linux
prfect upgrade                                    # later: update in place
```

The script finds the latest `prfect-v*` release, checks the archive against `SHA256SUMS`, checks its build provenance attestation when the GitHub CLI is installed and signed in, and, on macOS, checks the Developer ID signature (team QCUUU7QVF7) and notarization of both binaries, then installs to `~/.local/bin` (`PRFECT_INSTALL_DIR` to change it, `PRFECT_VERSION` to pin one). `prfect upgrade` runs the same checks in Go. Vault commands mention a newer release at most once a day, from a cached check that never blocks or fails a command; `PRFECT_NO_UPDATE_CHECK=1` turns it off. `prfect --help` lists everything; help and status lines are colored on a terminal, and plain when piped or with `NO_COLOR`.

## Run it

```sh
go run . serve                      # http://localhost:8787
```

Data lives outside the repo, in one folder per relying-party ID: `~/.prfect/localhost/prfect.db`, with sealed boxes in `prfect.blobs/` next to it. A server run with `--rp-id prfect.example.ts.net` gets `~/.prfect/prfect.example.ts.net/`, so experiments on different hosts don't mix. `--db` picks a path instead. SQLite holds only metadata and object keys. To use an object store instead:

```sh
# Cloudflare R2 (any S3-compatible store works: AWS S3, MinIO, ...)
S3_ENDPOINT=https://<account-id>.r2.cloudflarestorage.com AWS_REGION=auto \
AWS_ACCESS_KEY_ID=… AWS_SECRET_ACCESS_KEY=… \
go run . serve --blobs s3://my-bucket/prfect
```

**Deploy to Cloudflare** (prfect.cvp.sh): see [`DEPLOY.md`](docs/DEPLOY.md). The same binary runs in a Cloudflare Container, behind a Worker that gives it R2 through a binding.

For a walkthrough with diagrams of every layer, the standards involved, and what's next (rotation, sharing, post-quantum), open http://localhost:8787/how.html.

Open http://localhost:8787 in Safari 18+ or Chrome and create an account. Your passkey provider must support PRF. iCloud Keychain, Google Password Manager, 1Password and most recent FIDO2 keys do. WebAuthn treats `localhost` as a secure context, so no TLS is needed for local testing. To use a real domain, set `--rp-id example.com --origin https://example.com`.

**Make this machine a trusted device.** One time, from a terminal:

```sh
go run . login                 # add --touchid to require Touch ID for every use
```

The CLI talks to **https://prfect.cvp.sh** by default. For a local server, `export PRFECT_SERVER=http://localhost:8787` (or pass `--server`). Signed macOS builds come from GitHub Releases; see [`RELEASING.md`](docs/RELEASING.md).

- **Where the device key lives.** On a Mac, `login` creates the device key in the **Secure Enclave**: a P-256 signing key that can't be exported. `se.swift` is embedded in the binary and compiled with `swiftc` the first time it's needed. Elsewhere, the key is an ECDSA P-384 key in a 0600 software key file, and the UI warns about it. [`DEVICE-KEYS.md`](docs/DEVICE-KEYS.md) has the plan for doing better: a required passphrase, and TPM-held keys on Linux.
- **What you see.** The CLI prints the key's fingerprint and opens the vault, which shows a full-screen warning listing:
  - that fingerprint, to compare with your terminal
  - the computer, OS and user the device reports
  - where its key lives
  - the IP address the server saw, and whether it matches your browser's network
- **Approving takes a fresh passkey Touch ID.** That unlock gives the tab a device-check key derived from the master key, and the tab uses it to MAC the device record. The server stores the MAC but can't make one, so it can't add a device of its own: every tab checks the MAC before talking to a device.
- **After that, the device signs in by itself** (a challenge-response with its key, giving a 30-minute token). There's nothing to copy around. Remove a device under **Trusted devices** to revoke it.

**Upload.** The uploading side only ever has the account **public** key. It can seal files and folders, but it can't open anything, including what it uploaded itself:

```sh
go run . upload file… folder/…                          # as this trusted device; --title "…" for one path
go run . upload --token prf_… --pin <fp> --pq-pin <fp> file… # or with an upload-only token, for scripts and servers
```

Everything is sealed post-quantum (X-Wing), to a key the account makes at its first passkey unlock; a token's first upload needs `--pq-pin <fingerprint>`, which the vault shows ([POST-QUANTUM.md](docs/POST-QUANTUM.md)). A trusted device pins the account key when it's approved: the key the approving tab MACs with a secret from the link's `#fragment`, which the server never sees, so a server that lies at enrollment gets `REFUSING`. Token-based ingest pins it on first use (`~/Library/Application Support/prfect/pins.json`), or from `--pin`. Either way, it refuses to seal if the server returns a different key, unless it follows a rotation your vault signed ([ROTATION.md](docs/ROTATION.md)). That is what stops a malicious server from quietly swapping in its own key. New tokens expire in a year unless you choose "never".

**Decrypt from the command line, without the key.** `prfect download` borrows your unlocked browser tab instead of holding the private key:

```sh
go run . download 42 43        # writes the files to --dir (default .)
```

- **How it connects.** Unlocked prfect tabs listen for trusted devices. If none is open, the CLI opens one, and you unlock it with your passkey.
- **Handshake.** The CLI signs fresh ephemeral keys with its device key. The tab checks that signature and the device's MAC, then answers with a key exchange that only the holder of both account private keys can complete. It's hybrid, P-256 ECDH plus X-Wing (ML-KEM-768), so it holds as long as either does (see [POST-QUANTUM.md](docs/POST-QUANTUM.md)). Neither the relay nor anyone else can impersonate either end, and everything after the handshake is end-to-end encrypted.
- **Approval.** For each file, the tab decrypts the box locally and asks in a modal: **Deny**, **Allow once**, or **Allow & auto-approve for 15 min**. Auto-approving means later `prfect download` runs, including new ones, go through without a prompt until the window ends.
- **What the CLI gets.** On Allow, the tab hands the CLI only that box's HPKE shared secret, and the server lets the pairing download that box once. The CLI runs the rest of the HPKE key schedule itself (`hpkeKeyNonce` in `pair.go`). The secret opens no other box, the private key never leaves the tab, and the plaintext never crosses the server.

**Share an item, or keep a team vault.** **Share** on an item gives another prfect account that one item, read-only: your tab seals the item's HPKE secret to their account key. That's the secret `prfect download` already uses, so nothing is re-encrypted, and it opens that box and no other. A **team** has its own key pair, sealed to each member's account key by an admin's tab. Its items, credentials and credential sets included, are sealed to the team key, so every member's tab can open them. Removing someone rotates the team key, with a statement MAC'd by the old key's hand-off secret, which the server never sees. Whose key is whose is pinned in your synced settings: you compare fingerprints the first time you seal to someone, and a team key only changes through a rotation that checks out. See [SHARING.md](docs/SHARING.md).

**Use an API key without handing it over (prototype).** `prfect run` gives a command a credential from the vault as a placeholder. A proxy on 127.0.0.1 swaps in the real secret, but only on HTTPS requests to the hosts the credential names. Make one with **+ New credential**. See [RUN.md](docs/RUN.md).

```sh
prfect run --cred 12 -- gh api user
prfect run --cred 14 --docker -- docker run --rm my-image   # 14: a credential set
```

**Lend credentials to a whole Rex session (prototype).** In a [Rex](https://www.superlogical.com/rex) pane, `eval "$(prfect rex up)"` opens a prfect pane running a broker for the session. Agents get placeholders. The first request that needs a secret is held, the pane shows **blocked** in Rex, and your tab asks: deny, 15 min, 1 hour, or this session. Agents can ask ahead with `prfect want github --why "…"`. See [REX.md](docs/REX.md). `prfect audit` lists the credentials an agent running as you could still read on this machine, with the command to move each one. For GitHub, `prfect add github --from-gh` moves your gh login into the vault, leaving gh a placeholder of the same shape: agents get it a repository at a time, and work is still yours. To upgrade a personal login to [automatic token rotation](docs/OAUTH.md#github-through-gh), run `prfect relogin github --expiring`. `prfect github-app create` makes a private GitHub App in one click and seals its key into the vault: each lease then gets a token for one repository, which the tab signs for without the key ever leaving it. You can also approve from the prfect pane: a keypress plus Touch ID, signed by a Secure Enclave key the tab checks, so an agent typing into the pane can't approve anything. Strict mode refuses requests that carry tokens prfect didn't lend, such as gh's keychain login.

Credentials work until the command exits, or for `--for` (`6h`, `2d`); with no command they serve for 1 hour. `prfect runs` lists the runs on a machine, and `prfect runs stop` ends them. They also show under each trusted device in the vault, with a **Stop** button. **+ Credential set** groups several so they're approved in one dialog.

The protocol is documented at the top of `pair.go`. Enrollment and device sign-in are in `devices.go` and `login.go`, and the relay is `relay.go`.

## Docs

Design notes and runbooks live in [`docs/`](docs/):

- [DEPLOY.md](docs/DEPLOY.md): running it on Cloudflare (Container, Worker, R2)
- [RELEASING.md](docs/RELEASING.md): signed, notarized CLI releases
- [RUN.md](docs/RUN.md): `prfect run`, the credential proxy
- [REX.md](docs/REX.md): `prfect rex`, lending credentials to a Rex session, one approval at a time
- [Cloudflare through Wrangler](docs/OAUTH.md#cloudflare-through-wrangler) covers transferring a login and using Wrangler without a proxy certificate.
- [OAUTH.md](docs/OAUTH.md): `prfect add oauth`, signing in once to an MCP server (or any OAuth 2.1 service) and lending short-lived tokens
- [DATABASES.md](docs/DATABASES.md): the in-browser SQLite editor, and the sync design
- [POST-QUANTUM.md](docs/POST-QUANTUM.md): the NSA's December 2026 advisory, post-quantum by default (X-Wing), what's still on P-256, and what's planned
- [SHARING.md](docs/SHARING.md): sharing one item with another account, team vaults, how team keys rotate, and pinning other people's keys
- [SANDBOXES.md](docs/SANDBOXES.md): `prfect broker` and `prfect connect`, lending credentials to remote Linux sandboxes that only hold placeholders, and the keyholder planned for unattended use
- [TAILSCALE.md](docs/TAILSCALE.md): a design note: tailnet identity for sign-in and uploads, approval windows, a custodian agent, and the line Tailscale mustn't cross
- [ROTATION.md](docs/ROTATION.md): what rotates and when (PRF salt, account key, re-sealing, tokens, synced settings), how pinned devices follow a new key, the enrollment pin, and why the master key isn't rotated (with every place it could leak)
- [DEVICE-CACHE.md](docs/DEVICE-CACHE.md): the browser's key cache, sealed under a key split between the browser and the server, and why "non-extractable" keys aren't safe on disk
- [DEVICE-KEYS.md](docs/DEVICE-KEYS.md): protecting device keys off the Secure Enclave (not built)
- [SSH.md](docs/SSH.md): Secure Enclave SSH keys (not built)

## Design

| Piece | What it is | Where it lives |
|---|---|---|
| **AMK** (account master key) | random AES-256 | wrapped once per unlock method ("key slots", like LUKS) |
| **Passkey slot** | AMK wrapped with AES-KW under `HKDF(PRF(passkey, salt))` | `credentials.slot` |
| **Recovery slot** | AMK wrapped under `HKDF(code, "…/amk-wrap/recovery")` | `users.recovery_slot` |
| **Recovery auth** | `sha256(HKDF(code, "…/recovery-auth"))` lets the server check the code without learning the KEK | `users.recovery_auth` |
| **Account keypair** | P-256 ECDH. P-256 rather than X25519 because it's the Secure Enclave's curve. | `account_keys`, the keyring: public key, and private key AES-GCM under the AMK. `users.account_pub` mirrors the default one. |
| **Sealed box** | `suite (0x02) ‖ HPKE.Seal(accountPub, info="prfect/v2/box", meta ‖ content)`, RFC 9180 base mode, DHKEM(P-256, HKDF-SHA256) / HKDF-SHA256 / AES-256-GCM; filename and type are inside the ciphertext | `BlobStore` object at a random key; `blobs` row holds key + size |
| **Share envelope** | an item's (and its label's) HPKE shared secret, sealed to the recipient's account key: opens that one box | `shares`, one row per item and recipient |
| **Team keyring** | X-Wing key pairs (P-256 before Dec 2026, moved over automatically); each private key, with a hand-off secret, reaches each member in an envelope sealed to their account key | `team_keys` (public keys, rotation MACs), `team_envelopes` |
| **Post-quantum box** (every new item) | `suite (0x03) ‖ HPKE.Seal(x-wingPub, info="prfect/v3/box", …)`, X-Wing (ML-KEM-768 + X25519, KEM 0x647a) / HKDF-SHA256 / AES-256-GCM; about 1.05 KB bigger. Its private key is the 32-byte X-Wing seed, AES-GCM under the AMK | the same; the key is a second `account_keys` row |

- **Signing in and unlocking are one ceremony.** The same `navigator.credentials.get()` authenticates to the server and evaluates the PRF. The PRF *results* are stripped before the response is posted (`webauthn.js`).
- **Recovery, in order of preference.**
  - First, passkeys with two *independent* providers. The UI names each passkey's provider from its AAGUID (`web/providers.js`) and nudges you until you have, say, Apple Passwords *and* 1Password or a security key. Registration excludes existing passkeys, so your current provider declines to make a second one.
  - Then, the recovery code, as a last resort. The dialog says where to keep it: a secure note in a *different* password manager, or printed. It also offers it as a downloadable `.txt` with instructions.
- **Adding a passkey** wraps the same AMK under the new passkey's PRF. No data is re-encrypted. Removing one deletes only its slot. The server refuses to remove the last unlock method. Where supported, it also calls `PublicKeyCredential.signalUnknownCredential`, so the passkey disappears from the user's password manager too.
- **Device cache.** After unlock, the account private keys (the whole keyring) and the device-check key are kept in IndexedDB, so a reload stays unlocked without another Touch ID. They're stored **sealed**, never as `CryptoKey`s: Chrome writes a "non-extractable" key to the profile on disk as its plain bytes. Each key's bytes are AES-GCM-sealed under `HKDF(half ‖ share)`. `half` stays in the browser; `share` is the server's, kept for that one browser session and handed only to its cookie (`cacheshare.go`). A copy of the profile is useless without a live session, and the server is useless without the profile. Lock, sign-out, a week without a reload, or **Forget cached keys everywhere** deletes the share. On reload the keys are imported non-extractable, in memory only. If the server's default key isn't in the cache, it was rotated elsewhere, and the tab asks to unlock again. The AMK stays in memory only, so after a reload, adding a passkey or rotating recovery asks for one more Touch ID. See [DEVICE-CACHE.md](docs/DEVICE-CACHE.md).
- **PRF at registration.** Some platforms return PRF results from `create()` and others only report `enabled`. When there are no results, the client runs one immediate `get()` pinned to the new credential.
- **HPKE on both sides.** Go uses the standard library's `crypto/hpke`. The browser uses [hpke-js](https://github.com/dajiaji/hpke-js), vendored unminified at `web/vendor/hpke.js` (rebuild it with `hpke-build/`). hpke-js does the work with WebCrypto and gets the key pair, so it uses the cached private key only for ECDH `deriveBits`, and that key stays non-extractable. Both implementations are tested against the RFC 9180 test vector for this ciphersuite (`testdata/`), and for suite 3 against the draft-ietf-hpke-pq X-Wing vector and a frozen prfect box. X-Wing comes from `@hpke/hybridkem-x-wing` (ML-KEM in JavaScript, since WebCrypto has none yet).
- **Blob storage.** `BlobStore` is a small interface (`Put`/`Get`/`Delete`) with directory and S3-compatible implementations. Uploads stream through the server into the store, and they need a `Content-Length`. Object keys are random, so listing the bucket shows nothing about who owns what. A leaked bucket exposes only ciphertext, sizes and timestamps. Delete removes the row before the object, so a failure leaves an orphaned ciphertext object, never a dangling row.
- **Swappable box suites.** The first byte of a box names its suite (`boxSuites` in `seal.go`, `SUITES` in `crypto.js`, kept identical by a test). Each account has a default suite (`users.account_suite`) and a keyring with at most one active key per suite (`account_keys`). A box names its suite but not its key: the tab tries that suite's keys, newest first. The server refuses a box unless the account has an active key for its suite, and the ingest CLI refuses suites it doesn't know. That made post-quantum a new suite rather than a new format: suite 3 (X-Wing) is what every new item is sealed with, while the P-256 default key stays the account's identity. Saves and renames keep an item's suite. See [POST-QUANTUM.md](docs/POST-QUANTUM.md), including how the CLI authenticates that key and why its seed can't be a non-extractable key.
- **Items are files or folders, each with a title.**
  - A folder is sealed as **one** item: a gzipped tar (`folder.go`, `web/tar.js`). The server then learns a single size, not how many files the folder has or how big each one is.
  - `prfect download` extracts a folder into a new directory and refuses paths that would escape it. Extraction stops past 2 GB, so a tiny "gzip bomb" sealed by a token holder can't fill the disk.
  - Single files aren't compressed, since they usually already are. Compressing before encrypting is safe here: the CRIME/BREACH attacks need repeated sealing of data an attacker can influence.
  - Each item's **title** is its own small sealed box (`blobs.label`). The vault lists titles as soon as you unlock, and renaming replaces only that box. Anyone with the public key can set a title at upload (`upload -title`), but only the vault holder can read one.
  - Limit: the server could swap labels between items (cosmetic, not a leak). Binding a label to its item is future work.
- **Databases.** A SQLite file in the vault opens in an in-browser editor running SQLite's official WebAssembly build, in memory only. You get a table grid and a SQL console. **Save** re-seals the whole file as a new version, and `If-Match` stops two tabs from silently overwriting each other. See [DATABASES.md](docs/DATABASES.md) for this (Stage 1) and the encrypted sync design (Stages 2–3).
- **Versioned everything.** HKDF info strings (`prfect/v1/…`), the PRF salt and the box format all carry `v1`, so they can be rotated. The PRF salt is on v2: a passkey still on v1 evaluates both salts (`first` new, `second` old) in one ceremony and re-wraps its slot. **Rotate now** (and a yearly automatic rotation) replaces the account key, devices and tokens follow it, and **Re-seal** moves old items to it: see [ROTATION.md](docs/ROTATION.md).

## Files

- `cacheshare.go`: the server's half of the key that seals each browser's device cache ([docs/DEVICE-CACHE.md](docs/DEVICE-CACHE.md)).
- `teams.go`: team vaults, shared items, and `BlobAccess`, the one check of who may read or write an item ([docs/SHARING.md](docs/SHARING.md)).
- `server.go`: HTTP API and WebAuthn ceremonies (go-webauthn). `store.go`: SQLite metadata (modernc, pure Go). `blobstore.go`: directory and S3 (minio-go) blob stores. `seal.go`: the sealed-box format.
- `web/crypto.js`: all key handling (WebCrypto, plus hpke-js for the box format). `web/webauthn.js`: ceremonies plus PRF. `web/app.js`: UI. `web/how.html`: the How it works page.
- `cli.go`: the commands and their help (cobra, styled by fang); `ui.go`: terminal colors, dropped when output isn't a terminal or `NO_COLOR` is set. `main.go`: `serve`, `upload`, `selftest`. `update.go` + `install.sh`: the release check, `prfect upgrade`, and the installer served at `/install`. `folder.go` + `web/tar.js`: folders as .tar.gz, and item labels. `web/db.js`: the database editor's SQLite layer (`web/vendor/sqlite`, rebuilt with `sqlite-build/`).
- Trusted devices:
  - `login.go`: the CLI side (key storage, enrollment, device sign-in).
  - `se.swift`: the Secure Enclave helper.
  - `devices.go`: the server side.
- Pairing:
  - `pair.go`: the CLI side of pairing and remote open.
  - `run.go`: `prfect run`, the credential proxy and the per-run CA ([docs/RUN.md](docs/RUN.md)). `runs.go`: `prfect runs`, and the reports the tab lists. `runreg.go`: the server's in-memory registry of runs, for the tab's Stop.
  - `relay.go`: the server's relay.
  - `web/pair.js`: the tab side.
- Hosting: `security.go` (the CSP and other headers; client IP behind a proxy), `backup.go` (the database copy kept in the blob store), `Dockerfile`, and `cloud/` (the Worker, the Durable Object that owns the container, and `cloudflare.config.ts`). Notes in [docs/DEPLOY.md](docs/DEPLOY.md).
- [`docs/SSH.md`](docs/SSH.md): design notes (not built) for Secure Enclave SSH keys: SSH-signed uploads, keys vouching for account keys, an ssh-agent that can decrypt, scp through a relay, an SSH CA.
- [`docs/DEVICE-KEYS.md`](docs/DEVICE-KEYS.md): design notes (not built) for protecting device keys off the Secure Enclave: a required passphrase, TPM-held keys, and what each stops.
- [`docs/POST-QUANTUM.md`](docs/POST-QUANTUM.md): what is exposed to quantum attacks, the upgrade seams, and the checklist for a hybrid ML-KEM suite.

## Tests

```sh
go test ./...   # RFC 9180 vector (Go + hpke-js), Go ⇄ web/crypto.js interop, slot roundtrips, pairing
                # channel Go ⇄ web/pair.js (device MACs, signatures, handshake), remote open's key schedule,
                # device enrollment and sign-in, the relay's access rules,
                # both blob stores (S3 against an in-process gofakes3), HTTP upload/download/delete on S3,
                # the keyring (migration, adding keys, upload rules, opening with a retired key in Go and crypto.js),
                # post-quantum suite 3 (X-Wing vector + frozen box in Go and hpke-js, interop, key format, upload key pinning)
                # teams and shares: the API's access rules, share and team-key envelopes in crypto.js,
                # opening a box by its secret (Go ⇄ browser), team rotation statements
go build -o /tmp/prfect . && node e2e.mjs /tmp/prfect   # E2E_SHOTS=dir also saves the pairing prompt;
                                                        # E2E_PORT / E2E_CHROME_PORT move it off :8799 / :9333
PRFECT_TOOLS_TEST=1 go test -run 'RealTools|InDocker' -v   # curl, python, node, gh and a container through prfect run's proxy (network)
```

`e2e.mjs` drives the real UI in headless Chrome with a PRF-capable **virtual authenticator** over CDP. It covers:

- creating an account
- uploading from the browser, plus a CLI ingest with key pinning
- checking that the server's view holds no plaintext
- a reload that stays unlocked from the device cache
- adding a second passkey, then unlocking with only that one
- recovering with the code after every passkey is lost
- `prfect login`:
  - the enrollment modal shows the terminal's fingerprint
  - a passkey approves the device
- `prfect download` through the tab:
  - Allow once, Deny, and a missing item
  - a second run reconnecting by itself
  - "trust for 15 min" skipping the prompt
- credentials:
  - the form rejects a URL where a host belongs
  - the approval dialog names the hosts
  - `prfect run` gives the command a placeholder, a proxy and a CA bundle, never the secret
  - a credential set approved in one dialog, the length picked there, and `--docker`'s env file
- post-quantum by default: the key made at setup, suite-3 uploads, database and download, an older P-256 item, and CLI uploads as a device and with a token
- remembering who to unlock as after signing out
- a second account: sharing an item after comparing fingerprints, a rename re-sharing by itself, a team vault with a team credential set used by `prfect run` (and a forged set reaching a personal credential denied), removing and re-adding a member (a forged rotation refused, the real one followed), unsharing

## Known gaps (it's a prototype)

- **Web E2E's trust problem.** The server serves the JS that receives the PRF output, so a malicious or compromised server could ship code that exfiltrates it. Mitigations: do decryption in a signed native app, use strict CSP and Trusted Types, or adopt code-transparency approaches (WEBCAT, Code Verify).
- **Uploads go through the server.** With an object store, the next step is presigned PUT/GET URLs, so ciphertext goes straight between the client and the bucket and the server handles only metadata and authorization.
- **No orphan sweep yet** for objects whose row is gone.
- **Device trust is self-reported.** The tab shows where a device says its key lives. An unsigned CLI can't *prove* its key is in the Secure Enclave: Apple's attestation (App Attest) needs a signed app with an entitlement. What *is* proven:
  - you approved this exact key with a passkey (the fingerprint and the MAC)
  - every connection is signed by that key
- **"Trust for 15 min" is per browser.** It's stored in this browser's localStorage, so it applies only here.
- **The pairing relay is long-polling.** Messages go through the server and live only in memory. WebRTC could later add a direct path for big transfers, but it wouldn't add security, because its handshake would also travel through the server.
- **Server state is minimal.** Sessions persist in SQLite, but ceremonies, pending enrollments, device tokens and pairings live in memory, so a restart only interrupts what's in flight. There's no rate limiting beyond a delay on failed recovery, no CSRF tokens beyond `SameSite=Strict`, and a stolen ingest token can still fill the vault with junk.
- **Next steps:**
  - a Swift ingest agent whose Secure Enclave key (`SecureEnclave.P256.KeyAgreement`) gets its own slot
  - `prfect upload --team`, and re-sealing a team's older items after someone leaves (see [SHARING.md](docs/SHARING.md))
