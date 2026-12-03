# Post-quantum: where prfect stands and how to upgrade

**Status (Dec 2026): post-quantum is the default.** Every account gets a suite-3 key, X-Wing (ML-KEM-768 + X25519), at its first passkey unlock, and every new item, upload, run report and settings box is sealed with it. There is no per-item switch. The P-256 key stays as the account's *identity*: the key `/api/pubkey` names first. Trusted devices and tokens pin both keys, and follow a rotation of either with the same HMAC statements, and the pairing handshake is hybrid: it proves the tab holds both private keys, and its channel stays private as long as either P-256 or ML-KEM-768 holds. Items sealed with P-256 before stay suite 2 until something re-seals them. This doc covers why it changed, what is still exposed, what's built, and what's next.

## Why it changed: the NSA advisory (2 Dec 2026)

Until November, the risk to suite 2 was "harvest now, decrypt later" by a quantum computer a decade or more away. On 2 December 2026 the NSA published an advisory urging an *immediate* move to post-quantum cryptography, citing "recent discoveries" that "frontier AI companies" disclosed to the U.S. government. [Filippo Valsorda's reading](https://words.filippo.io/nsa-advisory/):

1. **256-bit elliptic curves (P-256, and Curve25519: X25519 and Ed25519) are likely broken or much weaker than thought,** probably by a classical attack, since no quantum progress is mentioned. The advisory's inventory list flags every curve except P-384 and P-521, and EdDSA.
2. **RSA and P-384 may do as a stopgap**, mainly for signatures, where ML-DSA isn't available yet.
3. **ML-KEM and ML-DSA are fine**, and the NSA now explicitly accepts hybrids such as X25519MLKEM768 (RFC 10024).
4. **The attack is "not immediate and widespread"**: read it as expensive, one key at a time, for now.

For prfect that changes the threat in three ways:

- **No quantum computer needed.** Anyone who holds a copy of a suite-2 box and the account's public key may be able to open it, now or soon: the operator, someone who breaches the server or R2, or a leaked backup. The public key isn't secret: `/api/pubkey` and the `/api/users/{name}` directory serve it.
- **One key opens everything.** An account's P-256 key opens every suite-2 box it has. An expensive per-key attack still pays off against a vault.
- **Authentication matters now, not later.** See "Still on P-256" below.

**What stays safe:** everything symmetric (the PRF secret, master key, slots, recovery code, and the HMAC rotation and enrollment statements), and every suite-3 box, copied or not. If X25519 is weak too, a suite-3 box rests on ML-KEM-768 alone, which the advisory and the lattice literature both still trust. A forged passkey signature could sign in, but signing in gets only ciphertext the server already holds.

## Still on P-256

| What | Why it matters | Plan |
|---|---|---|
| Items sealed before the switch | Openable by whoever holds a copy | Not planned while prfect has one user: upload them again, then delete the old ones. A copy taken earlier stays exposed either way. |
| Secure Enclave device keys (ECDSA P-256) | A forged signature can sign in as the device and ask for decryption; the per-item Allow still stands, except inside a 15-minute auto-approve window | The Secure Enclave only offers P-256: add a second factor the server can't forge. Software key files are P-384 already (see "Signatures" below). |
| The identity key itself | The account's default key, pinned next to the suite-3 one; one half of the pairing handshake | Make suite 3 the identity |

## Signatures

The advisory names P-384 as a stopgap for signatures until ML-DSA is available, so prfect uses it wherever it picks the curve:

- **Software device keys** (`--keystore file`, and anywhere without a Secure Enclave) are ECDSA P-384 with SHA-384. The server tells the curve from the key's length (65 bytes for P-256, 97 for P-384) and checks a raw r‖s signature of the matching size (`verifyDeviceSig` in `devices.go`). The tab does the same when it checks a device's signature during pairing (`verifyCliKey` in `pair.js`).
- **Secure Enclave keys stay P-256,** the only curve it offers, and keep working unchanged.
- **`prfect run`'s CA** and the leaf certificates it issues are P-384, signed with ECDSA-SHA384.

An existing key file stays P-256 until you run `prfect login` again, which makes a P-384 key.

## What a quantum computer would break

The attack is "harvest now, decrypt later": someone records ciphertext today and breaks it once a large quantum computer exists. Shor's algorithm breaks elliptic-curve Diffie-Hellman and signatures. Grover's algorithm only halves symmetric key strength, so 256-bit keys stay safe.

| Layer | Primitive | Exposed? |
|---|---|---|
| Passkey PRF → KEK | HMAC-SHA-256, HKDF | No: symmetric |
| Key slots (AMK wrapping) | AES-256-KW | No |
| Account private keys at rest | AES-256-GCM under the AMK | No |
| Recovery code | 160-bit secret → HKDF | No: brute force stays infeasible even with Grover |
| **Sealed boxes, suite 2 (items from before Dec 2026)** | **HPKE DHKEM(P-256)** | **Yes.** A recorded box plus the public account key is enough, and after the NSA advisory perhaps without a quantum computer. |
| Sealed boxes, suite 3 (the default) | HPKE X-Wing (ML-KEM-768 + X25519) | No: ML-KEM-768 would have to fall too |
| Passkey sign-in | ECDSA P-256 (the authenticator picks) | Only for authentication. A future forgery could sign in, but sign-in alone opens no data. |
| Transport | TLS | The browser's choice. Chrome, Safari and Firefox already use hybrid ML-KEM by default. |

So the job for data at rest was narrow: **replace the key exchange in the sealed box.** Nothing else in the key hierarchy needed to change. The pairing channel was next ("Pairing" below); device signatures are the rest of the work ("Still on P-256" above).

## The seams it's built on

1. **The box's first byte names a suite.** It covers the whole HPKE ciphersuite plus the `info` string. Readers dispatch on it, and old suites stay readable forever.
   - Go: `boxSuites` in `seal.go`. Suite 1 is the legacy hand-rolled box, read-only in the browser. Suite 2 is P-256, suite 3 X-Wing.
   - Browser: `SUITES` in `web/crypto.js`.
   - `TestSuitesMatchBrowser` fails if the two registries differ in their KEM, KDF and AEAD ids, `info`, key length or encapsulation length. It also checks that each Go suite seals and opens, and that its declared lengths match what the KEM actually produces.
2. **Each account has a default suite** in `users.account_suite` (still 2). That is its identity key; writers seal with suite 3 (`pqSuite` in `seal.go`, `sealSuite()` in `app.js`) whenever the account has a key for it. The API returns it as `account.suite` from `/api/me`, login and recovery, and as `suite` from `/api/pubkey`.
3. **Each account has a keyring** (`account_keys`): at most one active key per suite, plus retired keys kept to open old boxes. `account.keys` lists every key; `/api/pubkey`'s `keys` lists the active ones. `POST /api/account/keys` adds one. Boxes carry no key id: a reader tries the box's suite's keys, active first, newest first (`openAny`, `openKeyring`).
4. **The server enforces the suite.** A box, and an item's title box, must start with a suite the account has an active key for, and be at least that suite's minimum size. A label must have its item's suite, and a save (`PUT`) or rename (`PATCH`) must keep the item's suite, read from the stored object's first byte (`itemSuite` in `server.go`).
5. **The ingest CLI checks the suite.** If `/api/pubkey` names a suite the binary doesn't know, it stops and says to update prfect. It never falls back to a weaker suite.
6. **The private-key encoding depends on the suite,** with a versioned AAD per suite.

## Suite 3: what's built

**Suite.** `boxSuites[3]` / `SUITES[3]`: `hpke.MLKEM768X25519()` / hpke-js `XWing` (KEM `0x647a`), HKDF-SHA256, AES-256-GCM, info `prfect/v3/box`. Public key 1216 bytes (ML-KEM's 1184-byte encapsulation key, then X25519's 32), encapsulation 1120 bytes (ML-KEM's 1088-byte ciphertext, then an X25519 point). A box is 1055 bytes bigger than in suite 2.

**Libraries and drafts.**
- Go 1.27 `crypto/hpke` implements X-Wing as **draft-ietf-hpke-pq** registers it (the draft was at -05 when this shipped; Go doesn't name a revision).
- hpke-js `@hpke/hybridkem-x-wing` **0.7.1** (with `mlkem` 2.7.2, `@hpke/common` 1.13.0, `@hpke/core` 1.10.1) implements **draft-connolly-cfrg-xwing-kem-06**. All four are pinned exactly (`hpke-build/package.json`, `pnpm-lock.yaml`) and carry npm SLSA provenance from `dajiaji/hpke-js` and `dajiaji/crystals-kyber-js`.
- They agree on everything a box depends on: how a seed expands to the key pair, the combiner (`SHA3-256(ss_M ‖ ss_X ‖ ct_X ‖ pk_X ‖ "\.//^\")`), and the shared secret. `testdata/xwing-hpke-pq.json` is the draft-ietf-hpke-pq vector, copied from Go's own testdata; `TestXWingVectorGo` checks it end to end and `TestXWingVectorJS` checks hpke-js's public key and shared secret against it.
- They differ only in `DeriveKeyPair(ikm)`: hpke-js uses `SHAKE256(ikm)` (the X-Wing draft), Go HPKE's labeled derive (the HPKE draft). prfect never derives keys from IKM: a key is 32 random bytes. `TestXWingVectorJS` logs the difference, so an update that closes it shows up.
- `testdata/xwing-prfect-box.json` is one prfect suite-3 box sealed by Go, frozen. Go and hpke-js must keep opening it (`TestXWingFixture`), so a library update that changed the combiner or the key schedule fails a test instead of stranding stored boxes. A real change would be suite 4.

**Private key.** The 32-byte X-Wing seed, `iv ‖ AES-GCM(AMK, seed, AAD "prfect/v3/account-priv")`: `newAccountKey(amk, 3)` and `openAccount(amk, wrapped, 3, pub)` in `crypto.js`. `openKeyring` passes the listed public key, and opening refuses a seed that doesn't expand to it, so the server can't pair a genuine wrapped seed with a public key of its own. The server never holds a private key, so Go has no production equivalent; `wrapXWingSeed`/`unwrapXWingSeed` in `pq_test.go` mirror the format and `TestInteropXWing` checks both sides agree.

**Getting the key.** `ensurePQ` in `app.js` runs at every passkey unlock (`adopt`): with the master key in memory, it runs `newAccountKey(amk, 3)`, posts `{suite: 3, pub, wrappedPriv, makeDefault: false}` to `/api/account/keys`, adds the key to the ring, updates the device cache, and re-seals the synced settings to it. A new account gets it right after setup; an existing one at its next passkey unlock. A tab unlocked from the device cache can't make it (no master key), so the *Post-quantum boxes* card offers **Make the post-quantum key**, which asks for the passkey. A tab whose cache predates a suite-3 key the server lists asks to be unlocked again.

**Sealing.** Uploads, new databases, credentials, credential sets and the settings box are sealed with suite 3 (`sealSuite()`); there is no switch. Until the account has its key, the tab refuses to seal, as the CLI does, rather than fall back to P-256. Saving a database, editing a set and renaming keep the item's suite (`b.suite`, read from the box when it's opened), so an older item stays suite 2 until it's re-sealed. Labels are sealed with their item's suite. The server enforces both. The list marks suite-3 items **PQ** (from the label's first byte), and the item details name the suite. Team items are sealed with their team's key, which is X-Wing too (below).

**CLI.** `prfect upload` always seals to the account's suite-3 key (`--pq` is accepted and ignored). It must not trust `/api/pubkey` for that key, and P-256 ECDH keys can't sign, so the identity key can't vouch for it in a statement the CLI checks offline. So (`pq.go`):
- **A trusted device** pins it at enrollment: the approving tab MACs the suite-3 key along with the identity key, with the secret in the link's `#fragment` (`enrollPinStatement`). The pin is in `devices.json` (`pqPub`). A device enrolled before its account had the key can't pair any more (below), so it has to enroll again: `prfect login --force`. If the server's listing ever differs from the pin, the CLI asks the tab over the pairing channel, `{type: "pqkey"}`, answered with `{type: "pqkey", suite: 3, pub}` from the tab's keyring, and refuses if the tab and the server disagree.
- **Token ingest** has no channel to the tab, so a token's first upload needs `--pq-pin <fingerprint>`. The vault shows it on the card and puts it in a new token's command line. It's pinned after that (`pins.json`, `<server>#<user>#3`). There is no trust on first use for this key.
- With no suite-3 key, it refuses: unlock the vault with the passkey once, which makes it. It never falls back to P-256.
- **Run reports** (`runs.go`) are sealed to the device's pinned suite-3 key when it has one.

**Pairing** (`pair.go`, protocol v3, and `web/pair.js`). The handshake carries each box's HPKE secret to `prfect download` and `prfect run`, plus rotation hand-off keys, through a relay the server could record. It used to be P-256 ECDH alone: ephemeral-ephemeral for secrecy, and the account key's static ECDH to prove the tab. Now each half has an X-Wing partner, using HPKE's exporter (RFC 9180 section 5.3) so both sides reuse the same audited KEM code as the boxes:
- The CLI makes an ephemeral X-Wing key `e` next to its P-256 one, encapsulates to the account's pinned suite-3 key `Q`, and signs both public keys and the encapsulation with its device key.
- The tab encapsulates to `e` and decapsulates to `Q`'s secret. Both secrets go into the HKDF input with the two ECDH outputs, and every public value and encapsulation goes into the transcript hash.
- The hello's MAC therefore proves the tab holds **both** account private keys. Someone who has recovered the P-256 key still can't pose as the tab, and a recorded channel stays shut as long as ML-KEM-768 holds.

There's no P-256-only fallback. The relay refuses an offer without the post-quantum half (an old CLI), the tab refuses one too, and the CLI refuses a tab that answers without it. A tab that doesn't hold the suite-3 key the device pinned declines and says why. `TestPairInteropWithBrowser` runs the real `Pairing.connect` against Go, `TestPairNeedsBothAccountKeys` checks a tab with only one of the two keys fails, and the e2e pairs for real.

**Downloads.** `prfect download` and `prfect run` work for suite-3 items unchanged: `boxSecret` hands the CLI X-Wing's shared secret (the KEM output, not an exported key), and `hpkeKeyNonce` runs the RFC 9180 key schedule with the box's KEM id. `TestXWingFixture` and `TestInteropXWing` check a secret from hpke-js opens the box in Go, and the e2e downloads suite-3 items through the tab.

## The compromises

- **The X-Wing key can't be non-extractable.** WebCrypto has no ML-KEM yet (it's proposed in the WICG "Modern Algorithms in WebCrypto" spec, not shipped everywhere we need). While the vault is unlocked, hpke-js holds the 32-byte seed in page memory. The device cache wraps each seed under a non-extractable AES-GCM key generated for the cache record, with the public key as AAD, and unwraps it on restore (`toCache`/`fromCache` in `crypto.js`). That keeps the seed's bytes out of IndexedDB, but script running on the page can still unwrap it, which it can't do with the P-256 key. The P-256 key keeps its protection, and the hybrid limits the damage: the seed matters only to someone who also has the ciphertext.
- **The curve is X25519, not P-256.** Go has `MLKEM768P256`, but hpke-js has no P-256 hybrid, and writing our own combiner in JavaScript is a bad idea. A future Secure Enclave ingest agent would need X-Wing on the Mac side; Apple's CryptoKit added ML-KEM and X-Wing in 2025, but check Secure Enclave support before relying on it.
- **Size.** A box and its label each grow by about 1.05 KB. The public key goes from 65 to 1216 bytes. Per-reader sharing envelopes would go from about 115 B to about 1.2 KB each.
- **Draft codepoints.** If the final RFCs change the combiner or the KEM id, that becomes suite 4. The suite byte, and the frozen box test, are what make that safe.
- **Suites are fixed per item.** The server refuses a save that changes an item's suite, so re-sealing an old item post-quantum will need its own explicit request.

## Still planned

1. ~~A post-quantum pairing handshake~~: done, see "Pairing" above.
2. ~~Post-quantum team keys and share envelopes~~: done. Envelopes (shares, team keys) are sealed to the recipient's suite-3 key once they have one: the server's `SealKey`, and the fingerprint others pin for them. New teams get X-Wing keys; an admin's tab moves an older P-256 team by itself, with a P-256 → X-Wing rotation statement, and members' tabs re-seal its items to the new key (the one change of suite the server allows, and only for team items whose suite has no active key) ([SHARING.md](SHARING.md)).
3. **Suite 3 as the identity key** (`makeDefault: true`, `defaultSuite` = 3). Pairing already authenticates the tab with it, and rotations of it are followed.
4. ~~Ingest pins for rotation~~: done. **Rotate now** (and the yearly rotation) rotate the suite-3 key too, with an "old Q → new Q" statement per follower, the same HMAC as for the identity key ([ROTATION.md](ROTATION.md)). A device follows at sign-in (`followDevicePQ`), a token at upload (`pqKeyForToken`), and an old `--pq-pin` keeps working. Those statements are HMACs, so they are post-quantum safe and need no ML-DSA key.
5. **Signatures:** a second factor for Secure Enclave device keys that the server can't forge, and ML-DSA once it's available where we need it. (P-384 for software device keys and the run CA is done: "Signatures" above.)
6. **WebCrypto ML-KEM.** Once browsers ship it, hold the ML-KEM half as a non-extractable `CryptoKey` and drop the cache compromise.

## When to revisit

- The NSA, NIST or the AI labs publish details of the attack on 256-bit curves. That sets how urgent items 3 and 5 are, and whether X25519 in X-Wing still adds anything.
- Browsers ship ML-KEM in WebCrypto.
- The hybrid HPKE draft becomes an RFC with stable codepoints.
- Any result against ML-KEM-768 that is better than theoretical.
