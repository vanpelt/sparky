# Post-quantum: where prfect stands and how to upgrade

**Status (Nov 2026): opt-in available.** Box suite 3, X-Wing (ML-KEM-768 + X25519), can be chosen per item when it's made. The default stays suite 2 (P-256), because post-quantum costs a JavaScript ML-KEM implementation, a key that lives in page memory, and items about 1.1 KB bigger. This doc covers the actual risk, what is exposed, what's built, the compromises, and what's still planned.

## The risk, plainly

**Nothing in prfect can be broken by a quantum computer today, because no such computer exists.** Most expert estimates put one capable of breaking P-256 a decade or more away, with wide uncertainty. Until then the risk is zero. After that, an attacker needs all three of these:

1. **A copy of the sealed boxes, taken before they were sealed post-quantum.** Only someone with access to prfect's storage can get one: the operator, an attacker who breaches the server or R2, or a leaked backup. Watching network traffic doesn't help, because the browser, the Go CLI and Cloudflare negotiate hybrid post-quantum TLS (X25519MLKEM768) by default.
2. **A large quantum computer.** It runs Shor's algorithm on the account *public* key (which isn't secret) to get the private key, and then opens the copied P-256 boxes.
3. **Data that is still valuable by then.** That covers long-lived secrets: documents, recovery material, keys that are never rotated. Credentials rotated in the meantime are worth nothing.

What stays safe even then:
- Everything symmetric: the passkey PRF secret, the master key, the slots and the recovery code.
- Any box nobody copied.
- **Every suite-3 (post-quantum) item, copied or not.** Harvest-now-decrypt-later gets nothing from them: opening one takes breaking ML-KEM-768 *and* X25519.

A forged passkey signature could sign in, but signing in gets only ciphertext the server already holds.

**What that means in practice:** for most vaults this is a low, distant risk, and rotating credentials limits it further. Seal an item post-quantum if it must stay secret for decades. That matters more once sharing ships, since sharing adds other people's files to what an attacker could copy.

## What a quantum computer would break

The attack is "harvest now, decrypt later": someone records ciphertext today and breaks it once a large quantum computer exists. Shor's algorithm breaks elliptic-curve Diffie-Hellman and signatures. Grover's algorithm only halves symmetric key strength, so 256-bit keys stay safe.

| Layer | Primitive | Exposed? |
|---|---|---|
| Passkey PRF → KEK | HMAC-SHA-256, HKDF | No: symmetric |
| Key slots (AMK wrapping) | AES-256-KW | No |
| Account private keys at rest | AES-256-GCM under the AMK | No |
| Recovery code | 160-bit secret → HKDF | No: brute force stays infeasible even with Grover |
| **Sealed boxes, suite 2 (default)** | **HPKE DHKEM(P-256)** | **Yes.** A recorded box plus the public account key is enough. |
| Sealed boxes, suite 3 (opt-in) | HPKE X-Wing (ML-KEM-768 + X25519) | No: both halves would have to fall |
| Passkey sign-in | ECDSA P-256 | Only for authentication. A future forgery could sign in, but sign-in alone opens no data. |
| Transport | TLS | The browser's choice. Chrome, Safari and Firefox already use hybrid ML-KEM by default. |

So the job is narrow: **replace the key exchange in the sealed box.** Nothing else in the key hierarchy needs to change.

## The seams it's built on

1. **The box's first byte names a suite.** It covers the whole HPKE ciphersuite plus the `info` string. Readers dispatch on it, and old suites stay readable forever.
   - Go: `boxSuites` in `seal.go`. Suite 1 is the legacy hand-rolled box, read-only in the browser. Suite 2 is P-256, suite 3 X-Wing.
   - Browser: `SUITES` in `web/crypto.js`.
   - `TestSuitesMatchBrowser` fails if the two registries differ in their KEM, KDF and AEAD ids, `info`, key length or encapsulation length. It also checks that each Go suite seals and opens, and that its declared lengths match what the KEM actually produces.
2. **Each account has a default suite** in `users.account_suite` (still 2). The API returns it as `account.suite` from `/api/me`, login and recovery, and as `suite` from `/api/pubkey`.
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

**Getting the key.** The *Post-quantum boxes* card has **Enable post-quantum boxes**, and ticking a *Post-quantum (X-Wing)* box the first time does the same. It needs the master key (one more Touch ID after a reload), runs `newAccountKey(amk, 3)`, posts `{suite: 3, pub, wrappedPriv, makeDefault: false}` to `/api/account/keys`, adds the key to the ring and updates the device cache. Nothing else about the account changes. A tab whose cache predates a suite-3 key the server lists asks to be unlocked again.

**Choosing per item.** Uploads (a checkbox under the drop zone, for that upload), new databases, new credentials and new credential sets each have a *Post-quantum (X-Wing)* choice, off by default, with the cost in one line. An optional per-browser preference ticks it by default (`localStorage`). Saving a database, editing a set and renaming keep the item's suite (`b.suite`, read from the box when it's opened), and labels are sealed with their item's suite. The server enforces both. The list marks suite-3 items **PQ** (from the label's first byte), and the item details name the suite.

**CLI.** `prfect upload --pq` seals to the account's suite-3 key. It must not trust `/api/pubkey` for that key, and P-256 ECDH keys can't sign, so the default key can't vouch for it in a statement the CLI checks offline. So (`pq.go`):
- **A trusted device** asks the tab over the pairing channel: `{type: "pqkey"}`, answered with `{type: "pqkey", suite: 3, pub}`. The pairing handshake already proves the tab holds the pinned account private key (`pair.go`), and the channel is end-to-end encrypted. The tab answers from its keyring, whose suite-3 entry it decrypted with the master key and checked against the seed. The CLI refuses if the tab and the server disagree, and otherwise pins the key (`devices.json`, `pqPub`). Later runs use the pin and only ask again if the server's listing changes.
- **Token ingest** has no channel to the tab, so the first `--pq` upload needs `--pq-pin <fingerprint>`, the fingerprint the vault shows on the card. It's pinned after that (`pins.json`, `<server>#<user>#3`). Unlike plain token uploads, there is no trust on first use.
- With no suite-3 key, it refuses: "enable post-quantum boxes in your vault first".

**Downloads.** `prfect download` and `prfect run` work for suite-3 items unchanged: `boxSecret` hands the CLI X-Wing's shared secret (the KEM output, not an exported key), and `hpkeKeyNonce` runs the RFC 9180 key schedule with the box's KEM id. `TestXWingFixture` and `TestInteropXWing` check a secret from hpke-js opens the box in Go, and the e2e downloads suite-3 items through the tab.

## The compromises

- **The X-Wing key can't be non-extractable.** WebCrypto has no ML-KEM yet (it's proposed in the WICG "Modern Algorithms in WebCrypto" spec, not shipped everywhere we need). While the vault is unlocked, hpke-js holds the 32-byte seed in page memory. The device cache wraps each seed under a non-extractable AES-GCM key generated for the cache record, with the public key as AAD, and unwraps it on restore (`toCache`/`fromCache` in `crypto.js`). That keeps the seed's bytes out of IndexedDB, but script running on the page can still unwrap it, which it can't do with the P-256 key. The P-256 key keeps its protection, and the hybrid limits the damage: the seed matters only to someone who also has the ciphertext.
- **The curve is X25519, not P-256.** Go has `MLKEM768P256`, but hpke-js has no P-256 hybrid, and writing our own combiner in JavaScript is a bad idea. A future Secure Enclave ingest agent would need X-Wing on the Mac side; Apple's CryptoKit added ML-KEM and X-Wing in 2025, but check Secure Enclave support before relying on it.
- **Size.** A box and its label each grow by about 1.05 KB. The public key goes from 65 to 1216 bytes. Per-reader sharing envelopes would go from about 115 B to about 1.2 KB each.
- **Draft codepoints.** If the final RFCs change the combiner or the KEM id, that becomes suite 4. The suite byte, and the frozen box test, are what make that safe.
- **Suites are fixed per item.** The server refuses a save that changes an item's suite, so re-sealing an old item post-quantum will need its own explicit request.

## Still planned

1. **Re-seal on request.** Open an item with its old key and seal it as suite 3, with an explicit "change suite" save the server allows. It removes the exposure of data at rest, but **not** of copies someone recorded earlier.
2. **Ingest pins for rotation.** A rotated suite-3 key is re-confirmed through the tab automatically, but token machines need a new `--pq-pin`. The fix is to extend the rotation statements in [ROTATION.md](ROTATION.md) to suite-3 keys. Those statements are HMACs under each follower's hand-off key, so they are already post-quantum safe and need no ML-DSA key.
3. **Make it the default.** `POST /api/account/keys` with `makeDefault: true` for existing accounts, and `defaultSuite` / `DEFAULT_SUITE` = 3 for new ones. The suite-2 key stays active so older uploaders keep working.
4. **WebCrypto ML-KEM.** Once browsers ship it, hold the ML-KEM half as a non-extractable `CryptoKey` and drop the cache compromise.

## When to revisit

- Browsers ship ML-KEM in WebCrypto. That removes the biggest compromise and is the moment to make suite 3 the default.
- The hybrid HPKE draft becomes an RFC with stable codepoints.
- Sharing between users ships. Envelopes for other people's files are the most attractive target for recording now and decrypting later.
- Stored data needs to stay secret for longer than the expected time to a large quantum computer.
