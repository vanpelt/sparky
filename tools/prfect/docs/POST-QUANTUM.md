# Post-quantum: where prfect stands and how to upgrade

**Status (Nov 2026): not implemented, on purpose.** Today it would cost too much for what it buys: a JavaScript ML-KEM implementation, a curve change, and boxes about 1.1 KB bigger. The format and code are set up so that adding it later is a new suite and a migration, not a redesign. This doc covers the actual risk, what is exposed, the seams that already exist, and the work left to do.

## The risk, plainly

**Nothing in prfect can be broken by a quantum computer today, because no such computer exists.** Most expert estimates put one capable of breaking P-256 a decade or more away, with wide uncertainty. Until then the risk is zero. After that, an attacker needs all three of these:

1. **A copy of the sealed boxes, taken before the upgrade.** Only someone with access to prfect's storage can get one: the operator, an attacker who breaches the server or R2, or a leaked backup. Watching network traffic doesn't help, because the browser, the Go CLI and Cloudflare negotiate hybrid post-quantum TLS (X25519MLKEM768) by default.
2. **A large quantum computer.** It runs Shor's algorithm on the account *public* key (which isn't secret) to get the private key, and then opens the copied boxes.
3. **Data that is still valuable by then.** That covers long-lived secrets: documents, recovery material, keys that are never rotated. Credentials rotated in the meantime are worth nothing.

What stays safe even then:
- Everything symmetric: the passkey PRF secret, the master key, the slots and the recovery code.
- Any box nobody copied.
- Everything sealed after the upgrade below.

A forged passkey signature could sign in, but signing in gets only ciphertext the server already holds.

**What that means in practice:** for most vaults this is a low, distant risk, and rotating credentials limits it further. Upgrade sooner if you store material that must stay secret for decades, and once sharing ships, since sharing adds other people's files to what an attacker could copy.

## What a quantum computer would break

The attack is "harvest now, decrypt later": someone records ciphertext today and breaks it once a large quantum computer exists. Shor's algorithm breaks elliptic-curve Diffie-Hellman and signatures. Grover's algorithm only halves symmetric key strength, so 256-bit keys stay safe.

| Layer | Primitive | Exposed? |
|---|---|---|
| Passkey PRF → KEK | HMAC-SHA-256, HKDF | No: symmetric |
| Key slots (AMK wrapping) | AES-256-KW | No |
| Account private key at rest | AES-256-GCM under the AMK | No |
| Recovery code | 160-bit secret → HKDF | No: brute force stays infeasible even with Grover |
| **Sealed boxes** | **HPKE DHKEM(P-256)** | **Yes.** A recorded box plus the public account key is enough. |
| Passkey sign-in | ECDSA P-256 | Only for authentication. A future forgery could sign in, but sign-in alone opens no data. |
| Transport | TLS | The browser's choice. Chrome, Safari and Firefox already use hybrid ML-KEM by default. |

So the job is narrow: **replace the key exchange in the sealed box.** Nothing else in the key hierarchy needs to change.

## The upgrade seams that exist today

These were added so the change can be made without breaking old data:

1. **The box's first byte names a suite.** It covers the whole HPKE ciphersuite plus the `info` string. Readers dispatch on it, and old suites stay readable forever.
   - Go: `boxSuites` in `seal.go`. Suite 1 is the legacy hand-rolled box, read-only in the browser. Suite 2 is the current HPKE suite.
   - Browser: `SUITES` in `web/crypto.js`.
   - `TestSuitesMatchBrowser` fails if the two registries differ in their KEM, KDF and AEAD ids, `info`, key length or encapsulation length. It also checks that each Go suite seals and opens, and that its declared lengths match what the KEM actually produces.
2. **Each account has a default suite** in `users.account_suite`. The API returns it in three places:
   - `account.suite` from `/api/me`, login and recovery
   - `suite` from `/api/pubkey`
   - `/api/setup` accepts it
   Writers seal with the default suite rather than a constant.
3. **Each account has a keyring** (`account_keys`, below): at most one active key per suite, plus retired keys kept to open old boxes.
   - `account.keys` from `/api/me`, login and recovery lists every key; `keys` from `/api/pubkey` lists the active ones.
   - `POST /api/account/keys` adds one.
4. **The server enforces the suite on upload.** A box, and an item's title box, must start with a suite the account has an active key for, and be at least that suite's minimum size. An ingest client too old to know about a new suite gets a clear refusal instead of writing data sealed the old way.
5. **The ingest CLI checks the suite.** If `/api/pubkey` names a suite the binary doesn't know, it stops and says to update prfect. It never falls back to a weaker suite.
6. **The private-key encoding depends on the suite.** `openAccount(amk, wrappedPriv, suite)` refuses suites it has no format for, and the AAD is versioned (`prfect/v1/account-priv`).
7. **Everything else is versioned too:** the HKDF info strings, the PRF salt and the box `info`.

## What adding suite 3 would take

The plan is **X-Wing** (ML-KEM-768 combined with X25519, HPKE KEM `0x647a`). It is the only post-quantum hybrid that both sides support today:
- Go 1.26+ has it in the standard library as `hpke.MLKEM768X25519()`.
- In the browser, hpke-js has `@hpke/hybridkem-x-wing`.

Go also has `MLKEM768P256`, which would keep the curve the Secure Enclave uses. hpke-js has no P-256 hybrid, though, so choosing it would mean writing our own combiner in JavaScript. Don't.

### Checklist

1. **Browser library.** Add `@hpke/hybridkem-x-wing` in `hpke-build/` (`pnpm add`), re-export it from `entry.js`, and rebuild `web/vendor/hpke.js`.
2. **Registries.** Add `boxSuites[3]` (`hpke.MLKEM768X25519()`, HKDF-SHA256, AES-256-GCM, info `prfect/v3/box`, PubLen 1216, EncLen 1120) and the matching `SUITES[3]`. `TestSuitesMatchBrowser` keeps them in step.
3. **Cross-implementation vectors.** Add a suite 3 vector under `testdata/` and check it in both Go and hpke-js, as `TestRFC9180VectorGo/JS` do for suite 2. Then add Go↔JS interop, extending `TestInteropWithBrowserCrypto`. The hybrid KEM's codepoint and combiner come from IETF drafts (draft-ietf-hpke-pq, draft-connolly-cfrg-xwing-kem), so pin the exact versions both libraries implement.
4. **Private-key format for suite 3.** The private key is a 32-byte X-Wing seed, AES-GCM under the AMK with AAD `prfect/v3/account-priv`. Teach `newAccountKey` and `openAccount` about it.
5. ~~**A keyring instead of one key per account.**~~ **Done.** `account_keys(user_id, kid, suite, pub, wrapped_priv, created_at, retired_at)` in `store.go`.
   - `kid` counts up from 1 per account. At most one key per suite is active (`retired_at IS NULL`); retired keys are kept to open old boxes.
   - Accounts from before the keyring got their key as kid 1. `users.account_pub` and `wrapped_priv` remain, as a mirror of the default suite's active key, for older code paths.
   - Boxes carry no key id. A reader tries the box's suite's keys, active first and then retired, newest first (`openAny` in `crypto.js`, `openKeyring` in `seal.go`). A wrong key fails AEAD authentication at once, and there are only a few keys, so the format didn't change.
   - The same table is what ordinary key rotation needs. Rotation itself (a UI that makes and posts the new key) is not built yet.
6. **Upgrade flow.** On the next unlock of an account still on suite 2:
   - the browser generates the X-Wing key, wraps it under the AMK, and posts it
   - `POST /api/account/keys` with `{suite: 3, pub, wrappedPriv, makeDefault: true}` adds it and makes suite 3 the default. The suite 2 key stays active, so uploaders that only know suite 2 keep working until they update.
   No passkey or slot changes. Re-sealing old boxes (open with the old key, seal with the new one, replace the object) is optional and can run in the background. It removes the exposure of data at rest, but **not** of copies someone recorded earlier.
7. **Ingest pins.** The new key has a new fingerprint, so pinned ingest machines refuse it. That is correct behaviour, but it needs a smooth path. Either re-pin from the fingerprint shown in the UI, or have the old account key vouch for the new one in a signed rotation statement. The latter needs a signing key, because P-256 ECDH keys can't sign. Ideally that signing key is ML-DSA, so the statement itself is post-quantum.
8. **Flip the default.** Set `defaultSuite` and `DEFAULT_SUITE` to 3.

## The compromises we would accept

- **The ML-KEM half of the private key can't be non-extractable.** WebCrypto has no ML-KEM yet. It is proposed in the WICG "Modern Algorithms in WebCrypto" spec, but not shipped everywhere we need it. So the seed lives in JavaScript memory as bytes.
  - The device cache can no longer hold a key that page script cannot read. Choose between no cache (a Touch ID after every reload) and a cache that wraps the seed under a non-extractable AES key in IndexedDB. The second protects the key at rest, but not from script running on the page.
  - The hybrid limits the damage: a stolen ML-KEM half alone opens nothing.
- **The curve changes from P-256 to X25519.** A future Secure Enclave ingest agent would need X-Wing on the Mac side. Apple's CryptoKit added ML-KEM and X-Wing in its 2025 releases; check Secure Enclave support before relying on it.
- **Size.**
  - A box grows by about 1.05 KB (1120-byte encapsulation instead of 65), which is fine for files.
  - The public key goes from 65 to 1216 bytes.
  - Per-reader sharing envelopes go from about 115 B to about 1.2 KB each.
- **Draft codepoints.** If the final RFCs change the combiner or the KEM id, that becomes suite 4. The suite byte is what makes that safe.

## When to revisit

- Browsers ship ML-KEM in WebCrypto. That removes the biggest compromise.
- The hybrid HPKE draft becomes an RFC with stable codepoints.
- Sharing between users ships. Envelopes for other people's files are the most attractive target for recording now and decrypting later.
- Stored data needs to stay secret for longer than the expected time to a large quantum computer.
