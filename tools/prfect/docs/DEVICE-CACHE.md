# The device cache: sealed, with a key split between browser and server

A tab that unlocks with a passkey keeps the account's private keys (the whole keyring) and the device-check key in IndexedDB, so a reload stays unlocked without another Touch ID. This note covers what that cache holds, why it's sealed, and what each party would need to open it.

`crypto.js` (the device cache section), `app.js` (`cacheKeys`, `recache`, `openDeviceCache`) and `cacheshare.go` have all of it.

## Why: "non-extractable" isn't "not on disk"

Until December 2026 the cache stored the keys as **non-extractable** `CryptoKey`s. That stops script on the page from reading their bytes, but not the browser from writing them to disk. We checked Chrome 159 directly: import keys with known bytes as non-extractable, put them in IndexedDB, and search the profile.

| Stored as non-extractable | In the profile's IndexedDB files |
|---|---|
| ECDH P-256 private key | its whole PKCS#8 encoding, private scalar included, in plain bytes in the leveldb log |
| AES-GCM key (the X-Wing seed wrap) | its raw 32 bytes |
| HMAC key (the device-check key) | its raw 32 bytes |

IndexedDB isn't encrypted at rest. Chrome encrypts only cookies and saved passwords, under its Keychain item. Any process running as you can read the folder, and so can anything that copies the profile: info-stealers take browser profiles wholesale, and backups include them. From one copy you'd have had:

- **the account private keys,** which open every item sealed to them, given the ciphertext (from the server, a backup, or a leaked bucket)
- **the X-Wing seeds,** since the AES key that wrapped them sat in plain bytes next to them
- **the device-check key,** which makes device MACs, rotation hand-off keys (`followKey`) and approver certificates: with a compromised server, enough to add a device or forge a rotation

## The design

The cache holds no `CryptoKey`s. Each secret's bytes are sealed under

```
K = HKDF-SHA256(ikm = half ‖ share, salt = 0³², info = "prfect/v1/cache-wrap\0" ‖ user)    (AES-256-GCM, non-extractable)
```

- **`half`:** 32 random bytes, in the IndexedDB record.
- **`share`:** 32 random bytes the server keeps for **one browser session** (`cache_shares`, keyed by the session cookie's hash) and hands only to that session's cookie: `POST /api/cache-share` makes it, `GET` fetches it. Device and ingest tokens can't fetch a share.

The record (`v: 2`):

```
{ v: 2, half, pub,                                   // pub: the default key, as the server lists it
  keys: [{ kid, suite, pub, retired, sealed }],      // sealed = iv ‖ AES-GCM(K, pkcs8 or X-Wing seed, AAD)
  mac: sealed }                                      // the device-check key's 32 bytes
AAD = "prfect/v1/cache\0" ‖ user ‖ "\0" ‖ ("key2" | "key3" | "mac") ‖ "\0" ‖ pub
```

**At unlock** (`adopt` → `cacheKeys`) the raw key bytes exist only at that moment: the AMK has just decrypted them (`openKeyring({ raw: true })`, `newAccountKey`, `deviceMacBits`). They're sealed and then zeroed (`dropRaw`, `wipe`). The tab keeps `K` in memory, non-extractable, so a key made later (post-quantum, rotation) is added to the cache without the master key (`recache`). Concurrent unlocks of the same session get one share through an atomic SQLite upsert. A new sign-in can change the share while keeping the existing `half`. The freshly sealed device-check key identifies each full cache write. A tab checks it before sealing changes and again in the IndexedDB write transaction so a stale tab cannot overwrite another login or restore a deleted record.

**On reload** (`openDeviceCache`) the tab fetches the share, derives `K`, opens each entry, and imports the keys non-extractable, **in memory only**. If the share is gone (404) or any entry fails to open, the record is deleted and the tab asks for the passkey.

`cache.put` refuses any record that isn't `v: 2` or that contains anything but plain data, so a `CryptoKey` can't reach IndexedDB again by accident.

### When the share goes away

| Event | Effect |
|---|---|
| **Lock** | The tab drops its keys immediately and starts both local deletion and `DELETE /api/cache-share`. If either fails, reconnect and click Lock again. Copies may still open until the server confirms revocation. |
| **Sign out** | the session is deleted, and its share with it (`ON DELETE CASCADE`) |
| **Signing in again in the same browser** | the server ends the session the new cookie replaces (`startSession`), along with its share. Without this, every passkey unlock left a session, and a share, alive for 30 days behind the old cookie |
| **7 days without a reload** (`cacheShareIdle`) | the share is deleted on its next fetch; each fetch extends it |
| **Forget cached keys everywhere** (account page) | `DELETE /api/cache-shares`: every browser's cache stops opening, this one's included at its next reload |

The account page shows how many browsers hold a live share (`cachedBrowsers` in `/api/me`).

### Migration

A record from before v2 holds `CryptoKey`s. At startup the tab deletes pre-v2 records for every account before checking the current session, even when signed out. The trace reports this cleanup. The next passkey unlock writes a sealed one. That costs everyone one Touch ID.

Deleting the record doesn't scrub the disk. leveldb rewrites its files as it compacts, so the old bytes go away over time, not at once. Treat a profile copied before the upgrade as holding the keys.

## What it protects against

| Attacker has | Before | Now |
|---|---|---|
| a copy of the browser profile | every account private key, the X-Wing seeds, the device-check key | `half` and ciphertext. Also needs a live session: the `prfect_sid` cookie, which Chrome encrypts under its Keychain item. Once Device Bound Session Credentials reach the Mac, a session can be bound to the Secure Enclave as well |
| the server, its database, or its backups | — | `share` only, useless without `half` |
| both a profile copy and the session cookie, before the share expires | — | the keys. Lock or **Forget cached keys everywhere** ends that |
| live malware running as you | the keys | still the keys: it can drive the unlocked tab, or ask for Chrome's Keychain item. This raises the cost and closes the offline copy; it doesn't stop an attacker that runs alongside you |
| script on the page (XSS, an extension, a malicious server's JavaScript) | use of the P-256 keys, the X-Wing seeds | the same. Raw key bytes now pass through page memory on each reload, as they already did at each unlock |

## Costs

- One more authenticated request per reload. Nothing else happens before the vault lists items, so it's barely noticeable.
- No cache at all if the server can't make a share (an older server): every reload asks for the passkey. The tab never falls back to unsealed keys.
- A share left idle for a week means one Touch ID.

## Next

- **Device Bound Session Credentials** for `prfect_sid` ([Chrome's DBSC](https://developer.chrome.com/docs/web-platform/device-bound-session-credentials)): binds the session that gets the share to a hardware key, so a copied cookie dies within minutes. On Windows now; announced for the Mac.
- **A third share from `prfectd`** where it runs (macOS): a Secure Enclave key that releases its share only to a peer process signed as the browser. That would also need the Mac to be in hand, not just a copy of its profile.
- **Safari:** WebKit reportedly wraps the keys it stores under a Keychain master key. We haven't checked, and the design doesn't depend on it.
