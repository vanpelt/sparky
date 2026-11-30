# Rotation: what rotates, when, and why

**Status (Nov 2026): built.** That covers the PRF salt, the account key pair with a verifiable hand-off to devices and tokens, re-sealing old items, and upload-token expiry. This doc gives the policy for every long-lived secret in prfect, the reasoning behind it, and how the hand-off works.

The rule throughout: **the user should almost never be interrupted, and nothing should break without saying so.** Rotation costs something every time: a prompt, a broken cron job, a device that needs logging in again. So each secret rotates only as often as its exposure justifies, and when it does rotate, everything that depends on it follows by itself.

## What rotating actually buys

A rotation limits what a secret that leaks **later** can open. It does nothing about copies taken **earlier**. Someone who already recorded your sealed boxes keeps them, and the old key still opens them. Re-sealing replaces the stored copy, not the attacker's. This doc says so wherever it matters, because "rotated" is easy to over-read as "safe again".

## The policy, secret by secret

| Secret | Exposure if it leaks | Policy | Built |
|---|---|---|---|
| Passkey | Signing in (ciphertext only) and, with its PRF, the master key | The passkey provider's job. Add or remove passkeys in the vault. | yes (before) |
| **PRF salt** | Nothing by itself: a salt isn't secret. It only matters if a PRF *output* ever leaked. | Upgrade transparently: each passkey moves to the new salt at its next sign-in, in the same Touch ID. | **yes** |
| Recovery code | The master key | Rotate it after using it, or if it may have been seen. **New recovery code** in the vault. | yes (before) |
| Master key (AMK) | Everything | **Not rotated routinely.** See below. | n/a |
| **Account key pair** | Every box sealed to it, including recorded copies | **Rotate now** button, plus automatic rotation on the first passkey unlock after it's **12 months** old. Old keys stay in the keyring, retired, so old items open. | **yes** |
| **Old data** | Sealed to a retired key | Offer **Re-seal N older items** after a rotation. Offer deleting a retired key once nothing needs it, but keep it by default. | **yes** |
| Device key | Signing in as the device: a 30-minute token, uploads, and *asking* the tab to decrypt | No expiry. Remove the device and `prfect login` again to rotate it. The vault shows each device's age. | yes (before) |
| Device session (`dev_…`) | Same as the device key, for 30 minutes | 30 minutes, in memory. Fine as is. | yes (before) |
| Browser session cookie | Ciphertext, metadata, and destructive calls (delete items, remove devices) | 30 days, absolute, in SQLite. Unlocking still needs a passkey. Kept as is; see Open questions. | yes (before) |
| **Upload token** | Uploading junk, and seeing upload metadata | **Never expires by default**, because cron jobs run on them. Optional expiry (7 days to 1 year). The vault shows the token's age and last use, and flags one idle for 90 days. | **yes** |

### The master key: why it doesn't rotate

Rotating the AMK means re-wrapping every slot, which needs **every** passkey present at once. It also changes the device-MAC key derived from it, so every trusted device must be approved again, and every rotation hand-off key changes. That is a lot of disruption, and it buys little: the AMK never leaves the tab's memory, and anyone who got it also got everything it protects. If the AMK is ever exposed, the honest fix is a new account and moving the data over, not a rotation. Recovery codes and passkeys, which *are* exposed to the outside world, rotate cheaply because they are slots around the AMK.

## PRF salt

- **Versions.** The salts are `SHA-256("prfect/v1/prf-salt")` and `SHA-256("prfect/v2/prf-salt")` (`prfSalts` in `rotation.go`). New slots use v2. `credentials.salt_version` records each slot's version, and rows from before versions existed are v1.
- **One ceremony.** While any slot that might answer is on another version, sign-in asks the authenticator for both: PRF `first` is the current salt, `second` is the other one. That is one HMAC more inside the authenticator, and no extra prompt.
  - With a username or credential id, the server checks those credentials.
  - For a discoverable sign-in, it checks whether any slot at all is stale.
- **Re-wrap.** The tab tries the slot with `first`. If AES-KW refuses it, the tab unwraps with `second` and wraps the master key again under `first`. It posts the new slot with `saltVersion` (`unwrapSlot` in `app.js`). The tab doesn't rely on the server's claim about the version: a slot either unwraps or it doesn't.
- **Operators.** `prfect serve --prf-salt-version 1` puts new slots back on v1, for testing an upgrade or rolling one back. Existing slots then move the other way at their next sign-in.
- **When to bump it.** Only if a PRF output leaked: a malicious page or extension that read one, say. A leaked PRF output for salt v1 is useless against a slot wrapped under v2. Otherwise there's no reason to rotate the salt.

## Account key pair

### Rotating

**Rotate now** (in Trusted devices, next to the account key's fingerprint and age) asks for confirmation first. The confirmation says:
- old items still open
- devices and tokens follow by themselves
- older items can be re-sealed afterwards
- rotating can't take back copies already taken

Rotating then does this, in `rotateAccountKey` in `app.js`:

1. Needs the master key, so a Touch ID if this tab loaded from the device cache.
2. Makes a key pair for the **default key's own suite** and wraps it under the AMK.
3. Builds a rotation statement for "old key → new key". That is a fixed label, then each key's suite, length and public key, then the time (`rotationMessage` / `rotationStatement`). The tab MACs it once per follower: every trusted device and every upload token.
4. Posts `POST /api/account/keys {suite, pub, wrappedPriv, makeDefault: true, rotation: {oldPub, at, macs}}`. The new key, the retired old key and the statement land in one transaction (`RotateAccountKey`), so no follower ever sees the new key without its statement. The server refuses a statement whose `oldPub` isn't the current default.
5. The ring and the device cache are updated in place, and the old key is kept, retired.

**Automatic rotation** runs on the first passkey or recovery unlock after the default key turns 365 days old, because that is when the master key is in memory. It shows one toast, never a dialog. If it fails, it says so in the activity log and tries again at the next unlock.

**Why 12 months.** The main reason to rotate a key that never leaves the tab is to cap the blast radius of a future break: a leaked backup of the keyring, or a quantum computer (see POST-QUANTUM.md). A year means at most a year of new data rides on one key. Rotating more often adds hand-offs and re-seals for little gain.

### The hand-off: how pinned devices and tokens follow

Trusted devices and upload tokens **pin** the account key. They refuse to seal to any other key, which stops a malicious server from swapping in its own key and reading everything uploaded from then on. Rotation must not strand them, and must not give that malicious server a way in.

**What the CLI can verify.** The old account key is P-256 ECDH: it can't sign, so it can't vouch for anything by itself. A device's own key signs, but the device is the one *verifying* here. What a follower and the vault holder can share, and the server can't, is a symmetric key derived from the master key:

```
F(follower) = HMAC-SHA256(device-MAC key, "prfect/v1/follow" ‖ 0 ‖ follower)     follower = "device:<id>" | "token:<id>"
MAC         = HMAC-SHA256(F, "prfect/v1/rotation" ‖ 0 ‖ old suite ‖ len ‖ old pub ‖ new suite ‖ len ‖ new pub ‖ time)
```

The device-MAC key comes from the AMK (it is what already stops the server from adding devices), and the tab keeps it as a non-extractable key in the device cache. So any unlocked tab can compute any follower's F, and the server can't compute one.

**Getting F to the follower, without the server seeing it:**
- **A trusted device** gets F over the **pairing channel**, which is end to end encrypted and which the tab answers with the account private key the device pinned (`pair.go`). Right after `prfect login` is approved, the CLI pairs with the tab that approved it and asks for `{type: "pin"}`. The tab replies with the current key, its suite and F. Any later pairing (`prfect download`, `prfect run`) does the same if the device has no F yet. The tab advertises this in its hello (`caps: ["pin"]`), so a new CLI talking to an old tab doesn't wait for an answer that will never come.
- **An upload token** carries F after a dot: `prf_<token>.<F>`. The tab computes F from the token's id when it shows the token. The CLI splits it off and never sends it (`splitToken`). The server refuses a bearer token that contains a dot, with a message to upgrade, so an old CLI fails loudly instead of leaking it.

**Following** (`follow.go`):
- **A device.** When `/api/devices/auth` returns a different key from the pinned one, the CLI fetches `/api/account/rotations`. The server returns only the statements MAC'd for *this* follower, which it knows from the bearer token. The CLI walks the chain from its pin to the server's key, checks every MAC with F, re-pins in `devices.json`, and says so in one line.
- **A token.** The same, against `pins.json`. An old `--pin` from a cron line keeps working: pins remember the fingerprints they followed from (`server#user#followed`).

**Why a malicious server can't use this:**
- **Forging a statement** needs F, so it would need the device-MAC key, so the master key.
- **Replaying a statement** only ever moves a follower to a key the vault holder really made, because the statement binds both public keys.
- **Withholding statements, or the new key,** gets the old behaviour: the CLI refuses and says why. That is a denial of service, which the server could always do anyway.
- **The tab vouches only for a key pair it holds.** Before MAC'ing "old → new", it checks that the old public key really belongs to the private key it holds (`keyMatches`, an ECDH round trip). The new key it made itself. It makes the same check before telling a device the current key.
- **It's symmetric,** so it is quantum-safe. A statement signed by the old elliptic-curve key would not be: a quantum attacker who broke the old key could sign a rotation to a key of their own. HMAC under F has no such weakness. POST-QUANTUM.md asked for exactly this ("ideally the statement itself is post-quantum").

**When it can't be seamless:**
- **A trusted device with no F** (enrolled by an older CLI, or its login pairing didn't finish). It has to confirm the new key with the tab once:
  - `prfect upload` notices, pairs with the tab, and continues. The pairing is answered with the **old** key it pinned: the CLI sends its pin as a hint, and the tab answers with that retired ring key. So only a holder of the old private key can tell it the new one.
  - The tab handles that pairing without a click if a tab is unlocked, and the CLI opens one otherwise.
  - The fallback is sound against a classical malicious server. It isn't against one with a quantum computer, which could fake the old key; F closes that gap from then on.
  - If no tab answers, the CLI refuses with: "REFUSING: the server's account key (…) differs from the one this device pinned (…), and no rotation hand-off verified. If you rotated the key in the vault, unlock your prfect tab and run this again…".
- **A token made before hand-offs existed, or pasted without the part after the dot.** It can't verify anything, so it refuses: "This token can't verify a rotation… check its fingerprint there, then make a new token (or pass the new --pin…)". That is a cron job failing loudly once, by design.
- **A device enrolled with a pin the server lied about** is still trust-on-first-use at enrollment, as before. The CLI prints the account fingerprint at login, and the vault shows it.

### Re-sealing old data

After a rotation the vault offers **Re-seal N older items**:
- **Candidates.** An item is a candidate if it was made before the newest active key, or if its title box opens only with a retired key.
- **Per item** (`resealOne`):
  - Download it and open it with whichever ring key works.
  - If that key is retired, seal the same `meta` and content to the **active key of the box's own suite**, read from the box's first byte. A suite-3 box goes to the active suite-3 key, and a suite-2 box to the suite-2 key. Legacy v1 boxes are P-256, so they go to suite 2. A box whose suite has no active key is left alone and counted.
  - The title box is re-sealed the same way, to its own suite.
  - Replace the item with `PUT /api/blobs/{id}` and `If-Match: <version>`, the path database saves use. A 409 means it changed meanwhile; it is skipped, and the next pass looks again. Items open in the database editor are skipped too.
- **Background, resumable, modest.** Three items at a time, with progress in the account key panel. Each finished item version is recorded in localStorage, so a reload or a lock resumes where it stopped instead of downloading everything again.
- **Deleting a retired key** is offered (**Delete…**) only once no candidate is left. It asks again before deleting and checks once more. The dialog says plainly that **re-sealing doesn't remove copies an attacker already recorded**, and that the retired key still opens those. The default is to keep it: it costs nothing, and its rotation statements stay on the server either way, so a follower that lagged behind can still follow. `DELETE /api/account/keys/{kid}` refuses the active key.

Re-encrypting gigabytes is the expensive part. Per-file keys (sharing, in How it works) would cut it to re-wrapping a small key per item.

## Upload tokens

- **Expiry: optional, off by default.** A token can only upload, so a leaked one fills the vault with junk at worst, and an expiry on a cron job is a silent outage waiting to happen. So the default is **never**, with 7 days, 30 days, 90 days or 1 year for one-off jobs.
- **An expired token** gets `401 "this upload token expired on <date>"`. Within 14 days of expiry, `prfect upload` prints a warning each run, which lands in the cron log.
- **Visibility instead of expiry.** The vault lists each token's age, its last use (recorded at most hourly, `last_used`) and its expiry. It flags a token unused for 90 days ("idle 90+ days: revoke it?"). An unused token is the one worth revoking.
- **Key rotation** doesn't break tokens: see the hand-off above.

## Tests

- **Go** (`rotation_test.go`):
  - the hand-off key and statement bytes match `crypto.js`, plus `keyMatches`
  - following a two-step chain, and refusing a forged statement, another follower's statement and a missing link
  - token pins: following, an old `--pin`, a wrong `--pin`, and a token without F
  - the rotation endpoints: the stale-`oldPub` 409, per-follower MACs, unknown followers dropped, deleting only retired keys
  - `deviceSession` following a real rotation and refusing a forged one
  - token expiry, last use, and refusing a token sent with its dot
  - PRF salt versions: both salts requested while a slot is stale, re-wrap bookkeeping, then only one salt
- **`e2e.mjs` step 9:**
  - a passkey made on salt v1, after which the server restarts on v2. Chrome's virtual authenticator returns both PRF results, and the slot is re-wrapped in one ceremony.
  - **Rotate now**, after which an old item still opens
  - the old token, with its old `--pin`, follows and uploads
  - the trusted device follows by statement and downloads
  - **Re-seal**, after which the re-sealed item opens and downloads, and **Delete…** is offered
  - a device stripped of its hand-off key re-pins through the tab on its next upload

## Open questions

- **A session cookie can add an account key.** `POST /api/account/keys` needs only the session, like the other session POSTs. A key it adds can't be opened with the master key, so tabs refuse it (`openKeyring` throws when the default won't open), and followers refuse it (no statement). The result is a denial of service, not a leak. Requiring a fresh passkey assertion for key changes would close even that.
- **Re-seal and sharing.** Once per-file keys exist, re-sealing becomes "re-wrap the DEK", and this flow should switch to that.
- **Rotating non-default suites.** **Rotate now** rotates the default key. An account that also keeps an active key for another suite (suite 2 next to a post-quantum default, say) rotates that one by posting a key for it the same way, without `rotation`. The UI doesn't offer it yet.
