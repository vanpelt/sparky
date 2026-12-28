# Rotation: what rotates, when, and why

**Status (Nov 2026): built.** That covers:
- the PRF salt
- the account key pair, with a verifiable hand-off to devices and tokens, and a yearly rotation you can turn off
- re-sealing old items
- upload-token expiry
- synced settings
- an enrollment pin the server can't forge

This doc gives the policy for every long-lived secret in prfect, the reasoning behind it, and how each piece works.

The rule throughout: **the user should almost never be interrupted, and nothing should break without saying so.** Rotation costs something every time: a prompt, a broken cron job, a device that needs logging in again. So each secret rotates only as often as its exposure justifies, and when it does rotate, everything that depends on it follows by itself.

## What rotating actually buys

A rotation limits what a secret that leaks **later** can open. It does nothing about copies taken **earlier**. Someone who already recorded your sealed boxes keeps them, and the old key still opens them. Re-sealing replaces the stored copy, not the attacker's. This doc says so wherever it matters, because "rotated" is easy to over-read as "safe again".

## The policy, secret by secret

| Secret | Exposure if it leaks | Policy | Built |
|---|---|---|---|
| Passkey | Signing in (ciphertext only) and, with its PRF, the master key | The passkey provider's job. Add or remove passkeys in the vault. | yes (before) |
| **PRF salt** | Nothing by itself: a salt isn't secret. It only matters if a PRF *output* ever leaked. | Upgrade transparently: each passkey moves to the new salt at its next sign-in, in the same Touch ID. | **yes** |
| Recovery code | The master key | Rotate it after using it, or if it may have been seen. **New recovery code** in the vault. | yes (before) |
| Master key (AMK) | Everything | **Not rotated.** See [Why the master key isn't rotated](#why-the-master-key-isnt-rotated). | n/a |
| **Account key pair** | Every box sealed to it, including recorded copies | **Rotate now** button, plus yearly rotation, on by default: a notice with a countdown at the first passkey unlock after the key is **12 months** old. Old keys stay in the keyring, retired, so old items open. | **yes** |
| **Old data** | Sealed to a retired key | Offer **Re-seal N older items** after a rotation. Offer deleting a retired key once nothing needs it, but keep it by default. Items keep their suite. | **yes** |
| Device key | Signing in as the device: a 30-minute token, uploads, and *asking* the tab to decrypt | No expiry. Remove the device and `prfect login` again to rotate it. The vault shows each device's age. | yes (before) |
| Device session (`dev_…`) | Same as the device key, for 30 minutes | 30 minutes, in memory. | yes (before) |
| Browser session cookie | Ciphertext, metadata, and session calls (delete items, remove devices, add an account key) | 30 days, absolute, in SQLite. Unlocking still needs a passkey. Kept as is (decided). | yes (before) |
| **Upload token** | Uploading junk, and seeing upload metadata | **Expires in 1 year by default**; "never expires" stays selectable for cron jobs that must not lapse. The CLI warns two weeks ahead. The vault shows age, last use and expiry, and flags a token idle for 90 days. | **yes** |

## What yearly rotation protects against

**The risk first: low, and specific.** The account private key is only ever held wrapped under the master key on the server, and unwrapped in the tab. For it to leak on its own, *without* the master key, one of these has to happen:

- **The X-Wing seed is copied out of the page.** Browsers have no ML-KEM yet, so the suite-3 private key is a 32-byte seed in JavaScript memory while the vault is unlocked. The device cache in IndexedDB holds it sealed under a key split between the browser and the server ([DEVICE-CACHE.md](DEVICE-CACHE.md)). Script running on the page (XSS, a hostile extension) can still read the seed from memory and send it away.
- **An old device cache is lifted off a disk.** "Non-extractable" stops *script* from reading a key's bytes. It doesn't encrypt them at rest: the browser writes them into its profile on disk. An old laptop, a disk image or a profile backup can hold a working account private key long after you stopped using that browser.
- **A future quantum computer** recovers a P-256 or X25519 private key from its public half (see POST-QUANTUM.md).
- **A bug** in prfect or a library that exposes key bytes.

**What rotation does:** after a rotation, everything new is sealed to the new key. A leaked *old* private key opens nothing you add from then on. A year caps how much new data rides on any one key.

**What it doesn't do:**
- **It doesn't help against a leaked master key.** The new private key is wrapped under that same master key, so whoever has the master key unwraps the new key too. See the next section.
- **It doesn't recall copies already taken.** Someone who copied your sealed boxes before the rotation can open them with the old key. Re-sealing only replaces the copy the server keeps.
- **It doesn't stop a compromised page.** Malicious script running in an unlocked tab can use the new key the moment it exists.

So yearly rotation is cheap hygiene against a narrow set of leaks. It runs by itself so you don't have to think about it, and you can turn it off.

### How it runs

- At the first **passkey or recovery** unlock after the default key turns 365 days old, a notice appears at the top of the vault. It is not a dialog, so you can keep working. It counts down 15 seconds, then rotates.
- **Rotate now** does it at once.
- **Not now** skips it until your next passkey unlock.
- **Turn off yearly rotation** saves `autoRotate: false` in your synced settings, so no browser asks again.
- The account key card has the same switch, **Rotate it yearly**.
- **Why a countdown, not "at the next unlock".** Rotating needs the master key, which is only in memory right after a passkey unlock. Most visits reload from the device cache without one. Postponing to "the next unlock" would put it off indefinitely for most people. A short visible countdown keeps rotation the default, and still leaves an obvious way out.

## Why the master key isn't rotated

**The risk first.** If your master key (AMK) leaks, whoever has it can unwrap every account private key, past and future. With the ciphertext, which the server holds, they can open everything. That's the worst case in prfect. Rotating the master key wouldn't fix it, and the reasons are below.

**Why not rotating it is OK:**
- **It never leaves the browser.** No API call carries it, and the server never sees it.
- **The server only holds it wrapped:**
  - one 40-byte AES-KW slot per passkey, under a key from that passkey's PRF output
  - one slot under the recovery code
  Neither opens without the passkey or the code.
- **Rotating it would need every passkey present at once,** each doing a PRF ceremony, to re-wrap every slot. A passkey left in a drawer would stop working. It would also change the device-MAC key derived from it. Every trusted device would have to be approved again, and every rotation hand-off key would change.
- **Rotating it after a leak doesn't help.** Whoever has the old master key already unwrapped every account private key it protected, and can keep using them. Fixing that means making new account keys *and* re-sealing every item under them. By then you've rebuilt the account. So if the master key may have leaked, make a new account (below), and don't rotate in place.

### Every place it could leak

Each of these was checked against the code (`web/crypto.js`, `web/app.js`, `web/webauthn.js`).

1. **Tab memory while unlocked.**
   - **Where it lives.** The AMK is an **extractable** WebCrypto `CryptoKey` (AES-GCM) in `state.amk`. `unwrapAMK` and `newAccount` create it extractable on purpose: `wrapKey("raw")`, which makes new slots, refuses a non-extractable key.
   - **How long it stays.** From the passkey or recovery unlock until one of these:
     - **Lock** or sign-out, which also drop the ring and the device cache
     - the page going away, through `pagehide`: closing the tab, navigating away, or going into the back/forward cache. That drops only the AMK and keeps the device cache.
     - a reload
   - **Coming back.** A page restored from the back/forward cache, or reloaded, is "unlocked · device cache". Anything that needs the AMK then asks for the passkey first, instead of failing. That covers rotating, adding a passkey, making the post-quantum key and a new recovery code.
   - **A countdown in progress.** A yearly-rotation countdown sees the key gone and waits for the next unlock.
   - **Raw bytes in JavaScript.** Once per unlock, `deviceMacKey` exports the AMK to a `Uint8Array` to derive the device-MAC key. That array, and the derived key's bytes, are zeroed in a `finally` as soon as the MAC key is imported (`wipe` in `crypto.js`).
   - **Best effort.** JavaScript can't guarantee no other copy exists: the browser's own buffers and the garbage collector are out of reach. It only keeps these arrays from holding the secret for the life of the page. The e2e checks the arrays are zero after an unlock.
   - **Consequence.** Any script running in the page while it's unlocked can still call `exportKey` and read the AMK.
2. **The device cache (IndexedDB, `prfect`/`keys`).**
   - **What's in it:** the account private keys' bytes (P-256 pkcs8, X-Wing seeds) and the device-MAC key's, each AES-GCM-sealed under `HKDF(half ‖ share)`; the public keys. `share` is the server's, for this browser session only ([DEVICE-CACHE.md](DEVICE-CACHE.md)).
   - **The AMK isn't there.** Once the tab has opened the cache, script can use these keys but can't export the P-256 ones. It can read the X-Wing seeds. With the device-MAC key it can sign device records and compute rotation hand-off keys, so a page compromise plus a malicious server could forge a device or a rotation. Neither gives the AMK.
   - **On disk:** only sealed bytes. Until December 2026 the cache held non-extractable `CryptoKey`s, which Chrome writes to the profile as plain key bytes. A profile copied before then holds the keys: rotate if that worries you.
3. **The recovery code, plus the recovery slot.**
   - The code and the server's recovery slot together give the AMK.
   - The slot is on the server and in its database backups (`backup.go`, in the blob store).
   - **The code.** It's shown once. It may be:
     - copied to the clipboard (**Copy**): clipboard managers and clipboard sync can keep it
     - downloaded as a `.txt` file
     - written down or photographed
   - `recovery_auth` is a hash that lets the server check the code. The code is 160 bits, so neither the hash nor the slot can be brute-forced.
4. **A PRF output during a ceremony.**
   - **Where it lives.** The PRF output, and the second output while a salt is upgrading, arrive in the page as `Uint8Array`s (`webauthn.js`). Both are zeroed once the slot is unwrapped, and a new passkey's output once its slot is wrapped. That is best effort, as above: the browser's own copy of the extension results is out of reach.
   - **What it unlocks.** Combined with that passkey's slot from the server, a PRF output gives the AMK.
   - **What's verified.** `webauthn.js` strips PRF results before posting the assertion, so the server never receives them.
   - **The salt doesn't save you.** Rotating the PRF salt makes a leaked output useless against the *new* slot, but whoever had it may have unwrapped the AMK already.
5. **Malicious JavaScript from the server: the biggest one.**
   - **The server delivers the code.** `app.js` and `crypto.js` come from the prfect server, through Cloudflare's Worker and edge on prfect.cvp.sh.
   - Whoever controls that path can ship a version that reads `state.amk`, or the PRF output, and sends it home. Every point above then follows at once.
   - The CSP and Trusted Types stop *injected* script, not a malicious server.
   - The fixes are outside this repo: code transparency (WEBCAT-style), a signed native app, or a browser extension that pins the code.
6. **Browser extensions with access to the page.** An extension allowed on the vault's site can run script in the page itself and do everything item 5 can.
7. **Malware on the machine.**
   - It can read the browser's memory while the vault is unlocked, which holds the AMK as above.
   - It can copy the profile, which holds the device cache's keys but not the AMK.
   - It can keylog the recovery code if you type it.
   - **Memory written to disk:** swap, hibernation files and crash dumps can carry memory contents, the AMK included.
8. **The server's own copies.**
   - The database and its backups hold the slots and the wrapped private keys.
   - They are safe unless a passkey PRF output or the recovery code also leaks.
   - Logs never contain them: only request paths and timings.

### If you think the master key leaked

Make a **new account** and move your items over:
1. Open each item in the old vault (or `prfect download`), and upload it into the new one.
2. Give the new account new passkeys and a new recovery code.
3. Enrol your devices again (`prfect login --force`), and make new upload tokens.
4. Then empty the old account: delete its items, devices and tokens, and its passkeys (keeping the recovery code until last).

There is no one-click account deletion yet. Rotating the account key or the recovery code in place does **not** help here, because the attacker's copy of the master key unwraps whatever you make next.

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

**Rotate now** sits in Trusted devices, next to the account key's fingerprint and age. It asks for confirmation first. The confirmation says:
- old items still open
- devices and tokens follow by themselves
- older items can be re-sealed afterwards
- rotating can't take back copies already taken

Rotating then does this, in `rotateAccountKey` in `app.js`:

1. Needs the master key, so a Touch ID if this tab loaded from the device cache.
2. Makes a key pair for each **active key's own suite**, the post-quantum key first, then the default (P-256 identity) key, and wraps each under the AMK. Each key below goes through steps 3–5 in its own request (`rotateOne`).
3. Builds a rotation statement for "old key → new key". That is a fixed label, then each key's suite, length and public key, then the time (`rotationMessage` / `rotationStatement`). The tab MACs it once per follower: every trusted device and every upload token.
4. Posts `POST /api/account/keys {suite, pub, wrappedPriv, makeDefault, rotation: {oldPub, at, macs}}`, with `makeDefault` true for the default key. The new key, the retired old key and the statement land in one transaction (`RotateAccountKey`), so no follower ever sees the new key without its statement. The server refuses a statement whose `oldPub` isn't the key being replaced: the current default, or, for a key in another suite that doesn't become the default, that suite's active key.
5. The ring and the device cache are updated in place, and the old key is kept, retired. The synced settings are re-sealed to the new key.

### The hand-off: how pinned devices and tokens follow

Trusted devices and upload tokens **pin** the account key. They refuse to seal to any other key, which stops a malicious server from swapping in its own key and reading everything uploaded from then on. Rotation must not strand them, and must not give that malicious server a way in.

**What the CLI can verify.** The old account key is P-256 ECDH: it can't sign, so it can't vouch for anything by itself. What a follower and the vault holder can share, and the server can't, is a symmetric key derived from the master key:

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
- **The post-quantum key** rotates alongside, with statements of its own ("old Q → new Q", suite 3 both sides). `/api/devices/auth` also returns the active suite-3 key, so a device follows it at sign-in, by the same chain walk (`followDevicePQ`); if none verifies it keeps the old pin, which still pairs, since the tab keeps retired keys. A token follows at upload (`pqKeyForToken`, pins `server#user#3`), and an old `--pq-pin` keeps working.

**Why a malicious server can't use this:**
- **Forging a statement** needs F, so it would need the device-MAC key, so the master key.
- **Replaying a statement** only ever moves a follower to a key the vault holder really made, because the statement binds both public keys.
- **Withholding statements, or the new key,** gets the old behaviour: the CLI refuses and says why. That is a denial of service, which the server could always do anyway.
- **The tab vouches only for a key pair it holds.** Before MAC'ing "old → new", it checks that the old public key really belongs to the private key it holds (`keyMatches`, an ECDH round trip). The new key it made itself. It makes the same check before telling a device the current key.
- **It's symmetric,** so it is quantum-safe. A statement signed by the old elliptic-curve key would not be: a quantum attacker who broke the old key could sign a rotation to a key of their own. HMAC under F has no such weakness.

**When it can't be seamless:**
- **A trusted device with no F** (enrolled by an older CLI, or its login pairing didn't finish). It has to confirm the new key with the tab once:
  - `prfect upload` notices, pairs with the tab, and continues. The pairing is answered with the **old** key it pinned: the CLI sends its pin as a hint, and the tab answers with that retired ring key. So only a holder of the old private key can tell it the new one.
  - The tab handles that pairing without a click if a tab is unlocked, and the CLI opens one otherwise.
  - The fallback is sound against a classical malicious server. It isn't against one with a quantum computer, which could fake the old key; F closes that gap from then on.
  - If no tab answers, the CLI refuses with: "REFUSING: the server's account key (…) differs from the one this device pinned (…), and no rotation hand-off verified. If you rotated the key in the vault, unlock your prfect tab and run this again…".
- **A token made before hand-offs existed, or pasted without the part after the dot.** It can't verify anything, so it refuses: "This token can't verify a rotation… check its fingerprint there, then make a new token (or pass the new --pin…)". That is a cron job failing loudly once, by design.

### The enrollment pin

**The gap this closes.** `prfect login` used to pin whatever account key the server reported when the enrollment was approved. A malicious server could give a new device a key of its own, and then read everything that device uploaded.

**What happens now:**
- **A secret in the link.** `prfect login` puts a random 16-byte secret in the enrollment link's `#fragment`: `…/#enroll=<id>.<device fingerprint>.<secret>`. Browsers never send the fragment to the server.
- **The tab vouches.** When you approve, the tab MACs the account keys it holds with that secret: its default key, after checking it with `keyMatches`, and its suite-3 key if there is one, whose seed was checked when the ring opened. The message is `"prfect/v1/enroll-pin" ‖ 0 ‖ enrollment id ‖ 0 ‖ suite ‖ len ‖ pub ‖ len ‖ pq pub` (`enrollPinMessage` / `enrollPinStatement`). The approval sends it to the server, which only relays it to the CLI in the enrollment status.
- **The CLI pins the tab's key** (`checkEnrollPin` in `login.go`), never the server's word. Before saving anything, it checks three things:
  - **The MAC.** If it fails: "REFUSING: the account key the server relayed isn't the one your vault tab approved…".
  - **The server agrees.** If the server reports a different key: "REFUSING: the server says the account key is …, but your vault tab holds …".
  - **A pin came at all.** If not: "REFUSING: your vault tab didn't confirm the account key…". That covers a server that drops the pin, or an older server.
- **On any refusal, nothing is saved,** and the message says to remove the half-made device in the vault.

**Why the pairing channel isn't enough on its own.** The device's first pairing proves the tab holds the key the device *already* pinned. At enrollment that pin came from the server, so a lying server could answer the pairing itself with its own key. The link secret is a channel the server never sees: your browser's address bar. Approval needs a passkey anyway, so the tab is always unlocked at that point.

**What it can't stop:** malicious JavaScript in the approving tab, which can read the fragment like anything else on the page.

## Re-sealing old data

After a rotation the vault offers **Re-seal N older items**:
- **Candidates.** An item is a candidate if it was made before the newest active key, or if its title box opens only with a retired key.
- **Per item** (`resealOne`):
  - Download it and open it with whichever ring key works.
  - If that key is retired, seal the same `meta` and content to the **active key of the box's own suite**, read from the box's first byte. A suite-3 box goes to the active suite-3 key, and a suite-2 box to the suite-2 key. Legacy v1 boxes are P-256, so they go to suite 2. A box whose suite has no active key is left alone and counted.
  - Items keep their suite: re-sealing never converts an item to post-quantum.
  - The title box is re-sealed the same way, to its own suite.
  - Replace the item with `PUT /api/blobs/{id}` and `If-Match: <version>`, the path database saves use. A 409 means it changed meanwhile; it is skipped, and the next pass looks again. Items open in the database editor are skipped too.
- **The synced settings** are re-sealed too.
- **Background, resumable, modest.** Three items at a time, with progress in the account key panel. Each finished item version is recorded in localStorage, so a reload or a lock resumes where it stopped instead of downloading everything again.
- **Deleting a retired key** is offered (**Delete…**) only once no candidate is left. It asks again before deleting and checks once more. The dialog says plainly that **re-sealing doesn't remove copies an attacker already recorded**, and that the retired key still opens those. The default is to keep it: it costs nothing, and its rotation statements stay on the server either way, so a follower that lagged behind can still follow. `DELETE /api/account/keys/{kid}` refuses the active key.

## Synced settings

A few choices should follow you between browsers: today, yearly rotation. They live in **one sealed box per account** (`settings.go`):
- **Sealing.** The tab seals `{"v":1, "autoRotate": …}` like any new item: post-quantum, to the account's suite-3 key. Only values you set are stored, so defaults can change later. The format is extensible. Older boxes may still hold `pqDefault`, which nothing reads now.
- **The API.**
  - `GET /api/settings` returns `{sealed, version}`.
  - `PUT /api/settings` takes the box as the body, with `If-Match: <version>` (0 for the first save) and a 16 KB cap. A stale version gets 409, and the tab reloads, re-applies its change and saves again.
  - The server checks the box is for a suite the account has an active key for, as it does for titles.
- **Reading.** The tab opens the box with the keyring, so a rotation never makes it unreadable. When the key new items use changes (the account's first suite-3 key, or a rotation of that suite), the tab re-seals it.
- **Migration.** "Default new items to post-quantum" was once in this browser's localStorage, then in this box. Post-quantum is no longer optional, so the tab just removes the local value.
- **What the server learns:** that a settings box exists, its size, and when it changes. While the vault is locked, the switches that need the settings are greyed out.

## Upload tokens

- **Expiry: 1 year by default.** A token can only upload, so a leaked one fills the vault with junk at worst. A year bounds how long a forgotten token keeps working. **Never expires** stays in the menu for cron jobs that must not lapse. So do 90, 30 and 7 days. The API's default without `days` is also a year; `days: 0` means never.
- **Warnings and refusals.** Within 14 days of expiry, `prfect upload` warns on every run, which lands in the cron log. An expired token gets `401 "this upload token expired on <date>: make a new one in the vault"`.
- **Visibility.** The vault lists each token's age, last use (recorded at most hourly, `last_used`) and expiry, and flags one unused for 90 days ("idle 90+ days: revoke it?").
- **Key rotation** doesn't break tokens: see the hand-off above.

## Tests

- **Go** (`rotation_test.go`):
  - `crypto.js` and Go agree on the hand-off key, the rotation statement and the enrollment pin. Also checked: `parseEnrollLink` with and without the secret, and `keyMatches`.
  - following a two-step chain, and refusing a forged statement, another follower's statement and a missing link
  - token pins: following, an old `--pin`, a wrong `--pin`, and a token without F
  - the rotation endpoints
  - `deviceSession` following a real rotation and refusing a forged one
  - token expiry: the 1-year default, `days: 0`, last use, and refusing a token sent with its dot
  - PRF salt versions
  - the settings store: If-Match, the 409, the size cap, plaintext refused
  - the enrollment pin: a server that reports a different key, a forged pin, a pin replayed from another enrollment, and a missing pin, all refused
- **`e2e.mjs`:**
  - **step 2:** the token defaults to a year
  - **step 3b:**
    - login pins the key the tab confirmed
    - the link carries a secret
    - with a wrong secret (standing in for a server that changed the key), login refuses and saves nothing
  - **step 9:**
    - the salt upgrade with both PRF results from Chrome's virtual authenticator
    - Rotate now
    - an old token and a trusted device following
    - Re-seal
    - a device without F re-pinning through the tab
    - settings: sealed on the server, surviving a reload, and the localStorage migration
    - the yearly notice: Not now, Turn off, and the countdown rotating; then the settings re-sealed and still opening
    - after an unlock, the master key's raw export, the MAC key's bytes and the PRF output are zeroed (through a test hook, `globalThis.__prfectWiped`)
    - after `pagehide` and a back/forward-cache `pageshow`, the tab is "unlocked · device cache", items still open, and Rotate now asks for the passkey before rotating

## Next steps

- **Convert to post-quantum.** A per-item (or "all items") button that re-seals suite-2 items to the suite-3 key. Re-sealing deliberately keeps each item's suite today.
- **Per-file keys** (sharing, in How it works) would cut re-sealing from re-encrypting each item to re-wrapping a small key.
- **Clearing the master key sooner,** for example after some idle time, at the cost of a Touch ID more often. (It is already dropped when the page goes away.)
