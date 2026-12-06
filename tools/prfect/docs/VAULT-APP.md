# The app opens the vault (DAEMON.md phase 5)

Status (Dec 2026): designed, decisions settled (below). A first prototype of the vault itself is in `macos/Sources/PrfectVault` (see "Prototype"); nothing uses it yet.

Today only a browser tab can decrypt the vault, so every secret prfectd lends goes through a tab. That is the weak spot: tabs in several browsers, stale tabs after a deploy, locked tabs, and requests that wait on a tab nobody is looking at. This design lets the Mac answer by itself, without a tab, and is careful about what a process on the Mac holds in memory, and for how long.

## The goal: no usable vault key sits in memory

A key in memory can be read by anything that can read the process: a debugger, an injected library, a memory dump, a swapped page. The tab today holds its account private keys for as long as it's unlocked (as non-extractable CryptoKeys, which keeps them out of script but not out of the browser's memory), and the master key (AMK) for the life of an unlock with the passkey.

The app should do better:

1. **Day to day, no software key that opens anything is in memory.** Not the master key, not an account key. What opens a credential lives in the Secure Enclave and never leaves it.
2. **The master key is in memory only to unwrap the account keys, then wiped.** Milliseconds, in locked memory, once per refresh.
3. **A secret is in plaintext only for as long as it's in use.** For the decryption itself, and then in prfectd for the lease you approved, never longer.

## How: device boxes, sealed to the Secure Enclave

The Secure Enclave can't take in an existing key: it only uses keys it made itself. So the account keys can't move into it. Instead, the Mac keeps its own copy of each credential, **sealed to keys that only its Secure Enclave can open**: a *device box*.

```
  passkey ─PRF→ KEK ─unwrap→ AMK ─decrypt→ account keys ─open→ credentials
                                                    (once, at refresh: then all of it is wiped)
                                                                        │
                                                       re-sealed for this Mac only
                                                                        ▼
  Secure Enclave:  P-256 key ┐                                    device boxes (disk)
                   ML-KEM-768 key ┘── a hybrid, like X-Wing ──→   one per credential
```

- **Two Secure Enclave keys, combined.** A P-256 key agreement and an ML-KEM-768 decapsulation, both inside the enclave, combined with a KDF the way X-Wing combines X25519 and ML-KEM. A box needs both to open, so it stays post-quantum like the vault (POST-QUANTUM.md). `SecureEnclave.MLKEM768` needs macOS 26. (Apple's X-Wing HPKE in CryptoKit is software only, so we build the hybrid ourselves from the two enclave keys.)
- **Opening a box needs Touch ID, or an unlock in force.** The secrets keys are created with `.userPresence`, so the enclave itself asks. An unlock for a while (below) is one Touch ID whose authenticated `LAContext` the enclave honours until the unlock ends. (`.biometryCurrentSet`, which voids keys when fingerprints change, fails on a Mac without enrolled fingerprints, so it isn't used.)
- **Protection class: after first unlock.** The enclave won't make an ML-KEM key in the "when unlocked" class (macOS 27.2), only "after first unlock". The secrets keys lose nothing, since `.userPresence` asks regardless; locking the screen ends every unlock anyway.
- **The catalog has its own box**: names, hosts, variable names, no secrets. It's sealed to a third enclave key without user presence, so prfectd gets its list at login without a prompt and without a tab.
- **The enclave keys live in the keychain, under prfect's access group** (the data protection keychain, `keychain-access-groups` = `QCUUU7QVF7.sh.cvp.prfect`), not as files. An enclave key handle written to a file works for *any* process of yours that reads it: the enclave would still want your finger for the secrets key, but the Touch ID prompt would come from that process, and you might give it. The catalog key, which needs no finger, would simply open. In the keychain, macOS only lets apps signed by our team with that access group use them.
- **Boxes live in the app's Application Support folder**, never on the server. A copy of the files is useless anywhere but on this Mac's Secure Enclave, and to anything but prfect.

So in the steady state, memory holds sealed boxes and enclave key *handles* (references, not keys). Dump the process and there's nothing to open them with.

### Unlocking for a while

The default isn't a Touch ID per secret. **One Touch ID unlocks the vault for a scope, for a time**, and until then that scope's requests open any secret without asking again:

- **A session**: one Rex session, or one `PRFECT_SESSION` (a Claude session). The common case: "this agent may have what it needs for the next 2 hours".
- **The device**: every session on this Mac, for a time.
- **Secrets marked "always ask"** still ask every time, whatever is unlocked: for the ones that matter most (production databases, signing keys). Unmarked is the default.

What it holds while unlocked: one authenticated `LAContext`, a handle the enclave honours in place of asking, and the grants (scope, deadline). Still no key in memory. Deadlines are checked on every request, not by a timer. When the last grant ends (its deadline, a revoke, the screen locking, sleep), the context is invalidated and the enclave asks again.

The approver signature changes with it: today each approval is a Touch ID signature on one request (approvalMsg). An unlock is one signature on the grant (scope, deadline) instead, which prfectd checks and then honours for that scope's requests until the deadline.

Checked on hardware (Dec 2026, macOS 27.2): after one Touch ID, the enclave used `.userPresence` keys (P-256 and ML-KEM-768) with that `LAContext`, with prompting forbidden, at 0 s, 1 min and 6 min: past the 5-minute reuse limit, which applies to unlocking the device, not to an authenticated context. So the unlock is enforced by the enclave itself, not only by our code.

### Refreshing the boxes

Boxes go stale when you add, change or remove a credential. A refresh rebuilds them, and is the only time the master key and account keys exist on the Mac:

1. **Touch ID with your passkey, in the app.** A native passkey assertion with the PRF extension (`ASAuthorizationPublicKeyCredentialPRFAssertionInput`, macOS 15+) gives the same PRF output the tab gets.
2. The app derives the KEK, unwraps the AMK, decrypts the account keys, opens each credential, seals each to the enclave keys, and wipes everything in that chain: PRF output, KEK, AMK, account keys, plaintexts. In locked memory, in one pass.
3. The device-MAC key (DEVICE-KEYS.md, from the AMK) is used in the same pass to check this Mac's own device record, then wiped too.

When the server says the credential list changed since the last refresh (a version number on the list, no contents), the app asks for a refresh the next time you approve something, or right away if you click.

**A variant that never puts the master key on the Mac:** the tab does the refresh. An unlocked tab seals each credential straight to the Mac's enclave public keys (vouched for by its device key, like the approver key today) and sends the boxes over the paired channel. The Mac never sees the AMK or an account key at all, but a refresh needs a tab again. Both can exist; see the decisions below.

## Where the code runs: in the app, kept apart in the code

The vault code runs in the app itself, as one module (`Vault/`) with no UI or networking in it: it takes ciphertext and Touch ID contexts in and gives plaintext out, and nothing else in the app touches a key. A separate helper process was considered and dropped (decision 4): the protections that matter are the same in the app's process, and the enclave keys need your finger whichever process asks.

- **Hardened runtime, no `get-task-allow`, library validation.** With SIP, another process of yours can't attach a debugger, read the app's memory (`task_for_pid`) or inject a library. Root can. This is what stops memory-dumping tools run as you. Dev builds get it too (`macos/build.sh` leaves it off for Apple Development builds today; that changes).
- **No core dumps** (`RLIMIT_CORE` 0), and `PT_DENY_ATTACH`.
- **Enclave keys only for prfect's signature**, through the keychain access group above.
- **Secrets only in a locked buffer type:** `mmap`'d pages, `mlock`ed (never swapped), guard pages around them, zeroed with `memset_s` when freed, never copied into `String`, `Data` or `[UInt8]`. CryptoKit's own key types zero their storage when they're freed; we keep their lifetimes inside one function.
- **prfectd asks the app, over the channel they already share.** prfectd sends "this request was approved, open it" on `/v1/events`; the app answers on `/v1/answer` with the secret, as it answers approvals now. No new listening socket.

What the separate helper would have added: during a refresh, the master key would sit in a process with no network and no UI, for its milliseconds. Not worth a second signed binary, XPC, a sandbox profile and caller checks.

## What's in memory, when

| | Steady state | Approving a request | Refreshing |
|---|---|---|---|
| Master key (AMK) | nowhere | nowhere | app, milliseconds, locked |
| Account keys | nowhere | nowhere | app, milliseconds, locked |
| Passkey PRF output | nowhere | nowhere | app, wiped at once |
| Enclave keys | in the Secure Enclave | in the Secure Enclave | in the Secure Enclave |
| Device boxes | app (sealed) | app (sealed) | rebuilt |
| The secret you lend | nowhere | app while it opens; prfectd for the lease | app while it reseals |
| Catalog (no secrets) | prfectd, the app | same | same |

**The remaining exposure is the lent secret in prfectd**, for the lease you chose. That's inherent: the proxy has to put it in the request. Two things narrow it. First, prfectd runs from the same hardened, signed bundle, so another process of yours can't read its memory either. Second, it should keep lease secrets in locked, guarded pages of its own (Go's `x/sys/unix` `Mmap` + `Mlock`, as memguard does), zeroed at expiry or revoke, instead of in Go strings that the garbage collector copies and never wipes. That second change is worth making whatever happens to the rest.

## Threats

| Someone who… | Today (tab) | With this design |
|---|---|---|
| runs code as you, reading memory | can't read the browser's (hardened), but the browser holds the keys while unlocked | can't read the app's or prfectd's; nothing in the app opens without the enclave and your finger |
| runs code as you, calling prfectd | asks you; a Touch ID or tab approval is still needed | same: every secret needs Touch ID |
| runs code as you, using the enclave keys | — | refused by the keychain: not signed by our team with prfect's access group |
| has root | can read the browser | can read prfectd's lent secrets; still can't open a box without your finger (the enclave checks presence itself) |
| copies your disk | FileVault | FileVault; boxes open only on this Mac's enclave |
| steals the Mac, unlocked | the open tab | boxes need Touch ID; lent secrets end with their lease |
| controls the server | can't decrypt (end-to-end); can't add a device (MAC) | same; it never sees boxes |
| has a future quantum computer | X-Wing vault | boxes are hybrid with ML-KEM in the enclave |

## Signing in natively

A native passkey for prfect.cvp.sh needs an **associated domain**: the server serves `/.well-known/apple-app-site-association` listing `webcredentials` for `QCUUU7QVF7.sh.cvp.prfect.app`, and the app carries the matching entitlement in a provisioning profile. That ties it to the Dolores Labs team:

- Release builds: a Developer ID provisioning profile with Associated Domains.
- Dev builds: an Apple Development certificate *from the Dolores Labs team* plus a development profile. Your personal-team certificate can't sign for this domain.
- Dev builds should also get the hardened runtime (`macos/build.sh` skips it for Apple Development today): a dev build holding real keys should be as hard to read as a release.

The server verifies native assertions with the same WebAuthn code. Things to check against a real device before building on them: the `clientDataJSON` origin a native assertion carries, and that PRF output from iCloud Keychain passkeys matches the browser's for the same salt. Passkeys from third-party providers (1Password) may return no PRF output on macOS; the app then says so and falls back to the tab variant.

## What changes

- **The app's `Vault/` module** (new): the enclave keys in the keychain, boxes, refresh and open, the locked buffer type.
- **The app**: native passkey unlock, fetching ciphertext, "Refresh vault on this Mac", the vault's state in Settings; the hardened runtime in dev builds too.
- **prfectd**: asks the app (on `/v1/events`) instead of the tab for this Mac's own approvals; keeps lent secrets in locked memory. The tab stays the answer for other machines (Rex hosts) and as the fallback.
- **The server**: the associated-domain file, and a version number on the credential list so the app knows when its boxes are stale.
- **The tab**: shows this Mac as able to open the vault, and its removal (Trusted devices) tells the app to delete its enclave keys, which makes every box useless.

## Decisions (settled Dec 2026)

1. **Both refresh the boxes, native by default.** A native passkey refresh puts the AMK in the app for milliseconds; a refresh from the tab never puts it on the Mac at all, for anyone who'd rather.
2. **Unlock for a while is the default** (revised): one Touch ID unlocks a session, or the device, for a time, and its requests then open secrets without asking. Secrets marked "always ask" ask every time. (First settled as a Touch ID per secret; revised for how agents actually work.)
3. **Vault mode needs macOS 26** (the enclave ML-KEM key), so the boxes stay post-quantum. The rest of the app stays on macOS 14.
4. **In the app, not a helper.** See "Where the code runs".
5. **Boxes unused for 30 days are deleted** (adjustable), so a Mac you stopped using doesn't keep a working copy.

## Prototype

`macos/Sources/PrfectVault` (a module of its own: no UI, no networking), with tests in `macos/Tests/PrfectVaultTests` (`swift test` in `macos/`):

- `SecureBuffer`: secrets in `mmap`'d, `mlock`ed pages with guard pages, zeroed with `memset_s`, not inherited by children. `Hardening.apply()` turns off core dumps.
- `Box`: the hybrid box (P-256 + ML-KEM-768, HKDF over the transcript, AES-256-GCM, the credential's id as AAD).
- `EnclaveRecipient` and `KeychainKeyStore`: the two tiers' enclave keys, their handles in prfect's keychain group. `macos/build.sh` embeds the provisioning profile that grants it (the release one is in `macos/Resources`; a dev one, which lists your Mac, is gitignored). `PrfectApp --vault-selftest` checks, in the signed app, that the keys go into the group and a box sealed to them opens; an unsigned process gets `errSecMissingEntitlement` (-34018) for that group.
- `Grants`: unlocking a session or the device for a time; "always ask".
- `Vault`: replace (a refresh's output), catalog, unlock, open, lock, sweep (30 days), forget.

The tests cover tampering, swapped boxes, both halves being needed, a real round trip through this Mac's Secure Enclave, and the unlock rules (one prompt, then none for that session; others still asked; always-ask; expiry; locking).

### Working end to end: the tab refreshes, prfectd asks the app

```
app ──vault refresh {pub}──▶ prfectd ──pairing "vault"──▶ tab: dialog (key fingerprint), then
                                                           sealDeviceBox(pub, credential) for each
app ◀──────── boxes ──────── prfectd ◀──── boxes ──────── tab
app ──vault register {pub, ids}──▶ prfectd   (every minute; lapses after 150 s)
agent asks for #7 ──▶ prfectd holds it for the app (waiting, vault: true) ──▶ app:
    unlock covers the session? open at once : Touch ID unlocks the session for the period chosen
app ──answer --secret-stdin (what the box opened to)──▶ prfectd ──▶ lease
```

- **The tab seals** (`web/crypto.js` `sealDeviceBox`, ML-KEM from the vendored `mlkem` package). The Mac never sees the AMK, an account key or a plaintext on the way in; prfectd only carries boxes. Only credentials are sealed; GitHub Apps still mint through the tab.
- **One format, three implementations, one vector.** `testdata/device-box.json` holds fixed keys and a box the tab sealed. Go opens it independently (`vault_test.go`, `crypto/mlkem`), and so does Swift (`VaultTests.testStoresTheTabsBoxes`). The e2e run (`e2e.mjs` 3b4d) does the whole round trip in headless Chrome against a real prfectd.
- **prfectd** (`vault.go`): `POST/DELETE /v1/vault`, `POST /v1/vault/refresh`, and `/v1/answer` with `secret` for a request held for the app. Hidden CLI: `prfect daemon vault register|refresh|leave` (JSON on stdin) and `prfect daemon answer --secret-stdin`, so a secret is never in argv.
- **The app** (`VaultService.swift`): the menu's "Keep Credentials on This Mac…" / "Refresh from Your Tab", registration every minute (every few seconds until prfectd takes it, and at once when prfectd restarts), approvals from the menu, window or notification routed to the vault, auto-answers for unlocked sessions (no notification), "Lock Now", and locking on screen lock and sleep. Approving "for 1 hour" unlocks that session for an hour; "for this session" for 12 hours. A request only your tab can answer gets a notification too, with "Open prfect Tab" in place of Approve. prfectd's log says where each lent secret came from: this Mac's vault after Touch ID, the vault under an unlock, or your tab.

**Who's on the socket: both ends check each other.** Any process of yours can reach prfectd's socket (0600, peer uid checked), so the vault's calls (`POST/DELETE /v1/vault`, `POST /v1/vault/refresh`, and `/v1/answer` with a `secret`) are taken only from the prfect app itself:

- **prfectd checks the app.** It reads the caller's kernel audit token (`LOCAL_PEERTOKEN`, which a reused pid can't fake) and asks `prfect-se peer` to check that process's code, live, against `identifier "sh.cvp.prfect.app" and anchor apple generic and certificate leaf[subject.OU] = "QCUUU7QVF7"`. prfectd is built without cgo, so the helper does the Security framework part. Only the helper inside the signed app bundle is asked, never one compiled into your config folder, where another process could swap it. A deny needs no check: anyone may refuse.
- **The app checks prfectd.** `DaemonSocket.swift` speaks HTTP to the socket itself, since the `prfect` CLI could be run by anything, and before sending a byte it checks the listener against `identifier "sh.cvp.prfect"` from the same team. So a secret goes only to a real prfectd, and an impostor on that path gets nothing.
- Checked on this Mac with real signatures: the app's `--socket-selftest` is accepted; the signed CLI is refused (-67050) and prfectd logs it; an unsigned listener on the socket path receives 0 bytes; and a process that has exited no longer matches its token.
- Tests: `TestDaemonVaultRefusesOtherProcesses` and `TestPeerTokenIsTheKernels`. e2e builds with `-tags prfecttest`, which lets the script stand in for the app (`vault_testpeer.go`); release builds can't do that.

What this doesn't stop, from code already running as you:
- It can start the signed `prfect` binary as a prfectd of its own, which the app would trust. That prfectd is still prfect's code, though: it hands out secrets only to sessions, as the real one does.
- It can act as a session. An unlock trusts a session for its period, so a process that can pose as an unlocked session (with its `PRFECT_SESSION` and proxy password) is lent what that session would be. This is the price of not asking every time. Keep unlocks short, and mark the secrets that matter "always ask".
- No device-key vouching for the vault keys: the pairing is already end-to-end authenticated by the device key, and prfectd takes a refresh only from the signed app, so the keys your tab sees are the app's. The fingerprint in both places is the check you can see.

## Suggested order

1. Locked memory for lent secrets in prfectd. Worth it on its own.
2. The `Vault/` module with enclave keys and boxes, refreshed by the tab (no native passkey yet). This proves the boxes, the keychain access group and the provisioning profile. **Done** (above), with prfectd asking the app (step 4) for credentials the vault holds.
3. Native passkey refresh: the associated domain, the Dolores Labs dev certificate, PRF.
4. prfectd asks the app for this Mac's approvals; the tab is the fallback.
