# Device keys off the Secure Enclave: TPM and passphrases

**Status: design notes, not built.** Today a Mac keeps the device key in the Secure Enclave. Everywhere else (Linux, and Macs without one), `prfect login` writes it as a **plaintext PKCS#8 key in a 0600 file** (`login.go`, keystore `file`), and the device-approval screen warns about it. This note covers two ways to do better: a passphrase on that file, and a key held in a TPM.

## What a stolen device key can do

Less than it might seem, which sets how much hardening is worth:

- **Sign in as the device.** That means a 30-minute session token.
- **Upload.** It can seal new items to the account key (encrypt-only), so the damage is junk in the vault.
- **Ask to decrypt.** Every `prfect download` needs the open browser tab to click **Allow**, per item. The one exception is a **Trust this device for 15 min** window that is currently open. The key itself decrypts nothing.

So the key is a way to *ask*, not a way to *read*. Hardening it is defense in depth, and it also stops someone else from enrolling a look-alike device.

## What else is in the config directory

Next to the device key, `devices.json` holds what the device trusts:
- the account key it **pinned**, and its post-quantum key, if any
- its rotation **hand-off key** (docs/ROTATION.md)

**The pin is the vault's word, not the server's.** `prfect login` puts a secret in the enrollment link's `#fragment`, which the server never sees. The approving tab MACs the account keys it holds with that secret, and the CLI refuses if the MAC fails or the server reports a different key (`checkEnrollPin`). Before this, the pin was whatever the server said at enrollment.

**Stealing `devices.json` decrypts nothing:**
- **The hand-off key** only *verifies* rotation statements for this one device. A thief who also controls the server could use it to forge a rotation and move this device's pin to a key of their own.
- **The pinned key** is public anyway.

So `devices.json` deserves the same 0600 file and the same protection as the device key, and the passphrase in Option 1 should cover both.

## Threats, and what each defense stops

| Threat | Plaintext file | Passphrase file | TPM (+ PIN) |
| --- | --- | --- | --- |
| Infostealer copies `~/.config`, a backup leaks, dotfiles get synced | ✗ | ✓ (if the passphrase is strong) | ✓ (the blob is useless off this chip) |
| Another local user | ✓ (0600) | ✓ | ✓ |
| Offline guessing on a stolen copy | n/a | Argon2id slows each guess; strength is everything | ✓ (no copy to guess against) |
| Malware running as you, now | ✗ | ✗ | ✗ (it can use the key while it runs, but can't take it away) |
| Lost or stolen disk | ✗ unless the disk is encrypted | ✓ | ✓ |

**Same-user malware wins against every file-based scheme.** It can read the passphrase as you type, debug the process (where `kernel.yama.ptrace_scope` allows), or replace `~/.local/bin/prfect`, which you can write to, with a trojan. Hardware keys don't stop *use* during the compromise either. They stop the key from *leaving*, so cleaning the machine ends the compromise.

**A PIN only works with hardware.** A 6-digit PIN is 10⁶ guesses. Against a stolen file that's hours to days of GPU time, even with Argon2id. A TPM enforces dictionary-attack lockout in the chip, so a short PIN is fine there. A file needs a real passphrase.

## Option 1: a passphrase on the key file

Keystore name: `file`, with a `protection` field in the key file.

- **Encryption.** Argon2id (`golang.org/x/crypto/argon2`; time 3, 64 MiB, 1 thread; random 16-byte salt) gives a 32-byte key. That key encrypts the PKCS#8 bytes with AES-256-GCM, using the device ID and public key as associated data, so a key file can't be swapped for another device's. The parameters are stored in the file so they can be raised later.
- **Enforced at `login`.** Require at least 12 characters, or 4 words if it looks like a passphrase. Reject a short list of common passwords. Ask twice. No PIN option for files.
- **Prompting.** `prfect upload` and `download` read the passphrase from the terminal (`golang.org/x/term`, no echo). There's no environment variable on purpose, since that would just move the secret into shell history. Scripts that upload should use an upload token (`--token`/`--pin`), not a device key; tokens don't touch this file.
- **Caching (optional, later).** Commands come in bursts, so prompting every time is tedious. A per-session cache could hold the unwrapped key for 5 minutes, but it brings back much of the same-user exposure. Start without it.
- **Opting out.** `--keystore file-unprotected` keeps today's behavior for headless machines. It's reported to the server as `file-plaintext`, so the approval screen can show the device as **unprotected**.
- **Migration.** Existing plaintext files keep working, with a one-line note suggesting `prfect login --force`. A `prfect device passphrase` command could add or change the passphrase in place, since the key stays the same.

Cost: small. Roughly 150 lines in `login.go` plus tests, and one new dependency (`x/term`).

## Option 2: a key in the TPM (the real fix on Linux)

A TPM 2.0 can generate a P-256 signing key that never leaves the chip, the same model as the Secure Enclave. Most laptops from the last decade, and many cloud VMs (vTPM on GCP, Azure and AWS Nitro), have one.

- **Library.** `github.com/google/go-tpm` (`tpm2` package). It's pure Go, with no cgo or tpm2-tss, so the static release build keeps working.
- **Key setup.**
  - Create the storage primary key from the standard ECC template (the "SRK"). It can be recreated from the same template, so nothing needs storing.
  - Create a child key: `TPM_ALG_ECC`, `NIST_P256`, `sign`, `fixedTPM`, `fixedParent`, `userWithAuth`.
  - The key file holds only the `TPM2B_PUBLIC` and `TPM2B_PRIVATE` blobs. The private part is wrapped by the chip and useless anywhere else.
- **Signing.** Load the key under the SRK, `TPM2_Sign` the SHA-256 digest, and convert the r‖s signature to DER for the server's existing ECDSA check (`devices.go`). The server needs no changes.
- **PIN.** Optional, as the key's `userAuth` (`prfect login --pin`). The chip's dictionary-attack lockout (`TPM2_DictionaryAttackParameters`; the owner sets the threshold, commonly around 32 tries with a recovery period) makes a 6-digit PIN reasonable. Without a PIN, the key is "only usable on this machine", which already beats a file.
- **Access.**
  - The device is `/dev/tpmrm0`, the kernel's resource manager, so no `tpm2-abrmd` is needed. Distributions usually limit it to the `tss` group. When access is denied, `prfect login` says so: `sudo usermod -aG tss $USER`, then log in again.
  - We won't use `/dev/tpm0` (no resource manager) or root.
- **Keystore order for `auto`:** Secure Enclave, then TPM, then a passphrase-protected file. `--keystore tpm` forces it.
- **Reported storage:** `tpm` (or `tpm+pin`), shown on the approval screen like `secure-enclave`.

**Proving the key is really in hardware.** Today the client *reports* where its key lives, and a modified client could lie. A TPM can prove it: certify the new key with an attestation key chained to the chip's endorsement key (EK) certificate, signed by the TPM vendor, and have the server check that chain. That's a bigger step: vendor CA bundles, and privacy, since the EK is a stable hardware ID. It's worth a design pass of its own. It would let an account *require* hardware-backed devices. Macs have no equivalent for command-line tools (App Attest is for iOS apps), so this is Linux and Windows only.

Cost: medium. About 300 lines, a `go-tpm` dependency, and testing against `swtpm` (a software TPM) in CI and a Linux VM, plus a check on real hardware.

## Alternatives considered

- **Secret Service / GNOME Keyring / KWallet.** These encrypt at rest and unlock at login. But any process in your session can usually ask for the secret over D-Bus, so against local malware they're about as strong as a 0600 file. They also don't exist on headless servers.
- **Kernel keyring (`keyctl`).** Keeps the key out of files, but it only lasts until reboot and same-user processes can read it.
- **FIDO2 / PIV security keys (YubiKey).** Strongest, and portable: a P-256 key on a device you carry, with touch to sign. Could be a later `--keystore piv` via PC/SC. Most people don't own one, so it would be opt-in.
- **systemd-creds.** Can seal secrets to the TPM, but it's built for services, not interactive users, and adds a dependency on systemd.

## Suggested order

1. **Passphrase file, required by default**, with `file-unprotected` as an explicit opt-out that the approval screen flags. Small, and it covers the most common theft.
2. **TPM keystore**, made the default when `/dev/tpmrm0` is usable, with an optional PIN.
3. **Account policy** in the web vault: "only allow hardware-backed devices". It would start as reported storage, and become verifiable once TPM key attestation exists.
