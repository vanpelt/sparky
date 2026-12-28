# Releasing the prfect CLI

`.github/workflows/prfect-release.yml` builds the CLI, signs it, notarizes it, and publishes a GitHub Release.

| Archive | Contents |
| --- | --- |
| `prfect-<v>-macos-universal.zip` | `prfect`, plus `prfect-se` (the Secure Enclave helper) |
| `prfect-<v>-linux-{amd64,arm64}.tar.gz` | `prfect` |
| `SHA256SUMS` | checksums of the archives |

The macOS binaries are universal (Apple silicon and Intel), Developer ID signed, built with the hardened runtime, and notarized by Apple. `prfect` uses the `prfect-se` next to it, so users don't need Xcode. Builds from source still compile `se.swift` on first use.

The release also carries `prfect-<version>-macos-app.zip`: the menu bar app (`macos/`), built by `macos/build.sh` in the same job. The same certificate and notary key sign and notarize it, and its ticket is stapled, so it opens offline. It includes its own `prfect`.

## Testing a branch on a second Mac

The release environment currently accepts only `prfect-v*` tags. GitHub rejects branch builds before the signing job starts. Pushing a matching tag publishes a release. For a private build, build on the target Mac or notarize locally with an authorized Developer ID identity and a configured notarytool profile.

For a local build, run `tools/prfect/macos/build.sh` from the repository root. The app is in `tools/prfect/macos/build/prfect.app`. Vault support in development builds requires an Apple Development identity and a matching profile at `tools/prfect/macos/prfect-dev.provisionprofile`. Keep the profile out of git.

### Local Developer ID builds

1. On each Mac, run `security find-identity -v -p codesigning` and identify the **Developer ID Application** certificate for team `QCUUU7QVF7`. Keep the private key on its Mac.
2. In [Apple Developer Profiles](https://developer.apple.com/account/resources/profiles/list), create a Developer ID profile for `sh.cvp.prfect.app` authorizing that certificate. Save the downloaded profile as `tools/prfect/macos/prfect-local.provisionprofile` on the matching Mac. This file is gitignored. Leave CI's profile in Resources unchanged. For another location set `PRFECT_PROFILE` to an absolute path.
3. At [Apple Account](https://account.apple.com/), create an app-specific password under Sign-In and Security. Use the following command with your own email. Enter the password at the prompt. Add `--sync` only when you want to share this credential via iCloud Keychain. Otherwise set up a separate password on each Mac.

```sh
xcrun notarytool store-credentials prfect --apple-id 'you@example.com' --team-id QCUUU7QVF7
```

From the repository root, check the identity, provisioning profile and Apple credentials before building. The check makes a read-only request to Apple. If multiple identities match, set `PRFECT_SIGN_ID` to the desired fingerprint.

```sh
tools/prfect/macos/build.sh --notarize --check
tools/prfect/macos/build.sh --notarize
```

The second command submits the signed app, staples the ticket, checks Gatekeeper and produces `tools/prfect/macos/build/prfect-notarized.zip`. No release is published. Use `build.sh --check` alone for a development signing check.

## One-time setup

You need an Apple Developer Program membership, and the **Account Holder** role to create a Developer ID certificate.

### 1. A "Developer ID Application" certificate (signs the binaries)

Easiest from Xcode:

1. In **Settings → Accounts**, pick your team, then **Manage Certificates… → + → Developer ID Application**.
2. Open **Keychain Access → login → My Certificates**. Right-click "Developer ID Application: … (TEAMID)" and choose **Export…** to save a `.p12`, protected with a strong password. Export the certificate *with* its private key: expand the row and make sure the key comes along.

Without Xcode: create a CSR in Keychain Access (**Certificate Assistant → Request a Certificate From a Certificate Authority**), and upload it at developer.apple.com → Certificates → **+** → Developer ID Application. Download the certificate, double-click it to install, and export the `.p12` as above.

Treat the `.p12` like a password. Anyone who has it can ship malware signed with your name. If it leaks, revoke the certificate at developer.apple.com.

### 2. An App Store Connect API key (notarizes)

1. At appstoreconnect.apple.com → **Users and Access → Integrations → App Store Connect API → Team Keys**, click **+**. Name it "prfect notary" and give it the **Developer** access role.
2. Download `AuthKey_XXXXXXXXXX.p8`. You can only download it once.
3. Note the **Key ID** (from the filename or the table) and the **Issuer ID** (shown above the table).

### 3. Store them in a `release` environment on GitHub

The workflow reads its secrets from an environment named `release`. Keeping them there, instead of in repository secrets, means no other workflow can read them. You can also require your approval before each run, under Settings → Environments → release → Required reviewers.

```sh
gh api -X PUT repos/vanpelt/sparky/environments/release
base64 -i DeveloperID.p12 | gh secret set APPLE_DEVELOPER_ID_P12 --env release -R vanpelt/sparky
gh secret set APPLE_DEVELOPER_ID_P12_PASSWORD --env release -R vanpelt/sparky        # prompts for it
base64 -i AuthKey_XXXXXXXXXX.p8 | gh secret set APPLE_NOTARY_KEY_P8 --env release -R vanpelt/sparky
gh secret set APPLE_NOTARY_KEY_ID --env release -R vanpelt/sparky --body XXXXXXXXXX
gh secret set APPLE_NOTARY_ISSUER_ID --env release -R vanpelt/sparky --body xxxxxxxx-xxxx-xxxx-xxxx-xxxxxxxxxxxx
```

Then delete the local `.p12` and `.p8` copies, or keep them in your password manager.

## Cutting a release

```sh
git tag prfect-v0.1.0 && git push origin prfect-v0.1.0
```

Manual workflow runs on a branch produce artifacts only if the release environment permits the branch. A run on a matching release tag also publishes. Verify that the Gatekeeper check ran and passed before sharing the app archive.

Locally, `release/build.sh 0.1.0` builds the same archives into `dist/`. It signs ad-hoc unless `SIGN_IDENTITY` is set. `release/notarize.sh` submits the zip if `NOTARY_KEY`, `NOTARY_KEY_ID` and `NOTARY_ISSUER` are set.

## Installing and upgrading

- **`curl -fsSL https://prfect.cvp.sh/install | sh`.** The Worker serves `install.sh` from the edge, so it doesn't wait for the container; `prfect serve` serves the same file locally. The script checks `SHA256SUMS` (integrity) and, on macOS, the team ID and notarization (authenticity: `SHA256SUMS` sits next to the archive, so on its own it proves nothing about who built it). Every archive (Linux and macOS) also gets a **build provenance attestation** (`actions/attest-build-provenance`): a Sigstore-signed statement, logged publicly in Rekor, that `prfect-release.yml` built those bytes from that tag. The installer and `prfect upgrade` check it with `gh attestation verify` (pinned to the workflow, the tag, and GitHub-hosted runners) when `gh` is installed and signed in, and say they skipped it otherwise. Releases before 0.2.0 have none. To check by hand:

  ```sh
  gh attestation verify prfect-0.2.0-linux-amd64.tar.gz --repo vanpelt/sparky \
    --signer-workflow vanpelt/sparky/.github/workflows/prfect-release.yml --source-ref refs/tags/prfect-v0.2.0
  ```

  Both checks rest on the GitHub account and the `release` environment's approval: the attestation names the workflow, and the Apple certificate lives in that environment's secrets.
- **`prfect upgrade`** does the same in Go (`update.go`), staging next to the binary and renaming into place only after every check passes. Development builds refuse unless `--force`.
- **The menu bar app updates itself** (`macos/Sources/PrfectApp/Updater.swift`, `app_update.go`). It asks its bundled `prfect` (`prfect upgrade --app <bundle> --check --json`) every six hours. When a release is out it installs it as soon as nothing is waiting for you (Settings → General → Updates turns that off; the menu then offers "Update to prfect X.Y.Z and Relaunch"). `prfect upgrade --app` downloads `prfect-<v>-macos-app.zip`, checks it against `SHA256SUMS` and its build provenance attestation, unpacks it next to the installed app, checks the bundle (strict deep signature, team `QCUUU7QVF7`, bundle id `sh.cvp.prfect.app`, Gatekeeper, and that its Info.plist says `<v>`), and only then swaps the two bundles; then the app reopens. prfectd runs from inside the bundle and restarts on the new binary once nothing is lent. Development builds (a version that isn't X.Y.Z) and `PRFECT_NO_UPDATE_CHECK=1` never update themselves. Apps before 0.7.0 have no updater: update those once by hand.
- **The update notice** reads a cache (`~/Library/Caches/prfect/update.json`, or `$XDG_CACHE_HOME`), refreshed at most daily (hourly after a failure) in the background, and only for interactive vault commands. `PRFECT_NO_UPDATE_CHECK=1` turns it off.
- Releases are found by tag (`prfect-vX.Y.Z`, not drafts or pre-releases), since the repository holds other tools' releases too.

## Notes

- **No stapling.** A ticket can't be stapled to a bare command-line binary, only to apps, `.pkg` and `.dmg` files. On first run, Gatekeeper checks the notarization online. That's normal for CLI tools. A signed `.pkg` installer would allow stapling, and needs a second certificate, "Developer ID Installer".
- **No entitlements needed.** The Secure Enclave key is stored as an opaque blob in `~/Library/Application Support/prfect`, not in a keychain access group, so the hardened runtime needs no entitlements.
- **Quarantine.** Downloads via `curl` aren't quarantined. Downloads from a browser are, and they pass Gatekeeper once notarized.
- **Next step: Homebrew.** A tap (`vanpelt/homebrew-tap`) with a formula that points at the release zip would give `brew install vanpelt/tap/prfect`. The workflow could bump the formula on each tag.
