# SSH keys and prfect

## Built: prfect's SSH agent (`sshagent.go`)

A prfect session's panes get an SSH agent of prfect's in front of where your keys live. Listing keys and signing pass through: the agent that holds a key already decides when it may sign (Secretive's keys need an unlocked Mac, and Touch ID if you gave them "require authentication"), so prfect doesn't ask a second time. It names where each signature went and logs it, once per pane, key and destination.

- **Approval is opt-in, per key.** `prfect ssh require-approval <fingerprint or name>` makes a key wait for your OK per destination, like a credential that requires approval: the prfect pane, the prfect app or `prfect daemon answer`, for 15 minutes, an hour or the session. `--off` undoes it. The list lives in `ssh.json` in prfect's config folder (replaced whole on each change), and `prfect ssh status` shows each key's setting. If prfect can't read that file, a key's signature is refused, never let through. It is a preference, not a lock: anything running as you can edit that file, as it can dial Secretive's socket.

- **Where the keys are is found the way ssh finds them.** `ssh -G github.com` (your config, its `Include`s and `Match`es) names the agent: Secretive, 1Password, an ssh-agent, or `SSH_AUTH_SOCK`. That agent is the *backend*. `sshBackend` is an interface, so a backend that holds keys itself (a key file imported into prfect, not built yet) slots in beside the socket one. Identity files ssh would also try are listed by `prfect ssh status` as not covered.
- **Each pane gets its own socket** (`SSH_AUTH_SOCK`, in prfect's config folder under `ssh/`), so a request names the pane that asked. When your ssh_config sets `IdentityAgent`, which ssh prefers to `SSH_AUTH_SOCK`, the session also sets `GIT_SSH_COMMAND` to `ssh -o IdentityAgent=SSH_AUTH_SOCK` (your global `core.sshCommand` in place of `ssh`, and the shell hooks add the option to a `GIT_SSH_COMMAND` the pane already had), so git goes through prfect. A repository's own `core.sshCommand` is overridden while the session's variables are set. When the broker goes, the shell hooks put back the `SSH_AUTH_SOCK` and `GIT_SSH_COMMAND` the pane had before. For plain `ssh` too, `prfect ssh status` prints a `Match exec` block keyed on `PRFECT_SSH_AUTH_SOCK`.
- **The destination is the host key OpenSSH binds the connection to** (`session-bind@openssh.com`, OpenSSH 8.9+), after checking the host key's signature over the session id. github.com is named by its published keys; other hosts by their plain names in `known_hosts`, else by fingerprint. A connection that never binds is "an unknown host". A forwarded agent's bind (`ssh -A`) says "(forwarded)". The bind is also passed on to the agent behind prfect, which may hold keys constrained to destinations.
- **A key that requires approval signs only a login it can check.** The data must be an SSH userauth request whose session id is one this connection bound, so an approval for github.com signs a login to github.com and nothing else. A connection that never binds (OpenSSH before 8.9, or something that isn't ssh), and anything that isn't a login (`ssh-keygen -Y sign`, for one), gets no signature from such a key. Keys you haven't marked sign anything, as their agent allows.
- **For a key that requires approval, your OK is a Touch ID signature, checked locally.** Your tab can't approve an SSH key, since no secret comes from it: the approver (this Mac's Touch ID, or one forwarded with `prfect rex approve`) signs a standard approval (`approvalMsg`, with `ssh:<destination>` where the repository goes), and the broker checks the signature against the approver key your tab allowed. Without an approver, an SSH request can only be denied.
- **gh's choice is reported, not overridden.** `prfect ssh status` reads gh's `git_protocol` for the host. With `https` (gh's default), new clones use your GitHub token, which prfect lends one repository at a time; an existing `git@github.com:` remote goes through the agent. prfect doesn't rewrite remotes.
- **What approval guards depends on where the key is.** A key that requires approval and is reachable only through prfect (Secretive forwarded from another Mac, or a key prfect would hold) can't be used without you. A key whose agent socket is also on this machine (Secretive here) is guarded for everything that uses the session's environment, which is what an agent does. A program that dials Secretive's socket itself goes around prfect, as it would go around any ssh-agent; Secretive's own "require authentication" is the guard for that.
- **The Mac you're at lends its agent, like its Touch ID.** A Mac mini's own Secretive can't sign while its screen is locked (Secretive's keys are Secure Enclave keys that need an unlocked Mac), which is most of the time. `prfect rex approve` (with `--ssh`, the default) forwards the agent ssh uses on your Mac to `~/.prfect-ssh-agent.sock` on the host, beside the approver. The host's prfect agent signs with it while it answers (it must list its keys within a second: Rex keeps the socket bound after your Mac goes), else with the host's own. A session started before the forward picks it up once it answers. The forwarded socket costs what `ssh -A` costs: anything running as you on the host can reach it, and only your Mac's agent's own policy applies to that, not prfect's approval. Give the key Secretive's "require authentication" on your Mac, where Touch ID is, or pass `--ssh=false`.
- **Not built yet:** importing a key file into prfect (a backend that holds the key, sealed in the vault), the prfect app forwarding the agent for its Remote hosts (it runs its own `rex forward`: add the same `-R`), and per-host plans beyond github.com.

## Design notes

This part is about what SSH keys, and especially Secure Enclave–backed SSH keys on macOS, could do for prfect beyond the agent. It is a separate track from the CLI ↔ browser pairing in `pair.go`, though trusted devices (see the end) already cover part of it.

## Ground truth

**What macOS ships.** This was checked on macOS 27.2 with OpenSSH 10.5p1.
- `sc_auth create-ctk-identity -l ssh -k p-256-ne -t bio` creates a P-256 key in the Secure Enclave. `-ne` makes it non-exportable, and `-t bio` puts every use behind Touch ID.
- `/usr/lib/ssh-keychain.dylib` hands those keys to `ssh`, `ssh-add` and `ssh-keygen`, either as a security-key provider (`-S` / `-w`) or as a PKCS#11 provider. They show up as ECDSA P-256 security keys.

**SSH keys can sign. They can't be the thing that unlocks data.**
- The ssh-agent protocol has one private-key operation, *sign*. It has no decryption and no key agreement.
- Secure Enclave ECDSA signatures are randomized, so you can't hash a signature into a stable secret the way prfect uses the passkey PRF.
- OpenSSH doesn't expose the FIDO `hmac-secret` extension that the PRF is built on.

So the passkey PRF and the recovery code keep holding the keys to the data. SSH keys are good at three other things: **identity, authorization and transport.**

| Role | Key | Lives in |
|---|---|---|
| Unlock and recover data | passkey PRF, recovery code | synced passkey provider, paper |
| Decrypt on a trusted device | Secure Enclave key-agreement slot (CryptoKit `SecureEnclave.P256.KeyAgreement`) | native Mac app |
| Device identity, ingest, vouching, SSH login | Secure Enclave SSH signing key | `sc_auth` / Mac app agent |
| Keeping data secret | account key (HPKE) | wrapped under the master key |

Never use one Secure Enclave key for both signing and key agreement. Each role gets its own key.

## Ideas, ranked by value for effort

### 1. Upload auth with SSH signatures instead of bearer tokens (small, Go only)

- **How it works:** you register SSH public keys with your account, the same way you do on GitHub. Each upload carries a signature over the request hash plus a timestamp, made with `ssh-keygen -Y sign -n prfect-ingest`.
- **What it fixes:** a stolen token stops being a risk, because a Secure Enclave key can't be copied off the device. With `-t bio`, each batch of uploads costs a Touch ID.
- **Server side:** `golang.org/x/crypto/ssh` parses these keys, and checking the signatures takes about 100 lines (or `github.com/hiddeco/sshsig`).

### 2. SSH keys vouch for account keys

An SSH key signs a short statement: `prfect account <user>@<server>: suite 2, key fp 3fa9…, valid from …`.

- **Upload machines pin the SSH key instead of the account key.** Today they trust whatever account key they see first and pin it. With a vouching key, a key rotation, including the move to post-quantum suite 3, needs only a newly signed statement, and every upload machine follows it. This is the signed rotation statement [POST-QUANTUM.md](POST-QUANTUM.md) asks for, without adding a new kind of key to prfect.
- **Sharing gets a key directory.** `github.com/<user>.keys` already publishes people's SSH public keys. "Is this really Bob's prfect key?" becomes "did one of Bob's GitHub keys sign it?", so the prfect server can't swap in a key of its own choosing. GitHub becomes the root of trust instead.
- **Each device has its own key.** Secure Enclave keys never leave the device they were made on, so prfect would list every device's key. That doubles as a device inventory.

### 3. A native Mac app as an ssh-agent that can decrypt

The app runs its own agent socket (`SSH_AUTH_SOCK`) and holds two Secure Enclave keys:
- one signing key, for normal SSH
- one key-agreement key, enrolled once from the browser as an extra key slot that unlocks the master key

The agent protocol allows vendor extensions. The app adds one, `decrypt@prfect`, that takes a box id and returns that one box's HPKE secret, the same narrow operation as the browser pairing. That makes agent forwarding a way to decrypt on remote machines:

```
laptop:    ssh -A build-box
build-box: prfect download 42 -o report.pdf
             └─ request goes back over the forwarded agent socket ─▶ Mac app
                  Touch ID: "build-box wants to open #42 (1.2 MB)" ─▶ secret for box 42 only
```

- **Guardrails:**
  - Every request needs Touch ID.
  - `session-bind@openssh.com` tells the agent which host is asking, so the prompt can name it.
  - `ssh-add -h` limits which destinations may use a forwarded key.
- **The catch:** to answer requests, the app holds the account private key in memory while unlocked, just as the browser tab does. The Secure Enclave protects it at rest, and Touch ID gates unlocking.
- **Prior art:** Secretive is an open-source Secure Enclave ssh-agent, and 1Password has an SSH agent. The agent part is well-trodden; the decrypt extension is the new part.

### 4. The vault over scp/sftp, through a relay

- **The setup:**
  - The Mac app runs a small embedded SSH server that shows the vault as an SFTP filesystem. Reads decrypt, and writes seal.
  - The prfect server acts as a jump host. The Mac app keeps an outbound reverse tunnel to it, so it is reachable even behind NAT.
  - From anywhere: `scp -J relay.prfect.dev my-mac:photos/x.jpg .` or `scp notes.txt my-mac:inbox/`. That's stock ssh, with no prfect client.
- **Why it stays end-to-end:** the SSH session runs from the scp client to the Mac app, and the relay only forwards bytes it can't read.
  - The Mac app's host key is also a Secure Enclave key, vouched for as in idea 2, so `known_hosts` doesn't have to trust it on first use.
  - Clients are allowed in by the SSH keys registered to the account.
- **Limits:**
  - The Mac has to be online.
  - The Mac app sees plaintext, but it is your own device.
- **Rejected variant:** the prfect server accepting plaintext over SSH and sealing it on arrival. That is encryption at rest, not end-to-end.
- **Fine variant:** `prfect seal file | ssh drop@prfect` uploads already-sealed boxes, and needs no relay.

### 5. prfect as an SSH certificate authority

- **How it works:** you sign in with a passkey, and prfect signs your Secure Enclave SSH key into a short-lived certificate, for example 12 hours with a fixed list of principals.
  - Servers trust the CA with one line, `TrustedUserCAKeys`.
  - Revoking someone means not issuing them another certificate.
- **Where the CA key could live:**
  - **On the server:** acceptable, because this is access control, not end-to-end secrecy. Smallstep and Teleport work this way.
  - **In the Mac app's Secure Enclave:** a personal CA instead.
- **Bonus:** host certificates for the Mac app in idea 4 come along for free. This idea is independent of the encryption design.

## Suggested order

1. **Ideas 1 and 2.** They're Go only and small. They retire bearer tokens and trust-on-first-use, and they give the post-quantum rotation a way to reach upload machines.
2. **The agent from idea 3.** It's the first native code, and the best demo.
3. **The SFTP relay from idea 4.**
4. **The SSH CA from idea 5,** whenever SSH access management is worth having on its own.

**Overlap with trusted devices (built).** `prfect login` (`login.go`, `devices.go`) already does much of idea 1, with a device key of its own in the Secure Enclave. You approve it once with a passkey, and it signs every sign-in and pairing. The natural next step is to let that device key *be* an SSH key: enroll the `sc_auth` identity directly, so one Secure Enclave key covers both prfect and `ssh`.
