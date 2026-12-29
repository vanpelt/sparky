# Remote sandboxes: a shared broker that can't open the vault

**Status (Dec 2026): step 1 is built** (`sandbox_*.go`): the broker, `prfect connect`, and a person approving each lease. The keyholder, unattended renewal and everything after it are still a design. It replaces the custodian in [TAILSCALE.md](TAILSCALE.md) (step 3), which would have held a whole team key.

On your own machine, prfectd stays as it is. Remote Linux sandboxes use a **central broker** instead: it adds the secret to their requests, and they only ever hold placeholders.

## Use it

On the broker's machine, which should run nothing else:

```sh
prfect login --broker
prfect broker serve --config broker.json --cert tls.crt --key tls.key
```

```json
{
  "audience": "https://broker.example.com",
  "issuers": [{"issuer": "https://token.actions.githubusercontent.com", "id": "run_id"}],
  "grants": [{
    "name": "sparky CI",
    "issuer": "https://token.actions.githubusercontent.com",
    "match": {"repository": "vanpelt/sparky", "ref": "refs/heads/main"},
    "credentials": ["Cloudflare", "#12"],
    "max_lease": "1h"
  }]
}
```

In the sandbox:

```sh
prfect connect --broker https://broker.example.com --token-file /path/to/token -- claude
```

- **`id`** is the claim that names one sandbox and is never reused. Each sandbox is approved separately.
- **`match`**: every claim listed must match. A value can be a list, or end in `*`. A name like `/kubernetes.io/pod/uid` reaches a nested claim. A misspelled setting stops the broker from starting.
- **`credentials`** are whole names or ids. If two share a name, neither is offered.
- **The token** comes from `--token-file`, `--token-command` or `--token-env`. GitHub Actions needs only `permissions: id-token: write`.
- **`"shared_token": true`** on an issuer is for platforms that write one token to a file for every program. Otherwise a token works only for the first connection that presents it.
- **TLS ends at the broker**, because the sandbox's key is part of the connection. Use a TCP load balancer, not an HTTP one. Without `--cert`, the broker makes its own certificate and prints a `--pin` for the sandboxes.
- **Without a command**, `prfect connect` serves until stopped. `--env-file` writes the variables for shells to source.
- **`prfect broker status`, `revoke` and `refresh`** run on the broker's machine. Run `refresh` after changing credentials in the vault.

### What step 1 does

- **Your tab must be open and unlocked** when a sandbox first needs a credential, and after a broker restart. The broker holds nothing it could reopen by itself.
- **It always asks you.** The vault knows this device is a broker, from a record the server can't change. It ignores "lend without asking", never auto-approves, and refuses anything but credentials. So a hacked broker can ask, but can't help itself.
- **A lease outlasts a pause.** If a sandbox goes away and comes back within the time you gave, it isn't asked about again.
- **It lends** API keys, base-URL keys, JWTs, AWS keys and GitHub App tokens.
- **It doesn't lend** OAuth logins, Google credentials or SSH keys. See [Open problems](#open-problems).
- **One broker serves one account.** Each person or team runs their own process.
- **It won't send a secret to a private address** unless the policy lists the network in `allow_private`.
- **The sandbox's own word** is only used for the reason it gives and which GitHub repository it's in. The dialog shows both.

## What it can and can't promise

To add a secret to a request, something must hold it in plaintext at that moment. So end-to-end encryption ends at the broker, for the credentials in use. The design can keep that set small, make it hard to open, and record exactly what was opened.

**A time limit binds an honest broker, not an attacker.** Someone who reads the broker's memory keeps what they saw, whatever the lease said. So, in order:

1. **Hold no secret.** Where a service accepts the sandbox's own OIDC identity (AWS, Google Cloud, some AI APIs), use that. prfect isn't needed.
2. **Hold a short-lived one.** The tab already turns a GitHub App key into a one-hour token for one repository. Do the same for AWS (STS) and Google. The long-lived key never reaches the broker.
3. **Hold the real one, briefly.** For static API keys there's no alternative. Leases, limits and rotation are for these.

## The parts

```
 vault tab / Mac app ── grant ciphertext ─────────────▶ BROKER ──▶ api.github.com …
   (a person, once)                                     ▲    │
        │                                    mTLS       │    │ "sandbox S wants grant 7"
        │                         sandbox: connector ───┘    │ + S's identity token
        │                         (placeholders only)        ▼
        └── grant key + policy ──────────────────────▶ KEYHOLDER
                                                       (dials out; no sandbox can reach it)
```

| Part | Holds at rest | Holds in memory |
|---|---|---|
| **Connector**, in the sandbox | nothing | placeholders, its own CA, a session key |
| **Broker**, central | encrypted grants | the credentials leased right now |
| **Keyholder**, run somewhere else | one key per grant, wrapped by a TPM, Secure Enclave or KMS | the same |
| **prfect server** | what it has today: sealed boxes | nothing new |

### Grants

A grant says "sandboxes like *this* may use *these credentials* until *this date*". It can name one credential or a [credential set](RUN.md#credential-sets). Approving one takes a passkey or Touch ID. For each credential, the approver's device then:

1. makes a random 32-byte **grant key**
2. encrypts the credential with it, binding in the policy, and gives the **ciphertext to the broker**
3. seals the **grant key and the policy to the keyholder**, signed by the approver's device key

A set's members are fixed when it's approved: adding one later needs a new approval. Each credential has its own key, so using one member doesn't open the rest.

**Neither side can decrypt alone.** The broker has no key. The keyholder has no ciphertext, no team key and no way into the vault. Deleting the grant key ends the grant, whatever copies of the ciphertext exist.

A credential without limits can be granted: limits stay opt-in ([LIMITS.md](LIMITS.md)). The approval says plainly that it's full access.

### Leases

1. A sandbox makes a request that needs grant 7.
2. The broker passes the sandbox's identity token to the keyholder, with a public key it made at boot and keeps only in memory.
3. The keyholder checks **both** the token, against the sandbox platform's published keys, and the broker's own identity. It checks the policy, logs the release, and seals the grant key to that boot key.
4. The broker decrypts the credential in memory. The lease lasts 30 minutes and renews every 10 while a matching sandbox is still asking.

So the broker can't open a grant that no entitled sandbox is asking for. A restarted broker knows nothing until sandboxes ask again, and nobody has to be woken up. If the keyholder is down, current leases run out and then requests fail.

## Two kinds of credential

| | Shared service credential | Your own credential |
|---|---|---|
| Who approves | a team admin, once per grant | you |
| Default | keyholder renews leases unattended | **no keyholder**: you're asked on first use, and it lasts up to 8 hours |
| Longest grant | 30 days, then an admin renews it | opt in to unattended, up to 7 days |
| Who can use it | sandboxes matching the policy | only sandboxes you own |
| After a broker restart | recovers by itself | asks you again |

For your own, the approving tab hands the credential to the broker over prfect's pairing channel, sealed to a key made for that one exchange. The broker stores nothing. This is how every lease works in step 1.

## The sandbox side

`prfect connect` runs in the sandbox, without systemd, and offers the same local proxy prfectd does:

- **It makes its own CA**, in memory, for the granted hosts only. No central CA is trusted by every sandbox.
- **Only requests to granted hosts go to the broker.** Everything else goes direct, so the broker isn't in the path of `npm install`.
- **Policies match the immutable sandbox ID, owner and environment**, never just a name, which someone else could reuse. The platform must put these in the token, and must control who can set them.

### How a sandbox proves who it is

**The connection carries the identity, not the requests.** The connector keeps one outbound TLS connection to the broker on port 443, and every request travels inside it:

1. The connector makes a key pair in memory and connects with it (mutual TLS, self-signed).
2. It gets an identity token from the platform, with the broker as its audience, and sends it over that connection.
3. The broker checks the token's signature, audience and expiry, refuses one another connection used, and ties the session to that key.
4. The broker answers with the credentials this sandbox may use: names, hosts and variables, never secrets. Each comes with its placeholder, which stays the same for that sandbox even if the broker restarts.
5. Every 10 minutes the connector signs in again on the same connection. After 15 without that, the session ends.

Tools in the sandbox talk to the connector on 127.0.0.1, as they do to prfectd. Their variables never change, so nothing needs restarting when tokens do. A copied placeholder is useless outside the sandbox.

**The sandbox is the unit of trust.** Any process in it can use the connector, or get its own identity token. Agents that need different access need different sandboxes.

**It's a tunnel, but not a VPN.** WireGuard or tailcat would also identify the connection, but by a node key, and something would still have to prove which sandbox holds that key. That's the same OIDC step. TLS also gets through networks that block UDP.

### Without the connector (not built)

For a sandbox that can't run it, two fallbacks, both off by default for a grant:

- **Base-URL mode:** `OPENAI_BASE_URL=https://broker…/openai` with a session password as the API key. No CA is needed, since the broker has an ordinary certificate.
- **`HTTPS_PROXY=https://session:password@broker…`** for everything else. The sandbox must trust a CA the broker holds, some tools don't support an `https://` proxy, and unrelated traffic goes through the broker too.

A running process can't pick up a new password from its environment. So the password stays the same, and something in the sandbox keeps it alive by sending the broker a fresh identity token. When that stops, the password dies within 15 minutes.

**The cost:** the password works from anywhere while it's alive. An agent that leaks it leaks *use* of the grant, though not the secret.

A platform that already knows which sandbox a connection comes from can call the broker itself, and needs neither.

## Hardening the broker

- **One process per team or person**, so a memory bug in one can't show another's secrets. Go can't reliably wipe a secret from memory, so an ended lease may leave traces until the process exits. Restarting it when idle isn't built.
- **Never on disk:** it turns off core dumps, keeps other processes out of its memory on Linux, and warns about swap. Don't snapshot or live-migrate its machine, and leave shells out of its image.
- **It resolves names and checks certificates itself**, and refuses private addresses, so a sandbox can't steer a secret elsewhere. It never follows redirects.
- **Response headers and bodies are scrubbed** of what was added, in the forms an echo usually takes. This catches accidents. A service that sends the secret back in another form (reversed, split up) still gives it away, so only grant hosts you trust.
- **Separate from the sandbox platform and from the prfect server.** Sharing a machine with either would join two rows of the table below.

## If something is breached

| Breached | The attacker gets |
|---|---|
| A sandbox | use of its grants, within their limits, while it runs. No secret. |
| A sandbox's password, in the fallback modes | the same, from anywhere, until the sandbox stops renewing it |
| The prfect server, its database or backups | ciphertext. (Malicious JavaScript in the vault page is the existing exception; approving in the signed Mac app avoids it.) |
| The broker's disk or backups | ciphertext |
| **The running broker** | **the credentials leased while they're there.** Not idle grants, and not the vault. |
| The keyholder | grant keys with nothing to open |
| The broker **and** the keyholder | every live grant. Still not the vault. |
| The sandbox platform's token signing key | *use* of grants, by posing as any sandbox, within limits. No secret. |

**The keyholder's log is the rotation list.** It lives outside the broker, so after a broker breach it says which credentials were opened, and only those need rotating.

Limits matter most for a breached sandbox, a leaked password or a stolen signing key: there, the attacker doesn't need the secret.

## Confidential computing: later, and optional

Without it, whoever has root on the broker's host can read leased credentials. An attested enclave closes most of that: the keyholder releases a key only to a boot key vouched for by the hardware, inside an image we published.

- [AWS Nitro Enclaves](https://docs.aws.amazon.com/enclaves/latest/user/verify-root.html) and [Google's Confidential Space](https://docs.cloud.google.com/confidential-computing/confidential-space/docs/connect-external-resources) both let an outside party check this. Nitro's `public_key` field holds 1,024 bytes and an X-Wing key is 1,216, so the attestation would carry its hash.
- **It isn't absolute.** [TEE.fail](https://www.bleepingcomputer.com/news/security/teefail-attack-breaks-confidential-computing-on-intel-amd-nvidia-cpus/) extracted keys from Intel TDX and AMD SEV-SNP with physical access to the machine.

The lease step already carries a boot key and a broker identity, so attestation is one more check there and changes nothing else.

## Alternatives

- **A tunnel to your laptop** ([tailcat](https://github.com/tailscale/tailcat), or Rex's forwarding). The strongest option for your own credentials: they never leave your Mac. But sandboxes stop when it sleeps, all credentialed traffic crosses your connection, and it gives sandboxes a path to your laptop. It doesn't suit a team. The connector doesn't care where its broker is, so this can be added later as another place to run one.
- **prfectd in every sandbox.** The secret would sit in the same machine as the agent, often with root. One bad sandbox leaks it.
- **A keyholder with the team key.** Simpler, but breaching it opens the whole team vault, for good.
- **Only a cloud KMS as keyholder.** Nothing to run, and it has audit logs. But it would check the broker's identity and not each grant's sandbox policy. Better used to wrap the keyholder's own keys.

## Open problems

- **OAuth logins that rotate their refresh token** can't be shared by your Mac and the broker: each refresh cancels the other's copy ([OAUTH.md](OAUTH.md)). The broker needs its own sign-in, and must save each new refresh token both under the grant key and back to the vault.
- **Forked sandboxes.** A memory snapshot copies the connector's key, and the broker can't tell the copies apart: a sandbox may run several connectors. The platform must give a fork a new ID and restart its connector.
- **Availability.** The broker becomes something every agent depends on. Running two means each holds its own leases, which doubles where secrets live.
- **Only HTTPS.** Databases and SSH need their own answer.

## Order

1. **Broker and connector, with a person approving.** Built.
2. **Grants and the keyholder**, for shared credentials without a person there.
3. **Short-lived tokens** for AWS and Google, so fewer real keys reach the broker.
4. **Attestation**, once there's a place to run it.

Get an outside security review before step 2 carries a production credential.
