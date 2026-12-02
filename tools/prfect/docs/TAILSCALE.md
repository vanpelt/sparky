# Tailscale: where it fits, and where it mustn't

**Status (Nov 2026): a design note.** Nothing here is built. It's an order to build things in, and the line they all keep to.

The short version: a tailnet tells you, reliably, **which machine and which person** is on the other end of a connection. That can replace most of prfect's tokens, a step of device enrollment, and the CA that `prfect run` makes for each run. It must never decide on its own what gets **decrypted**, unless you've switched that on for an item. When it does decide, the check must happen in the program holding the key, not on the prfect server.

## Two questions, two answers

prfect already separates these:

| Question | Who answers it today | Can the server decide? |
|---|---|---|
| Who is connecting? (sessions, upload tokens, device sign-in) | passkey sessions, device keys, automation tokens | yes |
| Who can decrypt? | the passkey's PRF, and the tab's approvals | **no**, that's the whole design |

Tailscale identity is strong. WireGuard authenticates every packet to a node key, and the control plane binds that key to a machine, a user and tags. But anyone relying on it is trusting Tailscale's coordination server and your tailnet admins. [Tailnet Lock](https://tailscale.com/kb/1226/tailnet-lock) removes the coordination server from that list: node keys must then be signed by keys you hold.

So:

- **For the first question it's an excellent answer.** It can replace tokens and pins.
- **For the second it's a policy input.** It's only safe when the key holder checks it itself, and only for items you've opted in.

## 1. Run the server on the tailnet (`tsnet`)

[`tsnet`](https://pkg.go.dev/tailscale.com/tsnet) makes `prfect serve` its own tailnet node, `prfect.<tailnet>.ts.net`, with its own TLS certificate.

- **Who is calling.** `LocalClient.WhoIs(remoteAddr)` returns the caller's node, user and tags, plus the app capabilities your [grants](https://tailscale.com/docs/features/access-control/grants/grants-app-capabilities) give them. Capabilities are namespaced JSON, for example `tailscale.com/cap/prfect`.
- **Replace automation tokens.** Sealing an upload needs only the account's public key, so this question is the server's to answer. A grant such as "`tag:backup` may upload to alice's vault" replaces `--token` and `--pin`. Nothing is left on the machine to leak or expire.
- **Strengthen `prfect login`.** The approval dialog adds "home-lab-m6, vanpelt@, per Tailscale" next to the device-key fingerprint. It's labelled as the server's claim, since the tab can't check it, but it's a second signal for free.
- **Sign in to the server with `tsidp`.** `tsidp` is Tailscale's OIDC provider, for people. It could open a server session. **Unlocking still needs the passkey's PRF.**

**The cheaper version:** keep the plain server behind [`tailscale serve`](https://tailscale.com/kb/1312/serve), and read `Tailscale-User-Login`, plus `Tailscale-App-Capabilities` with `--accept-app-caps`. Serve strips any of these headers a client sends itself. They're only trustworthy if prfect listens on localhost and nowhere else. Tagged machines get no user headers, only the capability header.

## 2. Approval windows, generalised

What exists today: a trusted device asks the tab for an item, you approve it once or for a period, and the tab seals that item's secret to the device (`pairOpen`).

The generalisation is a **key-access request**:

```
{ requester (device key, or tailnet node), item(s), window, purpose }
   → policy: refuse | ask a person | approve
   → the key holder seals the item secret to the requester's ephemeral key
   → the server stores the sealed grant and an audit line, nothing it can open
```

- **Asking a person.** A push notification opens the request on your phone, and Touch ID approves it for the window it names. It's the same dialog as today, reachable without a laptop.
- **The audit log.** It goes in the vault: a sealed record of who asked, for what, and why, and who approved it.

## 3. A custodian

Policy has to be checked by **whoever holds the key**, and a tab isn't always open. The answer is `prfect agent` on a trusted machine:

- **What it holds.** A device key in the Secure Enclave, and an envelope for a team key, the way a member holds one (`prfect-team-key`).
- **Checking identity itself.** It runs on the tailnet itself, so it calls `WhoIs` itself. The caller's identity reaches it over WireGuard, not from the prfect server. That is what makes a tailnet grant a real policy source, for example:

  ```json
  "grants": [{
    "src": ["tag:deploy"], "dst": ["tag:prfect-custodian"],
    "app": { "tailscale.com/cap/prfect": [{ "team": "infra", "items": ["Deploy key"], "window": "10m", "approve": "admin" }] }
  }]
  ```

- **CI with no stored secrets.** With [workload identity federation](https://tailscale.com/docs/features/workload-identity-federation) (generally available since Feb 2026, all plans), a GitHub Actions job swaps its OIDC token for a short-lived Tailscale credential, joins the tailnet as `tag:deploy`, and asks the custodian. Nothing long-lived lives in CI.
- **What this costs.** An item set to **auto-approve** can be unlocked by anyone who can mint a node with that tag: your admins, and Tailscale's control plane unless Tailnet Lock is on. So auto-approve is:
  - opt-in per item or per team
  - shown on the item in the vault
  - paired with a recommendation to turn on Tailnet Lock

## 4. The `prfect run` proxy and the tailnet certificate

**The serve certificate can't help the injecting proxy.** That proxy terminates TLS *as* `api.github.com`, which is why each run makes its own CA and points `SSL_CERT_FILE` at it. A `*.ts.net` certificate only covers your own name.

**It does make a credential gateway possible.** `prfect run` already has a base-URL mode. A gateway on the tailnet could serve `https://gw.<tailnet>.ts.net/github/…` with a certificate everyone already trusts:

- **No CA.** Tools that take a base URL (the OpenAI and Anthropic SDKs, `GH_HOST`, most HTTP APIs) need no CA setup and no proxy variables.
- **One place for policy and logs.** Every request a team makes with a credential passes through one place, which checks policy (step 3) and logs the request.
- **What this costs.** The gateway holds decrypted secrets while it serves them. It's acceptable on a machine the team runs, acting as a member, and a step back from today, where secrets only ever reach the one command that asked.

Tailscale's Aperture gateway, for AI workflows, overlaps with this. Check what it covers before building a general one.

## Order

1. **`tsnet` mode.** Grants replace upload tokens, and enrollment shows the tailnet machine name. Small, and it changes nothing about what the server can decrypt.
2. **Key-access requests:**
   - a requester, a purpose and a window
   - push approvals on your phone
   - the sealed audit log

   All over today's pairing channel.
3. **The custodian.** `prfect agent` with `WhoIs` and grants as policy, opt-in auto-approve, and optionally the gateway.
4. **CI through workload identity federation, and `tsidp` sign-in,** once a custodian exists to talk to.

## What stays true throughout

- **The passkey's PRF secret is the only thing that unwraps an account's master key.** Tailscale identity never stands in for it.
- **The prfect server never decides who can decrypt.** Identity used for that is checked by the key holder, over its own WireGuard connection.
- **Anything Tailscale can approve on its own is something you switched on, per item, and can see in the vault.**
