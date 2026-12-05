# prfect × Rex: credentials that live in a session

**Status (Dec 2026): a working prototype.** `prfect rex` and `prfect want` work in a real Rex 1.0 session, against a local or deployed prfect server running this branch's web app. The remote-host and tailnet parts at the end are design, not built.

## The idea

[Rex](https://www.superlogical.com/rex) sessions are long-lived, hold several panes, and run agents that you check in on from anywhere. `rex forward ssh-agent` already lends your SSH keys to every terminal in a session without the keys leaving your machine. This does the same for API keys:

- **A session borrows credentials. It doesn't hold them.** Nothing is lent until something asks, and only for as long as you say: 15 minutes, an hour, or the rest of the session.
- **The agent asks. You answer from your vault.** A pane that needs GitHub shows **blocked** in Rex, as a pulsing tab or a notification. Your prfect tab names the agent, the pane, the request and the agent's reason.
- **Closing the session ends everything.** The broker is a pane in the session, so when the session goes, the broker and every lease go with it.

```
 ┌ Rex session "api-work" ─────────────────────────────┬──────────────────────────────┐
 │ claude                                              │ prfect · “api-work”          │
 │ > open a PR for this branch                         │                              │
 │ ⏺ Bash(gh pr create --fill)                         │ WAITING FOR YOU              │
 │   ⎿ waiting…            ◀── tab shows "blocked:     │  ◆ GitHub  claude-code in    │
 │                              auth: Approve GitHub    │    “shell” · POST api.github │
 │                              in prfect"              │    .com/graphql · 4s         │
 │                                                     │                              │
 │                                                     │ LIVE                         │
 │                                                     │  ● OpenAI   api.openai.com   │
 │                                                     │    43m left · 12 req         │
 │                                                     │ CAN ASK FOR                  │
 │                                                     │  ○ Cloudflare  api.cloudfl…  │
 └─────────────────────────────────────────────────────┴──────────────────────────────┘
                      ▼ your prfect tab (or phone)
        ┌───────────────────────────────────────────────┐
        │ claude-code wants GitHub                      │
        │ “Open a PR for prfect-rex-credential-proxy”   │
        │ Asking   claude-code in “shell” · session …   │
        │ Request  POST api.github.com/graphql          │
        │ [Deny] [15 min] [1 hour] [This session]       │
        └───────────────────────────────────────────────┘
```

## Use it

**Once, ever:** let panes and agents find a session's broker by themselves.

```sh
echo 'eval "$(prfect rex hook zsh)"' >> ~/.zshrc   # or bash; one file test per prompt
prfect rex hook claude --install                  # a Claude Code SessionStart hook
prfect rex skill --install ~/.claude/skills       # teaches agents the rules (below)
```

**Each session where agents need credentials:**

```sh
prfect rex up        # opens the prfect pane; approve sharing your credential list in the tab
```

That's all. Every pane in the session, including ones already open, picks up the broker at its next prompt. A Claude Code session started before or after picks it up at its next Bash command. When an agent first needs a credential, its pane shows blocked and your tab asks. Close the prfect pane, or the session, and everything it lent is gone, and the panes drop the variables.

**Without the hooks,** run `eval "$(prfect rex env)"` in a pane and start the agent from that pane. `eval "$(prfect rex up)"` does both steps in the pane you start in.

| Command | What it does |
|---|---|
| `prfect rex up` | Splits a **prfect** pane off this one, running the session's broker. |
| `prfect rex hook zsh\|bash\|claude` | The hooks above. The shell hooks load the broker's variables when it appears and unset them when it goes. The Claude hook writes one line to Claude Code's env file, which runs before each Bash command, so Claude's commands track the broker too (one quick local call per command while it's up). |
| `prfect rex env` | Prints the variables for this pane. |
| `prfect want <name> --why "…"` | An agent asks ahead, in its own words, and waits for your answer. Exits 0 once approved, 1 if not. |
| `prfect rex status` | What's live, what's waiting for you, and what the session can ask for. |
| `prfect rex revoke <name>` / `--all` | Ends a lease early. |
| `prfect rex skill [--install dir]` | The agent guide (SKILL.md). |

## How it works

1. **The catalog.** When it starts, the broker pairs with your tab like `prfect run` does (`pair.go`) and asks for the catalog: each credential's name, hosts, env variable, header template and well-known key prefix, never its secret. You approve once per session. The broker validates every entry the way `parseCredential` checks an item (`validCatalog`), and makes a placeholder for each.
2. **One proxy and one CA for the session.** It's the same machinery as `prfect run` (RUN.md): a proxy on 127.0.0.1 with a per-session password, and a CA made in memory and name-constrained to the catalog's hosts. A pane gets `HTTPS_PROXY`, the CA variables, and `GH_TOKEN=ghp_prfect_placeholder_…`. The proxy's user name is the pane's Rex block (`rex-<uuid>`), so every request says which pane sent it.
3. **The gate.** Any other host is tunnelled untouched. For a catalog host, the proxy terminates TLS and looks at each request. A request is held only if it would carry a secret: it holds the placeholder, or the credential adds a header the request lacks. An agent calling its own model API with its own key passes straight through, and so does an unauthenticated call. A held request waits up to 3 minutes. Concurrent requests for one credential share one question.
4. **The pane says why it's stuck.** While a request waits, the broker writes a Rex program-status record into the requesting pane's terminal, `OSC 7501; state=blocked:kind=auth:id=prfect:…`. It sits beside the agent's own status: Claude Code's record stays, and prfect's is a second one, with `id=prfect`. Rex shows it on the tab, animates it, and notifies you if the tab is in the background. Afterwards the record turns to done or error for a few seconds, then clears. The broker's own pane shows blocked too, until you answer.
5. **The question carries context Rex already has.** The broker asks Rex which program is in the pane, the pane's label, and the program's own status message. Claude Code reports what it's doing ("Opening a PR for the broker branch"), and that becomes the dialog's reason when the agent didn't give one with `--why`.
6. **Your answer is the lease.** The tab sends the credential's HPKE secret over the pairing, as for `prfect run`, plus the length you picked. The broker decrypts the item, checks that its hosts still match the catalog, and serves it until the lease ends.
7. **A refusal is written for the agent.** A denied or unanswered request gets `403` with a plain-text body: what was refused, *don't retry*, explain to the user why you need it, or `prfect want … --why`. A denial cools down for 90 seconds, so a looping agent can't nag.

## GitHub: a token per repository

A user token (`gh auth`'s `gho_…`, or a classic PAT) can do everything you can, and GitHub has no API to narrow one. A **GitHub App** can be narrowed: with its private key, `POST /app/installations/{id}/access_tokens` mints a `ghs_…` token for the repositories and permissions you name, and it expires within an hour. So prfect keeps an App instead of your token:

```sh
prfect github-app create     # one click on GitHub; the key is sealed into the vault from here
                             # then install the App on the repositories agents may use
prfect github-app import --app-id 123 --key app.pem   # or bring an App you already have
```

- **Making the App takes one click.** `create` serves a page on 127.0.0.1 that posts a manifest to GitHub: a private App with contents, pull requests, issues and workflows (write), and actions, checks and statuses (read). GitHub shows it and you confirm. It redirects back to the CLI with a code, and the code converts into the App and its private key. The CLI turns the key into PKCS #8 and seals it to your account key. It drops the client secret and webhook secret unread. This machine can't open what it sealed.
- **In a session, the App is one more catalog entry,** and its placeholder (`ghs_prfect_placeholder_…`) takes `GH_TOKEN` over a plain GitHub token's. Leases are per repository. The broker reads the repository from the request: `/repos/owner/name/…` for the API, `owner/name.git` for git. Requests that don't say, such as GraphQL and `/user`, use the pane's folder's `origin` remote, then the most recent lease. A second repository is a second question with a second token.
- **The key never leaves the tab.** The tab imports it as a **non-extractable** WebCrypto key, which the browser won't hand back even to the page that imported it, and keeps it only while unlocked. For each approval it signs an App JWT that lives 60 seconds. The broker trades the JWT for the repository's token at GitHub and drops it. The tab's CSP still allows `connect-src 'self'` only, so the tab doesn't talk to GitHub at all.
- **The dialog shows the scope:** the repository and each permission, with writes highlighted. `prfect want github --repo owner/name --perm contents:read` narrows it further. By default a lease asks for contents, pull requests and issues (write).
- **Renewals happen without asking.** GitHub's tokens last an hour and a lease may last longer, so the broker asks the tab for a new JWT five minutes before each token expires. It names the approval it got, and the tab signs without a dialog while that approval lasts: your pick, or a day for "this session", for as long as the tab stays open. A refused renewal ends the lease.
- **Ending a lease revokes its token** (`DELETE /installation/token`), so it doesn't live out its hour.

What it costs:

- **Work shows up as the App,** as `prfect-agents-…[bot]`, not as you. For agents that's a clearer record.
- **For its 60 seconds, the JWT can mint tokens for every installation of the App.** That's the price of keeping GitHub's API out of the tab's CSP. Minting in the tab instead would mean `connect-src https://api.github.com`, and then an injected script could write stolen data to GitHub with an attacker's own token. The scoping is GitHub's, but the device asks for it. A modified `prfect` could ask for more during those 60 seconds, within what the App can do. That's the same trust `prfect run` puts in a device holding a secret.
- **A non-extractable key protects against the page reading it back,** not against a compromised browser. Unwrapping it from the vault means decrypting the PKCS #8 bytes in JavaScript once per unlock.

## Approving from the pane, with Touch ID

The prfect pane shows what's waiting and the keys that answer it:

```
 WAITING FOR YOU
  ◆ GitHub App prfect-agents · vanpelt/sparky   claude-code in “shell” · 4s
    [f] 15 min  [h] 1 hour  [s] this session  with Touch ID  ·  [d] deny  ·  or answer in your prfect tab
```

You can answer there or in the tab; whichever answer arrives first wins, and the other side's prompt closes.

**A keypress alone can't approve.** An agent in the session can type into the pane (`rex send`), so a keypress there carries no weight on its own. Approving takes a signature from the pane's **approver key**:

- **The key is made once per Mac.** It's a Secure Enclave key that needs Touch ID for every signature (`.userPresence`), kept in `rex-approver.json` in prfect's config folder. Only the Enclave can use it.
- **Each request gets a one-time nonce.** It comes over the pairing's encrypted channel and is never shown or logged. The key signs `prfect rex approval v1`, followed by the pairing, the nonce, the item, the repository and how long. The Touch ID prompt names the request: "approve GitHub App prfect-agents · vanpelt/sparky for 1 hour (claude-code in “shell”)".
- **The tab trusts the key only if you allow it.** The catalog dialog has a box: "Let me approve from the session's prfect pane with Touch ID". It's ticked the first time; after that it remembers your choice for that device (in this browser's storage). A device that turns up with a different key starts unticked. The tab checks every approval's signature against the key you allowed, so a forged or replayed one is ignored and logged.
- **Denying needs no signature.** An agent that denies its own request gains nothing.

Without a Secure Enclave, or with `--touchid=false`, the pane offers deny only, and approvals stay in the tab.

What's left:
- **The tab can't see that the key requires Touch ID.** It trusts the device that made the key, as it trusts a device's report of where its key is stored.
- **An agent can't approve, even with the pane's own keys.** It can trigger a Touch ID prompt, but the prompt shows the real request, so touching it approves exactly what it says.

## Only the tokens prfect lends (strict)

A broker is strict by default. A request to a lent credential's hosts gets prfect's placeholder, or no credential at all; a request carrying some other token is refused. That covers gh's keychain login (`gh auth token`, `gh auth switch`), a git credential helper's PAT, and anything an agent finds lying around. The refusal is an agent-readable 403 that names `$GH_TOKEN` and says not to switch accounts. Otherwise a broad token in the keychain would be a way around everything here.

The agent's own API (`ANTHROPIC_*`, `CLAUDE_*`) is exempt: `rex env` leaves that key alone, so the agent calls with it, as it should. `prfect rex serve --strict=false` turns strict mode off.

## Teaching agents

`prfect rex skill` prints a SKILL.md. Its rules:

- The placeholders in the variables are expected. Use tools normally.
- The first use waits for the user. Don't cancel it or work around it.
- If you know you'll need a credential, ask ahead with a specific `--why`.
- A refusal means stop and explain. Don't retry, don't look elsewhere, and don't ask the user to paste a key.

The 403 body says the same things, so an agent that never read the skill still gets the message at the moment it matters.

## What it protects, and what it doesn't

The same limits as `prfect run` apply (RUN.md, "Limits"), plus these:

- **Secrets reach the broker, in memory, for the lease.** They never reach the panes, scrollback, agent transcripts, or anything an agent might paste or commit. A modified `prfect` binary could keep them. Trusting the device is still the root.
- **The catalog shows the broker your credentials' names and hosts.** It runs on a trusted device, as you, and keeps them in memory only.
- **Other programs running as you can use the proxy** if they read a pane's environment. The proxy password stops other users on the machine, not your own processes. The pane label in the dialog is what Rex says, and it's a hint, not proof.
- **"This session" is as long as the broker pane lives.** A session you leave running for a week keeps its leases for a week. Pick an hour if you might.
- **Writing status into a pane** means writing an escape sequence to that pane's terminal device. Only panes on the broker's own machine can be flagged.

## Next: other hosts, and the tailnet

Rex reaches other hosts (`rex -S devbox`) over SSH or its own built-in Tailscale node, `<host>-rex.<tailnet>.ts.net`. Two ways to bring the broker along, in order:

1. **Ride Rex's connection, like `rex forward ssh-agent` does** (next to build). The broker stays on the Mac with the Secure Enclave device key. `rex -S devbox forward share` exposes its proxy port on the devbox's 127.0.0.1, and `rex forward new` carries the control socket. `prfect rex up --on devbox` would set that up, `rex cp` the CA bundle over, and print the devbox panes' variables. An agent on the devbox gets placeholders, and the secret never leaves your laptop. There's no second tailnet node to approve, and no new trust: Rex already authenticates that link.
2. **Its own tailnet node, the way Rex runs one** (`tsnet`, `prfect-<host>.<tailnet>.ts.net`). This is for a broker that outlives a session: a team's custodian (TAILSCALE.md, step 3). `WhoIs` names the calling node and user, grants become policy, and a gateway in base-URL mode serves `https://prfect-<host>.ts.net/<host>/…` with a certificate everyone already trusts, so remote tools need no CA. It would sit behind a build tag, so the default CLI doesn't carry the Tailscale dependency. Both TAILSCALE.md rules still apply: tailnet identity decides who is connecting, never what gets decrypted, and anything Tailscale can approve on its own is switched on per item, where you can see it.

### Approving for a remote session

Say your Rex app runs on your Mac, attached to a Rex server on a devbox where the agents run. The browser and Touch ID are on the Mac; the requests come from the devbox.

- **The tab stays on the Mac.** Pairing only needs both ends to reach one prfect server: the hosted one, or your Mac's `prfect serve` over the tailnet. The devbox enrolls as a device (`prfect login`, a key file there, since Linux has no Secure Enclave), and the tab shows it as the device asking.
- **Touch ID stays on the Mac, through a forwarded approver.** It works like `rex forward ssh-agent`: a small `prfect approver` on the Mac holds the Secure Enclave key and listens on a socket that Rex forwards to the devbox. The devbox's broker sends it the approval message (pairing, nonce, item, repository, duration). The Mac shows the request, asks for Touch ID, and signs. The prfect pane is drawn on the Mac anyway, so pressing `h` there and touching the Mac's sensor is one motion.
- **The tab is what "delegates" the trust.** The catalog dialog for the devbox's session would say "approvals signed with Touch ID on Home-Lab-M6", and the tab pins the Mac's approver key for that device. No cross-signing is needed: the tab is the root of trust, and pinning any key you approve to any device is a lookup it already does. Two Macs with Touch ID could each have a key pinned for the same devbox.
- **The risk is the one ssh-agent forwarding has.** Anything on the devbox running as you can reach the forwarded socket and ask for a signature. It can't get one without your finger, and the Touch ID prompt names the real request. It also can't build a useful request without the nonce, which only the broker holds. On Linux, though, a process running as the same user can read the broker's memory unless `ptrace_scope` is 1 or higher. Run agents as another user, or in a container, if that matters.

### Cloud credentials: Google Cloud and friends

Google Cloud fits the GitHub App's pattern: a key that signs short requests, traded for tokens limited by scope and lifetime.

- **A service account key as a vault item.** The tab imports the RSA key non-extractable, as with an App, and signs a 60-second JWT assertion for the scopes you approve. The broker trades it at `oauth2.googleapis.com/token` for an access token that lasts an hour.
- **Hand the tokens out as a metadata server.** Google's client libraries and `gcloud` look for `GCE_METADATA_HOST`. The broker can serve `/computeMetadata/v1/instance/service-accounts/default/token` itself, so `gcloud`, Terraform and the SDKs ask prfect, and you approve, with no key file on disk. For `gcloud` alone, `CLOUDSDK_AUTH_ACCESS_TOKEN_FILE` also works.
- **Narrower still: Credential Access Boundaries.** STS can downscope a token to some buckets, or some object prefixes: the "one repository" of Cloud Storage. The dialog would show it like the repository.
- **Your own login, impersonating.** With the refresh token from `gcloud auth login` sealed in the vault, the broker can call `iamcredentials.generateAccessToken` to impersonate a narrow service account for a few minutes, and nothing broad sits on disk. This is the cloud version of "a GitHub App instead of your token".
- **Workload identity federation when the agent runs in the cloud.** There prfect issues nothing: the platform's own identity is the credential. prfect's job shrinks to approvals and the audit trail. AWS (`AssumeRole` with session policies, and the container credential endpoint through `AWS_CONTAINER_CREDENTIALS_FULL_URI`) and Azure (managed identity endpoints) map onto the same shape.

### More ideas

- **The pane is a TUI** (`tui.go`, Bubble Tea, which speaks the Program Status Protocol itself). It lists what's waiting and what's lent, with details for the selected one. `f`, `h` and `s` approve with Touch ID, `d` denies, `x` revokes, and `q` asks before ending the session's credentials. When stdin isn't a terminal it falls back to plain output (`PRFECT_PLAIN=1` forces that).
- **Approve from your phone.** The dialog is the vault's, so Rex for iPhone opening a "blocked: auth" pane could deep-link to the request.
- **More scoped leases.** Repository-scoped GitHub is built (above). The same could hold other APIs to `GET` only, or to some paths, with the scope shown in the dialog and enforced by the gate.
- **A sealed audit trail.** Every lease, with its pane, reason and request count, sealed to the account key in the vault (TAILSCALE.md, step 2).
- **A Lua companion.** An `init.lua` action bound to a key that opens the broker pane, and a `rex.on("terminal.program_status_changed")` hook that focuses it when a pane blocks on `auth`.
