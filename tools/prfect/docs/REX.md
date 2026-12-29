# prfect × Rex: credentials that live in a session

**Status (Dec 2026): a working prototype.** `prfect rex` and `prfect want` work in a real Rex 1.0 session, against a local or deployed prfect server running this branch's web app. The remote-host and tailnet parts at the end are design, not built.

## The idea

[Rex](https://www.superlogical.com/rex) sessions are long-lived, hold several panes, and run agents that you check in on from anywhere. `rex forward ssh-agent` already lends your SSH keys to every terminal in a session without the keys leaving your machine. This does the same for API keys:

- **A session borrows credentials. It doesn't hold them.** Nothing is lent until something asks. By default a credential is lent for the session as soon as it's asked for, while your tab is unlocked, without a dialog, unless prfectd's classifiers find something off about the program asking: an agent that runs commands without asking you, a binary in `/tmp`, a repository the session didn't start in ([CLASSIFY.md](CLASSIFY.md)). Mark a credential **Require approval** (when you create it, or from its page in the tab) and each session asks you, for as long as you say: 15 minutes, an hour, or the rest of the session. A Mac answering with its remote key (its screen is locked) always asks, and so do GitHub Apps and the prfect app's vault.
- **When a credential requires approval, the agent asks and you answer from your vault.** A pane that needs it shows **blocked** in Rex, as a pulsing tab or a notification. Your prfect tab names the agent, the pane, the request and the agent's reason.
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

**Choose a hook on each machine.** In the Mac app, open **Shells & Agents** from the sidebar or **Settings → Agents**. The menu bar offers setup until you configure a hook. You can also use the CLI.

```sh
prfect rex hook zsh --install     # or bash
prfect rex hook claude --install
prfect rex hook codex --install
prfect rex hook status            # user configuration, in JSON
prfect rex hook zsh --uninstall   # replace zsh with any of the above
```

- **Shell only** works in a new Rex pane when the broker is ready. Commands and agents launched from the connected prompt inherit its environment unless they filter it. Existing processes keep their old environment. Zsh uses .zshrc and Bash uses .bashrc and the active login file.
- **Claude Code** refreshes access before Bash commands and reports its permission mode. The optional Claude skill gives instructions only.
- **Codex** needs approval. Restart it, open `/hooks`, review and trust the prfect SessionStart command, then start a new session. It supplies instructions for using the inherited broker or loading it for individual commands through `prfect rex env`. It cannot change the parent environment or grant sandbox access. Configured means the command is registered on disk. Codex controls trust.

Use **Uninstall** or `--uninstall` and restart the shell or agent to stop loading the integration. This leaves the daemon and credentials in place. If you use custom configuration directories, run the CLI with the same ZDOTDIR, CLAUDE_CONFIG_DIR or CODEX_HOME as your tool.

**Each session where agents need credentials:**

```sh
prfect rex up        # opens the prfect pane; approve sharing your credential list in the tab
```

That's all. Every pane in the session, including ones already open, picks up the broker at its next prompt. A Claude Code session started before or after picks it up at its next Bash command. When an agent first needs a credential, its pane shows blocked and your tab asks. Close the prfect pane, or the session, and everything it lent is gone, and the panes drop the variables.

**Or let Claude Code open it.** `prfect rex hook claude --install --start` makes the hook also open the prfect pane when a Claude Code session starts in Rex. It opens in a background window of its own, not beside you, and only if the session has no broker yet. The hook doesn't wait for your tab, so Claude starts at once, and its commands pick up the broker once you've shared the catalog. Each new session needs the catalog from your tab, which shares it without a dialog once you've ticked "don't ask again" for the device (below). Run the install again without `--start` to turn it off. `prfect rex up --window` does the same by hand. (Rex can't run a pane without showing it, so a background window is as hidden as it gets until prfect runs as a per-machine daemon.)

**The credential list, once per device.** The catalog dialog has "share the list with this device's Rex sessions from now on without asking", ticked by default. It's only names, hosts and variable names, and each secret still needs its own approval. Once you've ticked it, that browser shares the list with the device's brokers silently and notes each one in its trace. Your tab still has to be open and unlocked, since it's the only thing that can read the list. The dialog comes back when a Touch ID key turns up that you haven't decided about. Undo it with "shares credential list ✕" next to the device under Trusted devices.

**The pane walks you through it.** Until everything is in place, the prfect pane shows a SETUP checklist. It covers your tab sharing the list, whether Touch ID can approve, the Claude hook, the shell hook, the agent skill, and a first request. Anything missing comes with the exact command to run, and for Touch ID it says which machine to run it on: it reads `rex client ls` to see which Mac you're attached from. The list hides itself once nothing's left for you to do or a request is waiting, and `g` brings it back.

**Without the hooks,** run `eval "$(prfect rex env)"` in a pane and start the agent from that pane. `eval "$(prfect rex up)"` does both steps in the pane you start in.

| Command | What it does |
|---|---|
| `prfect rex up` | Splits a **prfect** pane off this one, running the session's broker. |
| `prfect rex hook zsh\|bash\|claude\|codex` | The hooks above. The shell hooks load the broker's variables when it appears and unset them when it goes. The Claude hook writes one line to Claude Code's env file, which runs before each Bash command, so Claude's commands track the broker too (one quick local call per command while it's up). |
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

## GitHub: your own login, a repository at a time

A prfect session gives [gh its own Unix socket](RUN.md#gh-no-ca) through `GH_CONFIG_DIR`. Check with `gh config get http_unix_socket` inside that session. Shells outside the session retain their usual GitHub configuration.

**Rotating personal logins.** To upgrade your existing GitHub credential, run `prfect relogin github --expiring` in a terminal on the Mac with the broker. Use the credential's name or quoted number if needed. Complete gh's browser sign-in. If gh already has a rotating github.com login, use `prfect add github --from-gh --expiring` for a new item. Stop other gh commands first. See [GitHub rotation](OAUTH.md#github-through-gh) for storage, recovery and limits.

For short-lived tokens issued directly for one repository under an app identity, use `prfect github-app create`.

To move a non-expiring personal login into the vault:

```sh
prfect add github --from-gh
```

- **It seals `gh auth token`'s token** into the vault, checked with GitHub first. Then it leaves a placeholder of the same shape wherever the token was: gh's keychain item (in gh's own encoding), gh's `hosts.yml`, and git's stored login if git has the same token. An agent here then gets only `gho_prfect_placeholder…` from `gh auth token`. gh isn't logged out, so nothing is revoked. `--from-git` starts from git's stored login (`git credential fill`) instead. `--keep` leaves the originals.
- **Work is yours.** PRs, comments and pushes are you, with no bot and no app badge.
- **Leases are per repository.** A request whose path names a repository must match an approved one: `/repos/owner/name/…` on the API, `owner/name.git` for git. A request for another repository is another question in your tab. Requests that name none, such as GraphQL, `/user` and search, ride the lease for the pane's folder's repository. The lease counts them, and the pane shows "not pinned: N requests".
- **The pinning is prfect's, not GitHub's.** GraphQL can reach any repository your token can, and `gh pr create` uses GraphQL. So this keeps the broad token out of the agent's environment and holds REST and git to one repository. It doesn't stop a determined agent from using GraphQL to reach another repository during a live lease. Strict mode still refuses any token prfect didn't lend.
- **Your own `gh` changes too.** With a placeholder in its keychain, gh in your own terminal works where a broker runs (the shell hook), and outside one GitHub refuses it. Run `gh auth login` again if you'd rather keep a local copy, and accept that agents running as you can read it.

`prfect add` takes other services too: `openai`, `anthropic`, `cloudflare`, `huggingface`, `npm`, or `custom --hosts … --env … --header …`. For Cloudflare, [transfer a Wrangler OAuth login](OAUTH.md#cloudflare-through-wrangler) with `prfect add cloudflare --from-wrangler`. For plain tokens use `--from-env VAR`, a hidden prompt or, on macOS, the exact `--from-keychain SERVICE --keychain-account ACCOUNT` suggested by `prfect audit`. Keychain import copies a generic password after you select it. macOS may ask for permission. Confirm the new credential works before removing the original. These are the same presets as the tab's "new credential" form. With `--from-env`, each shell startup file that has the secret written in it keeps a placeholder of the same shape in its place.

`prfect add netrc` moves the passwords in `~/.netrc` (curl `-n`, git over https, pip and others read it) into the vault. Each becomes HTTP Basic auth to its host; GitHub's becomes a GitHub token. The file keeps each entry, with a placeholder of the same shape in place of the password (`ghp_prfect_placeholderxx…`), so tools still find it and send Basic auth. In a session the proxy replaces that header with the real one. Such a stand-in belongs to no session: any request to the credential's host that carries one gets the credential's header. `--host` moves one entry; `--keep` seals without touching the file. `prfect add git-credentials` does the same for git's store helper file, `~/.git-credentials`.

### Moves leave placeholders, and are recorded

Every move leaves a value of the secret's own shape where the secret was: its well-known prefix if it has one (never the secret's own characters), then `prfect_placeholder`, then `x`s to the original length. Tools that check a token's form still find one. In a session the proxy replaces any header carrying such a stand-in with the credential's own, on that credential's hosts. A session's placeholders (`prfect_placeholder_<hex>`) are never stand-ins.

Each move is written down, so a later `prfect restore` can put the secret back:

- **`moved.json`** in prfect's config folder (mode 0600) records the vault item, where the secret was (file and variable, host, or keychain item), how the vault's form maps back (`basic`: the password inside `login:password`), the stand-in left there, the machine and the time. It holds no secret.
- **The sealed credential's `from`** keeps the same, without the stand-in, so the vault knows too, even from another machine.

`prfect restore` moves a secret back. With no arguments it lists what was moved on this machine. `prfect restore <vault id | place>` names a credential, a file (`~/.netrc`), a variable, a host, `gh` or `git`; `--all` restores everything. It opens the vault item through your tab, which asks first, as `prfect download` does. It turns the item back into what was there (`basic`: the password from `login:password`), and swaps each stand-in for it. Files keep their permissions and keychain items keep their encoding. The secret reaches `security` on stdin, never on a command line. A place that no longer holds its stand-in is left alone, since you changed it after the move. The vault keeps its copy. The Mac app's audit screen lists the same moves under "Moved into prfect", each with **Move Back…**.

## GitHub: a token per repository, from an App

For GitHub's own scoping instead of prfect's, use a GitHub App. A user token (`gh auth`'s `gho_…`, or a classic PAT) can do everything you can, and GitHub has no API to narrow one. A **GitHub App** can be narrowed: with its private key, `POST /app/installations/{id}/access_tokens` mints a `ghs_…` token for the repositories and permissions you name, and it expires within an hour. So prfect keeps an App instead of your token:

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

## Where Touch ID happens: local, remote Mac, Linux

One rule covers every setup: **the broker runs where the agents run, and the approver runs where your finger is.**

| The Rex server (where agents run) | You're at | Touch ID comes from |
|---|---|---|
| your Mac, with a Touch ID sensor | that Mac | the broker's own approver: nothing to set up |
| a Mac mini, or a Mac without a sensor | your laptop | `prfect rex approve --host <server>` on the laptop (and `prfect login --remote` on the Mac mini, so it works while its screen is locked: DAEMON.md) |
| a Linux box | your Mac | `prfect rex approve --host <server>` on the Mac |
| anywhere | a machine without Touch ID | nobody: approve in your prfect tab |

- **The approver forwards like ssh-agent.** `prfect rex approve` holds a Secure Enclave key that needs Touch ID for every signature. It has Rex forward its socket into the server (`rex forward new -R ~/.prfect-approver.sock:…`) and stays running until Ctrl-C.
- **The broker picks an approver in order:**
  1. a forwarded approver, which wins when present (over prfectd's own vault app too: see DAEMON.md, "Controlled from another Mac");
  2. the server's own, only if that Mac can do Touch ID now. A Mac mini has a Secure Enclave but no sensor, so it would ask for the login password on its own screen, where nobody is looking. prfect checks first.
  3. none, and you approve in the tab.

  It checks every few seconds, so starting or stopping `prfect rex approve` mid-session works. The pane's header always names the approving Mac ("Touch ID on CW-LD4GQL399M-L") or says "approve in your tab".
- **Trust lives in the tab, and is per Mac.** Each approver key carries a certificate: its Mac's enrolled prfect device key signs it. The tab checks that against your account's devices, so the approving Mac has to have run `prfect login`. You allow "Touch ID on X" once, in the catalog dialog or in a dialog when X first turns up mid-session. After that, X approves for any session it's forwarded to, on a Mac mini or a Linux box. The trust is stored in that browser.
- **The approver signs approvals and nothing else.** It parses each request and refuses anything that isn't a prfect approval. It writes the Touch ID prompt's repository and duration from the signed message itself. The broker's description is shown, labeled as the broker's.
- **The cost is the same as ssh-agent forwarding.** Anything on the server running as you can reach the forwarded socket. It can't get a signature without your finger. It can't make one useful without the request's nonce, which only the broker and the tab hold. On Linux, though, a process running as the same user can read the broker's memory unless `kernel.yama.ptrace_scope` is 1 or more. If that matters, run agents as another user or in a container.

## Program status (OSC 7501)

prfect follows Rex's [Program Status Protocol](https://www.superlogical.com/rex/docs/build/program-status), revision 0.4. Charm's `x/ansi` encoder validates every report and cuts it to the protocol's limits.

- **Its own pane:** the root record, set through Bubble Tea's `View.ProgramStatus`. It's `blocked`/`auth` while something waits, with `progress` showing how much of the 3-minute wait has passed. Otherwise it's `idle`, with a message like "2 lent". It's cleared on exit.
- **The asking pane:** a child record per request, `prfect/<request>`, beside that program's own root record, never in place of it. Rex lists both: claude-code `working`, prfect `blocked`. Approval clears the record. Denial or timeout leaves it as `error` until you've seen it; Rex decides when that is. A blocked record goes away by itself if the program exits or the shell prompts again.
- **Reading, not just writing:** the broker reads the asking pane's root record through Rex's API (`com.superlogical.terminal.program_status`). That's how the dialog shows "claude-code" and what it said it was doing.

## What's already on the machine (prfect audit)

prfect only protects what's in the vault. An agent runs as you, so anything else on the machine is still within its reach. `prfect audit` lists what it can find:

- **Secrets in the environment and in shell startup files:** known token shapes (`ghp_`, `sk-ant-`, `AKIA`, …), and secret-looking names with literal values. It skips values computed at startup, such as `$(security …)`, and the terminal's and agent's own session tokens.
- **The files tools keep credentials in:** `~/.netrc`, `~/.git-credentials`, gh's `hosts.yml` when gh stores its token there in plain text, `~/.npmrc`, `~/.aws/credentials`, gcloud's credentials, Docker's `config.json`, `~/.kube/config`, and package-registry tokens. It also checks `.env` files under the current folder (`--dir`).
- **SSH private keys with no passphrase.**
- **Keychain items an agent could read without a prompt.** It reads `security dump-keychain -a`, which shows names and access lists, never secrets. An item counts when its access list lets a command-line tool decrypt it without asking (`/usr/bin/security`, git's credential helper) and its partition list admits that tool. gh's token is one. Wi-Fi passwords and other items that only macOS's own daemons can read don't count.
- **prfect's own device key, if it's a software file.**

It never prints a secret, only its kind and length, and it changes nothing. The Mac app keeps the last findings, shows them at once, and checks again in the background once they're a day old (or when you ask). Each finding comes with the `prfect add …` that moves it, or a note on why prfect can't lend it yet.

What it can't do:

- **Lend everything.** AWS keys sign each request instead of sending a header. Google Cloud, Docker registries and Kubernetes have their own credential protocols. SSH keys need an agent. For these the audit points at the better local practice (SSO, credential stores, Secure Enclave keys) until prfect has a helper for each.
- **Know every tool.** Browser sessions, a password manager's unlocked CLI, and tools it doesn't know about are still yours, and so the agent's too.
- **Fence the agent in.** Moving secrets out takes them off the machine. Keeping an agent from reading your home folder takes a sandbox: Claude Code's sandbox, another user account, or a container.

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

## One broker per machine, and an app

[DAEMON.md](DAEMON.md): prfectd is one broker per machine that every session talks to (`prfect daemon install`), each session with its own leases and proxy password. A macOS menu-bar app (`macos/`) handles approvals with Touch ID, leases, adding credentials, the audit and remote hosts. The pane becomes an optional view (`prfect rex up --pane`). Everything on this page still works without it: when prfectd isn't running, `prfect rex up` opens the per-session pane as before.

## Next: other hosts, and the tailnet

Rex reaches other hosts (`rex -S devbox`) over SSH or its own built-in Tailscale node, `<host>-rex.<tailnet>.ts.net`. Two ways to bring the broker along, in order:

1. **Ride Rex's connection, like `rex forward ssh-agent` does** (next to build). The broker stays on the Mac with the Secure Enclave device key. `rex -S devbox forward share` exposes its proxy port on the devbox's 127.0.0.1, and `rex forward new` carries the control socket. `prfect rex up --on devbox` would set that up, `rex cp` the CA bundle over, and print the devbox panes' variables. An agent on the devbox gets placeholders, and the secret never leaves your laptop. There's no second tailnet node to approve, and no new trust: Rex already authenticates that link.
2. **Its own tailnet node, the way Rex runs one** (`tsnet`, `prfect-<host>.<tailnet>.ts.net`). This is for a broker that outlives a session: a team's custodian (TAILSCALE.md, step 3). `WhoIs` names the calling node and user, grants become policy, and a gateway in base-URL mode serves `https://prfect-<host>.ts.net/<host>/…` with a certificate everyone already trusts, so remote tools need no CA. It would sit behind a build tag, so the default CLI doesn't carry the Tailscale dependency. Both TAILSCALE.md rules still apply: tailnet identity decides who is connecting, never what gets decrypted, and anything Tailscale can approve on its own is switched on per item, where you can see it.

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
- **Narrower leases, picked in the dialog.** A credential's own limits are built ([LIMITS.md](LIMITS.md)). A lease could narrow them further: "read only, for an hour", from a credential that can do more.
- **A sealed audit trail.** Every lease, with its pane, reason and request count, sealed to the account key in the vault (TAILSCALE.md, step 2).
- **A Lua companion.** An `init.lua` action bound to a key that opens the broker pane, and a `rex.on("terminal.program_status_changed")` hook that focuses it when a pane blocks on `auth`.
