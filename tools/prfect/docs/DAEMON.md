# prfectd and the prfect app

Status (Dec 2026): phases 1–4 are built; phase 5 isn't. It follows the prototype in [REX.md](REX.md): a broker per Rex session, in a prfect pane, which still works when prfectd isn't running.

## Using it

```
prfect daemon install          # prfectd at login (launchd, or a systemd user unit)
prfect daemon connect          # your tab shares the credential list (once a trusted device: silently)
prfect rex hook zsh --install  # or bash, then open a new Rex pane
prfect rex hook claude --install
prfect rex hook codex --install # review in /hooks on next launch
prfect daemon status           # every session, what it holds, what waits
prfect rex up --pane           # optional: this session's prfect pane, as prfectd's client
```

In the Mac app, use **Shells & Agents** to install or remove individual hooks. [Choose a hook](REX.md#use-it) for your workflow.

Or build the app, which runs prfectd itself (it registers its LaunchAgent the first time it opens):

```
tools/prfect/macos/build.sh    # build/prfect.app, ad-hoc signed; PRFECT_SIGN_ID / PRFECT_NOTARY_PROFILE to ship it
```

| Code | What |
| --- | --- |
| `daemon.go` | prfectd: sessions, the shared proxy and CA, the catalog, the approver, the control socket, the `prfect daemon` commands |
| `daemon_install.go` | `prfect daemon install` / `uninstall` |
| `pane.go` | `prfect rex pane`: the TUI (tui.go) drawn from `/v1/events`, a mirror of the session, its keys sent to `/v1/answer` and `/v1/revoke` |
| `peercred_*.go` | the control socket's uid check |
| `macos/` | the SwiftUI menu-bar app, which drives the bundled `prfect` (`daemon events`, `daemon answer`, …) |
| `daemon_test.go`, `e2e.mjs` 3b4d | session isolation, refresh, reaping, events; the real tab approving through prfectd |

## Why

Today every Rex session runs its own broker in its own pane. That works, but:

- **Every session needs a step.** You run `prfect rex up`, or install the Claude hook with `--start`. The hook then opens a pane in a background window, because Rex can't run a pane without showing it.
- **The pane is the only control surface.** Approving, seeing what's lent and revoking all happen in a terminal pane, one per session, or in the browser tab.
- **Each broker is separate.** Each has its own proxy, CA and catalog fetch, and none of them sees the others.

The goal: one broker per machine that every session talks to. Approvals and status move into a native app, and the pane becomes optional.

## The shape

```
 agent ──HTTPS_PROXY──▶ prfectd (one per machine) ──▶ api.github.com …
   │                     │  sessions, leases, catalog
   │                     │  control socket
   │       ┌─────────────┼──────────────┬──────────────┐
   │       ▼             ▼              ▼              ▼
   │   prfect app     prfect pane    vault tab     forwarded approver
   │   (macOS menu    (optional TUI, (decrypts;    (the app on the Mac
   │    bar: approve, a client of    releases      you're at, for a
   │    Touch ID, add, the daemon)   secrets)      remote prfectd)
   │    audit)
   └── prfect want / rex env / hooks ──▶ control socket
```

The rule from REX.md still holds: **the broker runs where the agents run, and the approver runs where your finger is.** On a Mac you sit at, the app is both. On a Mac mini or a Linux box, prfectd runs there, and the app on your laptop approves through the forwarded socket we already have (`prfect rex approve`).

## prfectd

**Process.** `prfect daemon` runs one proxy, one control socket and one catalog, for one vault server (`--server`, or `prfect daemon config --server`, which the app's LaunchAgent relies on). A second prfectd exits cleanly, so launchd doesn't restart it. `prfect daemon install` makes it a launchd LaunchAgent (`~/Library/LaunchAgents/…prfectd.plist`, KeepAlive) on macOS, or a systemd user unit on Linux. On macOS, the app registers it instead, with `SMAppService`.

**Sessions.** A session is the unit leases belong to, as today.

- A Rex session is keyed by its session id. It ends when Rex says the session is gone: the daemon polls `rex session ls`, or subscribes to Rex's events if it can.
- A plain terminal or a Claude Code session outside Rex is keyed by a name: `$PRFECT_SESSION`. The Claude hook uses `claude:<its session id>`. It ends after `--idle` (8 hours) without a request; its password is kept, so a shell that still has its variables starts it again.
- Each session gets its own proxy password. The proxy's Basic-auth user and password are already how the broker tells requesters apart (`Proxy-Authorization`), so a session's variables can only use that session's leases. A leaked `HTTPS_PROXY` reaches one session, not the machine.

**What moves from `broker.go`.**

- The `broker` struct becomes per-session state inside the daemon: leases, pending requests, events, strict mode and approver.
- The proxy, CA and catalog become shared.
- `gated` looks up the session from the proxy credentials, then runs as it does today.
- Pane lookup (process → tty → Rex block) is unchanged.

**Control socket.** `configDir()/prfectd.sock` (`$PRFECT_DAEMON_SOCK` to move it), mode 0600, and it checks the peer's uid. JSON over HTTP like the session broker's control API, which it reuses per session: `?session=`, or `"session"` in the body, says which.

- `/v1/env?session=…`: the variables, with `PRFECT_SESSION`. Registers the session on first use; 503 while there's no catalog, so the hooks export nothing.
- `/v1/want`, `/v1/status`, `/v1/revoke`: as the session broker's. `/v1/status` without a session is the whole snapshot; `/v1/revoke` also takes a lease `key`, or `all`.
- `/v1/events`: newline-delimited JSON snapshots (`daemonSnapshot`), on each change and every 15 s, for the app and the pane.
- `/v1/answer`: `{session, key, ttl}`. A deny goes as is; an approval is signed by prfectd's approver after Touch ID, exactly as a pane keypress is. A call to the socket alone can't approve.
- `/v1/connect`: fetch the catalog again (`online`: only from an open tab). `/v1/end`: end a session.

`<socket>.gen` exists only while prfectd has a catalog, and changes when the variables would (a restart, a credential added or changed). The shell hooks look for prfectd's socket first, then the session's own broker.

**Hooks stay almost the same.**

- `prfect rex env` and the shell and Claude hooks ask the daemon instead of a per-session socket.
- `prfect rex up` becomes "make sure the daemon runs; open a pane if asked".
- `--start` and background windows go away.

**The catalog is fetched once per daemon start, then on demand.** At start, and every minute until it has one, prfectd asks only a tab that's already open; the tab shares it silently with a trusted device. `prfect daemon connect` (or the app's button, or `prfect rex up`) may open the tab. `prfect add` tells prfectd to fetch again. A refresh keeps the placeholders and leases of credentials that didn't change, ends the leases of ones that changed or are gone, and adds a CA if there are new hosts: a host's leaf comes from the oldest CA that covers it, so programs that trusted only the old CA keep working. (Not built: the tab telling prfectd when you add a credential there. Run `prfect daemon connect`.)

## Approvals

A request that needs a secret is held, as today, and offered to every surface at once. The first answer wins, as the pane and the tab race today.

1. **The app:** a notification with Approve 15 min / 1 hour / session / Deny, and the same in the menu and a detail window. Approving asks for Touch ID, then the Secure Enclave approver key signs the approval message (`approvalMsg`, unchanged). As built, prfectd holds that key (the same `rex-approver.json` a pane uses, through the bundled `prfect-se`), so the app, the pane and `prfect daemon answer` all go through `/v1/answer`, and the tab already trusts it for this Mac. Moving the key into the app would let the app check what it signs itself; it isn't needed for the trust model.
2. **The pane,** if one is open: the same keys and the same Touch ID path as today, as a daemon client.
3. **The tab dialog.**

**The tab still releases the secret.** Only the tab can decrypt the vault, so the approval is checked and the secret is sent through the tab, exactly as pane approvals work now. The tab trusts the approver key like any approver: it's vouched for by the device key, and you allow it once per Mac. prfectd offers it with the catalog, and the tab echoes it back if you already allowed it. Moving decryption out of the tab is phase 5.

## The macOS app

A SwiftUI menu-bar app (`MenuBarExtra`, macOS 14+) that bundles the `prfect` binary and registers prfectd. It speaks to prfectd only through that binary (`prfect daemon events` for the state, `daemon answer`, `revoke`, `end`, `connect`, `add`, `add-sources`, `audit --json`), so the protocol lives in one place.

- **Menu:** a native status-item menu. Waiting requests first, each a submenu with its answers; then each session with its leases, to revoke; then the window.
- **Window:** a sidebar app, like Tailscale's: Requests, Sessions, Credentials (with New Credential, ⌘N), Audit, Remote Hosts and Activity. The app is in the Dock only while it's open.
- **Your tab:** where the tab has to answer (sharing the list, or an approval without Touch ID), the app brings the tab forward: the browser it answered from, through Apple Events, or the vault's address if no tab is found.
- **Approval:** a notification, with actions, for the quick case. A window for the detail: the request, the agent's reason, the repository and what pinning covers. Touch ID via `LAContext` before the Enclave key signs. The key's access control requires biometry, so a click alone can't approve.
- **Add a credential:** a sheet in three steps.
  - **Pick a service.** What `prfect audit` found on this Mac comes first (your gh login, git's, a `.netrc`, a key in your shell files, an AWS profile, gcloud's login), then the services by kind: AI models, code and packages, cloud, and signed tokens or any other API.
  - **A form for its kind.** A pasted key gets a hint when it doesn't look like the service's (an OpenAI key that doesn't start with `sk-`). AWS offers your profiles. Google offers your gcloud login or a service account key file, and shows whose it is. JWT takes the key file, works out the algorithm, fills in App Store Connect's settings, and takes the key ID from an `AuthKey_<id>.p8` name. Below the form, **How agents get it** says what agents see, where the secret goes, and whether a certificate is involved.
  - **Done**, with what `prfect add` said: where a key still is, and that prfectd has it.

  The bundled binary does the work, as `prfect add …`. The secret goes on its stdin; it reads a key file, a profile or a login itself. A move from your shell's variables runs in your login shell. `prfect add-sources --json` (hidden) says what's on this Mac, never a secret, along with the presets' hosts and variables. `prfect.app --tour-add-credential <dir>` renders every step to PNGs, light and dark, without adding anything.
- **Classifiers** ([CLASSIFY.md](CLASSIFY.md)): each request's program, agent and repository are looked at before a lease is given, and a request asks only when something's off. The app shows why, doesn't answer such a request under an unlock, shows credentials that need you to sign in again (`prfect relogin`), and lists the repositories you allowed.
- **OAuth** ([OAUTH.md](OAUTH.md)): for an `oauth` credential (`prfect add oauth <url>`, an MCP server), prfectd refreshes short-lived access tokens from the sealed refresh token, and seals a rotated one in its place (`prfect oauth-reseal`).
- **Audit:** `prfect audit --json`, shown as a checklist with a Move button per finding. Moving runs the suggested command in your login shell after you confirm.
- **Controller views.** The Credentials host picker shows each connected daemon’s catalog, including the host’s own lease holders. A controller with no local catalog opens the first available catalog. Adding a credential and signing in again are local actions. Sessions groups entries by host and shows idle or unreachable hosts even when no sessions are active. A session starts when a shell or agent asks prfect for credentials.
- **Remote hosts:** a list of Rex hosts to approve for, picked from the hosts Rex knows (`prfect rex hosts`) or typed. This Mac needs no prfectd of its own for this: with a host followed, Requests and Sessions show that host's. A forward whose client was killed (it shows *away*, then *orphaned*) keeps the approver socket bound on the host; `prfect rex approve` closes it first, but only an orphan, or this Mac's own *away* forward whose approver socket here is dead, so another Mac's approver is never taken. The app keeps `rex forward` running for each, replacing `prfect rex approve` in a terminal. The same forward brings the host's prfectd socket back (`-L`, to `remote/<host>/prfectd.sock` in prfect's config folder), so the host's sessions and requests show in this Mac's menu, window and notifications, and answering one goes back to that prfectd, which signs it with Touch ID here. `prfect daemon status --host <host>` (and `events`, `answer`, `revoke`, `end`) does the same from a terminal. See "Controlled from another Mac" below.
- **Settings:** the vault server and strict mode (`prfect daemon config`), prfectd at login (`SMAppService`; left alone if `prfect daemon install` made one), restart, and the Claude hook and agent skill. Not built: a default lease length.

Distribution needs a Developer ID-signed, notarized app, which `SMAppService`, notifications and the Keychain all want. Homebrew cask, or a download from the vault server.

**Linux** gets prfectd as a systemd user service, with no app at first. The tab and the pane remain the surfaces there, and a remote Mac's app can approve through the forwarded socket.

## Security notes

- **The daemon runs as you,** like the per-session brokers. It holds lent secrets in memory while leases are live. A same-user process could read its memory on Linux with `ptrace_scope=0`, and on macOS only with debugging rights. That's no worse than today.
- **One process, many sessions.** A bug in session routing could lend one session's lease to another. Tests must cover that session A's credentials never get session B's lease, and that a request with no valid session password gets nothing.
- **The control socket is 0600** and checks the peer's uid. Anything running as you can still call it, as with today's per-session socket: including asking for another session's variables (`/v1/env?session=…`), and so its password. Per-session passwords keep a session's variables, leaked or mixed up, from reaching another session's leases; they don't stand against a hostile process running as you, which could always read another pane's environment. Approvals still need Touch ID or the tab.
- **Which pane asked** is the proxy user name (`rex-<block>`), as today: a session can claim another session's pane label. It changes what the dialog says, never whose leases a request uses.
- **Restarting the daemon drops every lease,** as closing the pane does today. That's the safe default.

## Phases

Phases 1–4 are built, with the notes above; phase 5 isn't.

1. **prfectd core.**
   - Extract per-session state from `broker`, and share the proxy and catalog.
   - Session passwords; the control socket; `prfect daemon` and `daemon install` (launchd and systemd).
   - Hooks and `want` talk to the daemon.
   - The tests: the broker tests run per session, and a cross-session isolation test.
2. **The pane as a client.**
   - `prfect rex pane` renders the TUI from `/v1/events` and answers through `/v1/answer`. `rex up` opens it only if asked.
   - The per-session `rex serve` goes away or wraps the daemon.
   - The e2e flows move to the daemon.
3. **The app, MVP.**
   - Menu bar, live sessions and leases, revoke.
   - Approvals by notification with Touch ID; the tab trusts the app's approver.
   - Registers prfectd.
4. **The app, setup.**
   - Add a credential, the audit with Move, and remote hosts (the managed `rex forward`).
   - The setup guide's checklist moves into the app.
5. **The app unlocks the vault.**
   - Passkey sign-in with the PRF extension through `ASAuthorization` (macOS 15+). The app then decrypts and releases secrets itself, and the tab becomes optional.
   - This is the big trust change. The design is in [VAULT-APP.md](VAULT-APP.md), for review: the Mac keeps its own copy of each credential sealed to Secure Enclave keys, so day to day no usable vault key is in memory, and the master key exists only for milliseconds at a refresh.

## Decisions, and what's still open

- **Sessions outside Rex:** a name (`PRFECT_SESSION`) and an idle timeout. The Claude hook names its session; a plain terminal sets the variable itself. The shell hooks stay Rex-only.
- **One vault server per prfectd.** Several would be several catalogs in one daemon; nobody needs it yet.
- **The rex serve pane stays.** Without prfectd, `prfect rex up` opens it as before; with prfectd, `rex up` uses prfectd and `--pane` opens the client pane.
- **Still open: the tab during phases 1–4.** It must stay open and unlocked for secrets. The app says when prfectd has no catalog, and offers to open the tab; it doesn't yet say when a request is waiting on a closed tab.
- **Still open: where approval policy lives.** Defaults like "always 1 hour for this repository" could live in the daemon, the app or the tab. The tab is the only place that can't be changed by something running as you.
- **Not built:** the app in the release workflow (it needs the Developer ID secrets: `build.sh` takes `PRFECT_SIGN_ID` and `PRFECT_NOTARY_PROFILE`), and notifications from a Linux prfectd.

## Controlled from another Mac

A machine can be both: the Mac you sit at some days, and a Rex host you reach from your laptop on others (a Mac mini with the app and its vault). Its requests should go to wherever you are.

- **A forwarded approver means you're elsewhere.** While a Touch ID approver your tab has allowed is forwarded in (`prfect rex approve --host`, or Remote hosts in the app on the Mac you're at), prfectd sends requests to that Mac: its Touch ID, the secret from your tab. This machine's own vault app steps aside until the forward goes, since its prompt would appear on a screen nobody's looking at. That is what went wrong before: a Mac mini's app held every request for its own vault while you were on your laptop, and each one waited three minutes and failed.
- **Each side says so.** The snapshot carries `controlled_from`; the app on the controlled machine shows "Controlled from <Mac>" in its menu and under Remote Hosts, and the Mac in control lists the host with its prfectd's sessions, leases and requests.
- **A locked Mac can't lend anything.** Its device key is `WhenUnlockedThisDeviceOnly`, so every question to your tab fails to sign while its screen is locked (`-25308`), and a Mac mini nobody sits at is locked most of the time. prfectd watches the lock (`ioreg`'s `CGSSessionScreenIsLocked`, `lock.go`) and puts `locked_since` in its snapshot, and a question waits for the unlock instead of failing. The Mac you're at says so: the host's row under Remote Hosts, a line on each of its requests, "Unlock <host>" in the menu, and one notification per lock while something waits on it. A failed question about an approver is asked again in 30 seconds; only your tab's no refuses it.
- **SSH keys go through prfect too** (`sshagent.go`, SSH.md). Each session's panes get prfect's SSH agent in front of the agent ssh would use for github.com (Secretive, here), and each key's use for a destination waits for Touch ID like a credential, in the same list of waiting requests.
- **A remote key covers the lock while you're in control** (`remotekey.go`). `prfect login --remote` gives the Mac a second Secure Enclave key, enrolled as a device of its own and made `AfterFirstUnlockThisDeviceOnly`: it signs while the screen is locked, once someone has unlocked the Mac since it booted. prfect signs with it only while the screen is locked *and* a forwarded approver is connected; otherwise it uses the device key and waits for an unlock, as above, so a Mac nobody controls keeps the lock. A question already waiting goes ahead as soon as the approver connects (`waitSigner`). While the remote key covers the lock, the snapshot leaves `locked_since` out and sets `remote_key`, so the Mac you're at doesn't tell you to go unlock it. The key changes little: it proves the request comes from this Mac, never opens a secret by itself, and each request still needs your OK in the tab or Touch ID on the Mac in control. Your tab labels it "remote key" (the label is in the device record your vault MACs, so the server can't change it), and never offers to auto-approve for it. `prfect audit` lists it; `prfect logout --remote` removes it.
- **Still to do.** Presence: the controlled machine can't yet tell you've come back to it while the forward is still up (Rex knows which client typed last, but doesn't say; the Mac's idle time is a stand-in). And this Mac's vault answering a remote host's requests itself, without the tab: the secret would be sealed to the host's enrolled device key and signed by this Mac's approver key, since over a forward the vault's code-signature check sees Rex, not the app.

