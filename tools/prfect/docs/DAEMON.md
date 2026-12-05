# prfectd and the prfect app: plan

Status: plan, not built. It follows the prototype in [REX.md](REX.md): a broker per Rex session, in a prfect pane.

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

**Process.** `prfect daemon` runs one proxy, one control socket and one catalog per vault server. `prfect daemon install` makes it a launchd LaunchAgent (`~/Library/LaunchAgents/…prfectd.plist`, KeepAlive) on macOS, or a systemd user unit on Linux. On macOS, the app registers it instead, with `SMAppService`.

**Sessions.** A session is the unit leases belong to, as today.

- A Rex session is keyed by its session id. It ends when Rex says the session is gone: the daemon polls `rex session ls`, or subscribes to Rex's events if it can.
- A plain terminal or a Claude Code session outside Rex is keyed by an id the hook makes. It ends after an idle timeout, or when its process tree exits.
- Each session gets its own proxy password. The proxy's Basic-auth user and password are already how the broker tells requesters apart (`Proxy-Authorization`), so a session's variables can only use that session's leases. A leaked `HTTPS_PROXY` reaches one session, not the machine.

**What moves from `broker.go`.**

- The `broker` struct becomes per-session state inside the daemon: leases, pending requests, events, strict mode and approver.
- The proxy, CA and catalog become shared.
- `gated` looks up the session from the proxy credentials, then runs as it does today.
- Pane lookup (process → tty → Rex block) is unchanged.

**Control socket.** `configDir()/prfectd.sock`, mode 0600, JSON over HTTP like today's broker control API. The endpoints:

- `/v1/env?session=…`: the variables. Registers the session on first use.
- `/v1/want`
- `/v1/status`
- `/v1/revoke`
- `/v1/events`: a stream, for the app and the pane.
- `/v1/answer`: an approval from the app or pane, signed like today's pane approvals.

**Hooks stay almost the same.**

- `prfect rex env` and the shell and Claude hooks ask the daemon instead of a per-session socket.
- `prfect rex up` becomes "make sure the daemon runs; open a pane if asked".
- `--start` and background windows go away.

**The catalog is fetched once per daemon start, then on demand.** The tab already shares it silently with a trusted device. A credential added in the tab or with `prfect add` triggers a refresh: the tab sends a message over the pairing, or `prfect add` tells the daemon.

## Approvals

A request that needs a secret is held, as today, and offered to every surface at once. The first answer wins, as the pane and the tab race today.

1. **The app:** a notification with Approve 15 min / 1 hour / session / Deny. Approving asks for Touch ID, then the app's Secure Enclave key signs the approval message (`approvalMsg`, unchanged).
2. **The pane,** if one is open: the same keys and the same Touch ID path as today, as a daemon client.
3. **The tab dialog.**

**The tab still releases the secret.** Only the tab can decrypt the vault, so the approval is checked and the secret is sent through the tab, exactly as pane approvals work now. The tab trusts the app's approver key like any approver: it's vouched for by the device key, and you allow it once per Mac. Moving decryption out of the tab is phase 5.

## The macOS app

A SwiftUI menu-bar app (`MenuBarExtra`) that bundles the `prfect` binary and registers prfectd.

- **Menu:** each session with its live leases and time left, revoke buttons, and waiting requests at the top.
- **Approval:** a notification, with actions, for the quick case. A window for the detail: the request, the agent's reason, the repository and what pinning covers. Touch ID via `LAContext` before the Enclave key signs. The key's access control requires biometry, so a click alone can't approve.
- **Add a credential:** the `prfect add` presets as a form, sealed by the bundled binary.
- **Audit:** `prfect audit --json`, shown as a checklist with a Move button per finding. Moving starts as running the suggested command after you confirm.
- **Remote hosts:** a list of Rex hosts to approve for. The app keeps `rex forward` running for each, replacing `prfect rex approve` in a terminal.
- **Settings:** strict mode, default lease length, launch at login.

Distribution needs a Developer ID-signed, notarized app, which `SMAppService`, notifications and the Keychain all want. Homebrew cask, or a download from the vault server.

**Linux** gets prfectd as a systemd user service, with no app at first. The tab and the pane remain the surfaces there, and a remote Mac's app can approve through the forwarded socket.

## Security notes

- **The daemon runs as you,** like the per-session brokers. It holds lent secrets in memory while leases are live. A same-user process could read its memory on Linux with `ptrace_scope=0`, and on macOS only with debugging rights. That's no worse than today.
- **One process, many sessions.** A bug in session routing could lend one session's lease to another. Tests must cover that session A's credentials never get session B's lease, and that a request with no valid session password gets nothing.
- **The control socket is 0600** and checks the peer's uid. Anything running as you can still call it, as with today's per-session socket. Approvals still need Touch ID or the tab.
- **Restarting the daemon drops every lease,** as closing the pane does today. That's the safe default.

## Phases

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
   - This is the big trust change: the app holds the account key while unlocked. It needs its own review.

## Open questions

- **Sessions outside Rex.** How should a plain terminal or an IDE terminal be keyed and ended? Options are the process tree, or an idle timeout. Possibly they shouldn't be supported in phase 1 at all.
- **More than one vault server per machine.** One daemon per server, or one daemon with several catalogs?
- **The tab during phases 1–4.** It must stay open and unlocked for secrets. Should the app say so, and open it, when it's needed?
- **Where approval policy lives.** Defaults like "always 1 hour for this repository" could live in the daemon, the app or the tab. The tab is the only place that can't be changed by something running as you.
