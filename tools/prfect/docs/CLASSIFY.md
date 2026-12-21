# Classifiers: lend by default, ask when something's off

prfect used to have two settings for a credential in a Rex session: lent silently while your tab is unlocked, or "require approval", which asks every session. The first is easy to live with and blind; the second is careful and wears you out. The classifiers sit between them. **A credential is lent without asking by default, and prfectd asks you only when something about the request looks off.** "Always ask" (`require_approval`) still always asks.

The same interface answers a second question: **what will this session want?** A session that starts in a repository where the last few sessions used your gcloud login is told, up front, when that login has expired, instead of an agent finding out halfway through a task.

`classify.go` has the interface, `proc.go` reads processes, `memory.go` keeps what's learned, `health.go` handles expired credentials and `prfect relogin`, and `agent_report.go` handles Claude Code's hook.

## Who's asking

Every request that needs a *new* lease is looked at first. prfectd finds the process at the other end:

| How the request came | How the process is found |
| --- | --- |
| The proxy (`HTTPS_PROXY`) or a base URL | The client's end of the loopback connection. macOS: `lsof -iTCP@<client>` (~40 ms; netstat's pid column would be faster, but macOS leaves the TCP table out unless a shell runs it). Linux: `/proc/net/tcp` gives the inode, then `/proc/*/fd`. |
| A pane's gh socket, `prfect want` | `LOCAL_PEERPID` (macOS) or `SO_PEERCRED` (Linux) on the Unix socket. |

Then its chain of parents, up to launchd or init. For each process: name, executable, arguments, folder, controlling terminal and start time, from `kern.proc.pid`, `kern.procargs2` and `proc_info` (or `/proc`). It also gets a few environment variables, from a fixed list that holds no secrets (`CLAUDECODE`, `DYLD_INSERT_LIBRARIES`, `REX_BLOCK`, …). On macOS it also records who signed the executable, from `codesign -dv` (cached per file until the file changes). Linux has no signatures, so a root-owned file you can't write counts as "system".

`prfect classify [pid]` shows all of this for any process; with no argument, for the one that ran it. Nothing is lent or remembered.

```
$ prfect classify
zsh under Claude Code (asks before running commands)
   95046 zsh · part of macOS
   95065 claude · signed by Anthropic PBC [Claude Code]
    1113 zsh · part of macOS
    1091 rex · signed by Superlogical, Inc.
  source vanpelt/sparky
· zsh is part of macOS
· Claude Code started it (signed by Anthropic PBC)
· Claude Code asks before running commands (Claude Code's default)
prfect would lend without asking
```

## Signals

Each classifier returns clues at one of three levels: **info** (worth showing, changes nothing), **caution**, and **ask**. A request asks you if any clue is at the ask level, or if two are cautions.

| Clue | Level | When |
| --- | --- | --- |
| `temp-binary` | ask | The program runs from `/tmp`, `$TMPDIR`, `~/Downloads` or a cache folder. (Note that `go run` and `go test` binaries live there.) |
| `injected` | ask | `DYLD_INSERT_LIBRARIES` or `LD_PRELOAD` is set: other code is loaded into it. |
| `agent-bypass` | ask | Its agent runs commands without asking you: `--dangerously-skip-permissions`, `--permission-mode bypassPermissions`, `defaultMode` in Claude's settings, Codex's `--yolo` / `--dangerously-bypass-approvals-and-sandbox` / `approval_policy = "never"` with `danger-full-access`, or the mode Claude's hook reported. |
| `agent-impostor` | ask | It says it's Claude Code or Codex, but a different developer signed it. |
| `other-pane` | ask | Its proxy user names a Rex pane, but nothing in its chain uses that pane's terminal. |
| `repo-new` | ask | A per-repository credential (a GitHub token or App, an SSH key) for a repository other than the one the session started in, the first time from there. See below. |
| `unsigned` | caution | Not signed by a developer, and not somewhere a package manager installs (Homebrew, Nix, mise, nvm, Cargo, `go install`, uv, …). |
| `fresh-binary`, `fresh-script` | caution | The executable, or the script an interpreter runs, was written in the last 15 minutes. |
| `temp-script` | caution | An interpreter runs a script from a temporary folder. |
| `first-use` | caution | This program has never been lent this credential before. |
| `no-terminal` | caution | It names a pane, but nothing it descends from has a terminal. |
| `detached` | caution | Its parent has exited (`nohup`, `&`, `disown`). |
| `unknown-process` | caution | prfectd couldn't tell which process asked. |
| `signed`, `packaged`, `agent`, `agent-mode`, `agent-command`, `seen`, `repo-home`, `repo-linked`, `no-agent`, `inline-code` | info | Reassurances, shown in the approval so you can see why the rest was fine. |

These are clues, not proof. A program running as you can start itself under Claude Code, set a variable, send its own hook report, or wait for a lease another program got. The classifiers aren't there to stop a determined local attacker; the vault, leases and host pinning do what can be done about that. What they catch is the ordinary trouble: an agent told to ask nothing, an agent that was talked into running something it just wrote, a session that wandered into another repository, or a tool you didn't expect reaching your API keys. In those cases you're asked once, with the reason, and the lease you give covers the rest of the session.

The classifiers run once per new lease, not on every request. A lease that already exists covers whoever uses it, which is a known gap (see "Next").

### Claude Code's live mode

Flags and settings say how Claude Code *started*, but you can change its mode while it runs (shift-tab, `/permissions`, auto mode). `prfect rex hook claude --install` therefore also adds a `PreToolUse` hook for Bash. Before each command, Claude Code passes the hook its `permission_mode` and the command. The hook (`prfect rex hook claude --report`) sends both to prfectd, keyed by Claude's pid and start time, and prints nothing. The hook has a 500 ms budget and never blocks Claude Code. The command is redacted: long random-looking strings become `ghp_…`. When the command a moment later asks for a credential, the classifier knows the mode it ran in and shows the command: "Claude Code's last command: `gh pr create --title …`".

## Repositories

A session works in the repository it started in. Its source is the repository of the agent's folder, or else the folder of the program asking, or else the pane's, or else the first repository it asked for. A shell that runs `prfect rex env` also passes its folder.

- A request for that repository: lent, as before.
- The first request from a session in `vanpelt/sparky` for `vanpelt/other`: you're asked ("the session started in vanpelt/sparky and now wants vanpelt/other: allowing it lets later sessions from vanpelt/sparky reach it too").
- Once you allow it, prfectd remembers the link `vanpelt/sparky → vanpelt/other`. From then on, sessions that start in sparky reach `other` without asking. The link only works from sparky; a session from elsewhere still asks.

`prfect classify --memory` lists the links, and `prfect classify --forget "vanpelt/sparky vanpelt/other"` removes one (or every link from a source, if you leave out the second repository). The app's settings show them too.

## What a session will want

`memory.json` (in prfect's config folder, 0600) keeps the last 100 sessions: where each started and which credentials it was lent. When a session's source becomes known, the session classifier reads the last five sessions from the same repository. Any credential at least half of them used is "likely":

- If the credential is healthy: an info line in the session's log, and a `suggest` entry in the snapshot.
- If it has stopped working: a caution with `action: "relogin"`. The app shows "Sign In Again" on the session, and posts one notification when the session starts.

## Short-lived credentials

Some credentials expire on their own. A gcloud login lasts as long as your organization's session control allows (often 12 to 16 hours), and then Google answers refreshes with `invalid_grant` / `invalid_rapt`. A gh login can be revoked. prfectd now notices when a service refuses a credential it lent:

- **Google:** the token endpoint refuses a refresh. For a user login, the fix is to sign in again. For a service account, the key was disabled or replaced, so add a new one.
- **Any API:** a 401 to a request that carried a lent secret. For a gh login (`gho_`), the fix is to sign in again. For anything else, prfectd says the secret may have been revoked.

Each problem is kept in `health` (in the snapshot, and in `prfect classify --memory`) with a hint, and cleared the next time the credential works or once the vault no longer has it.

**`prfect relogin <credential>`** runs the sign-in for you. You still click through it in your browser:

- **Google:** runs `gcloud auth application-default login`. Then it seals the new login under the old one's name and project, with `"replaces": <old id>`, and removes the file gcloud wrote (`--keep-file` keeps it). Only the vault holds the login afterwards.
- **GitHub:** runs `gh auth login --web`, then moves the new token in, as `prfect add github --from-gh --replaces <id>` would.

`prfect add` can't overwrite an item: devices can only add items, never change them. So the new item says which one it replaces. When your tab shares the catalog, it leaves out an item that another item `replaces`, as long as both have the same name. That way a credential can't hide an unrelated one. The old item stays in your vault until you delete it.

## The approval

When the classifiers want you asked about a credential that doesn't require approval, the approval carries their reasons:

- **Your tab:** the `open` message carries `ask`, `who` and `reasons`. The dialog shows "Why prfect asks" (the ask and caution clues), then the program and its reassurances. A tab without this code lends as before.
- **The Mac app's vault:** `waitSnap.verdict`. The app doesn't answer a request with `ask` under an unlock; it waits for Touch ID.
- **The prfect pane:** the request's detail lists the reasons, and Rex flags the pane with them.
- **The log:** "asking for GitHub · acme/other, because …", or, when it lends, who it lent to ("gh under Claude Code (asks before running commands) in “shell”").

## Ideas for more signals

These would fit the same interface. Each is a classifier that returns clues.

- **The command, not just the program.** The Claude hook already sends the command. A classifier could flag `curl … | sh`, base64 blobs, or writes to `~/.ssh`, or ask the model itself whether the command matches what the user asked for.
- **Where the response goes.** A credential used for an API, followed within seconds by a new connection from the same process to a host that's in no catalog. That's the shape of exfiltration.
- **Rate and shape.** A lease normally sees a few requests a minute to a few paths. A burst of hundreds, or a sweep of `/repos/*`, could re-ask, even under a lease.
- **Per-requester leases.** The gap above: a lease could note which programs used it, and re-classify a new program that rides it.
- **Network sandboxes.** Codex's sandbox and Claude's sandbox both have network modes. A request from inside one is information.
- **Code signing for interpreters.** A script under a signed interpreter is only as good as the script. Hash it, and remember scripts by content rather than by path.
- **Org policy.** A team could ship rules alongside its credentials, e.g. "production credentials always ask", or "never lend to an agent in bypass mode".
- **Time and place.** A request at 3 a.m. from a session you started at noon, or from a Mac whose screen is locked.

## Next

- The classifiers don't look at SSH keys yet (`decideSSH`); their approval works as before.
- OAuth refresh tokens that rotate (GitHub App user tokens, `ghr_`) need prfectd to re-seal the new refresh token after each use. `replaces` is the piece that makes that possible.
- Repository links are per Mac (`memory.json`). Shared links between Macs could ride the vault, sealed like everything else.
