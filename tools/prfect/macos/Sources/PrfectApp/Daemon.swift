import Foundation
import Observation

/// prfectd, as the app sees it: the latest snapshot from `prfect daemon
/// events`, and the actions it can take. Approvals go to prfectd, which
/// signs them with the Secure Enclave key after Touch ID; the tab checks the
/// signature. So nothing here can approve by itself.
@MainActor @Observable
final class Daemon {
    var snapshot: Snapshot?
    var connected = false
    var problem: String?
    var busy: String?       // what's running now, for the menu
    var flash: String?      // the outcome of the last action

    /// Called with each request prfectd starts waiting on (notifications).
    var onNewRequest: ((Session, Request) -> Void)?
    /// Called with each request that stops waiting.
    var onRequestGone: ((String) -> Void)?
    /// Called once a lock (locked_since) has something waiting on it, and
    /// with false when the host is unlocked or nothing waits any more.
    var onNeedsUnlock: ((Bool) -> Void)?
    private var unlockNoticed: Date?
    /// Called once per session that will likely want a credential that
    /// needs you to sign in again (classify.go: a "relogin" suggestion).
    var onRelogin: ((Session, Clue, String) -> Void)?
    private var reloginNoticed = Set<String>()

    /// The vault on this Mac: requests prfectd holds for it are answered there.
    var vault: VaultService?

    /// A Rex host whose prfectd this is (through the forward `prfect rex
    /// approve --host` keeps, remote.go), or nil for this Mac's own.
    let host: String?
    private var stopped = false

    init(host: String? = nil) { self.host = host }

    /// --host, for every prfect daemon command this runs.
    private var hostArgs: [String] { host.map { ["--host", $0] } ?? [] }

    private var seen = Set<String>()
    private var process: Process?

    static func requestID(_ s: Session, _ r: Request) -> String { s.key + "\u{1f}" + r.key }

    /// Where it runs, for people: "This Mac" or the Rex host.
    var place: String { host ?? "This Mac" }

    func start() {
        guard process == nil, !stopped else { return }
        let p = Process()
        p.executableURL = URL(fileURLWithPath: CLI.path)
        p.arguments = ["daemon", "events"] + hostArgs
        var env = ProcessInfo.processInfo.environment
        env["NO_COLOR"] = "1"
        p.environment = env
        let out = Pipe()
        p.standardOutput = out
        p.standardError = FileHandle.nullDevice
        p.terminationHandler = { [weak self] _ in
            Task { @MainActor in
                guard let self else { return }
                self.process = nil
                self.connected = false
                if self.stopped { return }
                try? await Task.sleep(for: .seconds(2))
                self.start()
            }
        }
        do {
            try p.run()
        } catch {
            problem = "can't run \(CLI.path): \(error.localizedDescription)"
            return
        }
        process = p
        let handle = out.fileHandleForReading
        Task.detached { [weak self] in
            for await line in lines(of: handle) {
                guard let data = line.data(using: .utf8) else { continue }
                let snap: Snapshot
                do { snap = try JSONDecoder.prfect.decode(Snapshot.self, from: data) } catch {
                    NSLog("prfect: a snapshot didn't decode: %@", "\(error)")
                    continue
                }
                await self?.take(snap)
            }
        }
    }

    /// Stops following it (a remote host was turned off or removed).
    func stop() {
        stopped = true
        process?.terminate()
        process = nil
        connected = false
        for gone in seen { onRequestGone?(gone) }
        seen = []
    }

    private func take(_ s: Snapshot) {
        if ProcessInfo.processInfo.environment["PRFECT_APP_DEBUG"] != nil {
            NSLog("prfect: snapshot from %@: %d sessions, %d waiting", place, s.sessions.count, s.requests.count)
        }
        connected = true
        problem = nil
        // A prfectd that just started knows nothing of the vault: tell it
        // now, not at the vault's next minute.
        if snapshot?.pid != s.pid, let v = vault { Task { await v.register() } }
        if snapshot != s { snapshot = s }
        var now = Set<String>()
        for (session, r) in s.requests {
            let id = Self.requestID(session, r)
            now.insert(id)
            if !seen.contains(id) { onNewRequest?(session, r) }
        }
        for gone in seen.subtracting(now) { onRequestGone?(gone) }
        seen = now
        for session in s.sessions {
            for c in session.suggest ?? [] where c.action == "relogin" {
                let id = session.key + "\u{1f}" + String(c.cred ?? 0)
                if reloginNoticed.insert(id).inserted {
                    let name = s.catalog.first { $0.id == c.cred }?.name ?? "a credential"
                    onRelogin?(session, c, name)
                }
            }
        }
        if s.needsUnlock, let since = s.locked_since, unlockNoticed != since {
            unlockNoticed = since
            onNeedsUnlock?(true)
        } else if !s.needsUnlock, unlockNoticed != nil {
            unlockNoticed = nil
            onNeedsUnlock?(false)
        }
    }

    // ---- actions ----

    private func act(_ what: String, _ args: [String], stdin: Data? = nil) async -> CLI.Result {
        busy = what
        let r = await CLI.run(args + hostArgs, stdin: stdin)
        busy = nil
        flash = r.ok ? nil : r.message
        return r
    }

    /// ttl: seconds, -1 for the session, 0 to deny. Approving asks for
    /// Touch ID (prfectd's approver key needs it to sign).
    func answer(session: String, request: String, ttl: Int) async {
        if let v = vault, let (s, r) = snapshot?.requests.first(where: { $0.0.key == session && $0.1.key == request }), r.vault == true {
            busy = ttl == 0 ? "Denying…" : "Touch ID…"
            if ttl == 0 { await v.deny(s, r) } else { await v.approve(s, r, ttl: ttl) }
            busy = nil
            flash = v.problem
            return
        }
        let how = ttl == 0 ? "deny" : ttl < 0 ? "session" : "\(ttl)s"
        _ = await act(ttl == 0 ? "Denying…" : "Touch ID…", ["daemon", "answer", session, request, how])
    }

    func revoke(session: String, lease: String) async {
        _ = await act("Revoking…", ["daemon", "revoke", "--session", session, "--key", lease])
    }

    func revokeAll() async {
        _ = await act("Revoking everything…", ["daemon", "revoke", "--all"])
    }

    func end(session: String) async {
        _ = await act("Ending the session…", ["daemon", "end", session])
    }

    /// Brings your prfect tab forward, where a prompt is waiting.
    func showTab() {
        guard let s = snapshot else { return }
        TabFocus.show(server: s.server, reported: s.tab)
    }

    /// Asks your tab for the credential list again (opening it if need be).
    func connect() async {
        _ = await act("Asking your prfect tab…", ["daemon", "connect"])
    }
}
