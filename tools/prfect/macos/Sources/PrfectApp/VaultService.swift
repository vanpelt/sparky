import AppKit
import CryptoKit
import Foundation
import Observation
import PrfectVault

/// The vault on this Mac, at work (docs/VAULT-APP.md): it keeps your
/// credentials sealed to this Mac's Secure Enclave, tells prfectd which ones
/// it holds, and answers prfectd's requests for them, after Touch ID or
/// under an unlock you gave the session.
///
/// Its parts:
///   - refresh(): your tab seals every credential to the enclave's keys and
///     prfectd hands the boxes over (POST /v1/vault/refresh). The secrets
///     are never in plaintext on the way.
///   - every minute, it tells prfectd what it holds (POST /v1/vault);
///     while it does, prfectd holds requests for those for the app.
///   - approve(): one Touch ID unlocks that session for the period you
///     chose; the box opens and its contents go to prfectd (POST
///     /v1/answer), then every copy is wiped.
///
/// Those go straight to prfectd's socket (DaemonSocket), not through the
/// `prfect` CLI: prfectd takes them only from this app, by its code
/// signature, and the app sends them only to a prfectd signed by our team.
///   - a request from a session that's unlocked is answered at once, with
///     no prompt, unless its credential always asks.
@MainActor @Observable
final class VaultService {
    /// The vault holds credentials and prfectd knows: requests go here.
    private(set) var ready = false
    private(set) var count = 0
    private(set) var refreshing = false
    private(set) var problem: String?
    private(set) var grants: [GrantInfo] = []

    struct GrantInfo: Identifiable, Equatable {
        var id: String { scope }
        var scope: String
        var until: Date
    }

    /// Not on macOS 14/15: no ML-KEM in the Secure Enclave there.
    static var supported: Bool {
        if #available(macOS 26.0, *) { return Vault.isAvailable }
        return false
    }

    private var store: AnyObject?
    @available(macOS 26.0, *)
    private var vault: Vault? { store as? Vault }
    private var answering = Set<String>()

    static var directory: URL {
        FileManager.default.urls(for: .applicationSupportDirectory, in: .userDomainMask)[0]
            .appendingPathComponent("prfect/vault", isDirectory: true)
    }

    func start() {
        guard #available(macOS 26.0, *), Vault.isAvailable else { return }
        let v = Vault(directory: Self.directory)
        store = v
        v.sweep()
        count = (try? v.catalog().count) ?? 0
        // Locking the screen ends every unlock: the enclave asks again.
        let dn = DistributedNotificationCenter.default()
        dn.addObserver(forName: .init("com.apple.screenIsLocked"), object: nil, queue: .main) { [weak self] _ in
            MainActor.assumeIsolated { self?.lockAll() }
        }
        NSWorkspace.shared.notificationCenter.addObserver(forName: NSWorkspace.willSleepNotification, object: nil, queue: .main) { [weak self] _ in
            MainActor.assumeIsolated { self?.lockAll() }
        }
        // Every minute; every few seconds until prfectd takes it (it may
        // still be starting, as at login or after a restart), so requests
        // don't go to your tab meanwhile.
        Task { [weak self] in
            while let self {
                await self.register()
                try? await Task.sleep(for: .seconds(self.ready || self.count == 0 ? 60 : 3))
            }
        }
    }

    // MARK: prfectd

    /// What your tab shows when it's asked to seal to this Mac: compare.
    var fingerprint: String? {
        guard #available(macOS 26.0, *), let v = vault, let pk = try? v.publicKeys(.secrets) else { return nil }
        return SHA256.hash(data: pk.rawRepresentation).prefix(6).map { String(format: "%02x", $0) }.joined(separator: ":")
    }

    private func publicKey() -> String? {
        guard #available(macOS 26.0, *), let v = vault, let pk = try? v.publicKeys(.secrets) else { return nil }
        return pk.rawRepresentation.base64URL
    }

    /// Tells prfectd which credentials the vault holds (or that it holds none).
    func register() async {
        guard #available(macOS 26.0, *), let v = vault, let pub = publicKey() else { return }
        let ids = ((try? v.catalog()) ?? []).map(\.id)
        count = ids.count
        if ids.isEmpty {
            ready = false
            _ = try? await DaemonSocket.call("DELETE", "/v1/vault")
            return
        }
        let body = try! JSONSerialization.data(withJSONObject: ["pub": pub, "ids": ids])
        do {
            try await DaemonSocket.expectOK("POST", "/v1/vault", body: body)
            ready = true
            problem = nil
        } catch {
            ready = false
            problem = "\(error)"
        }
    }

    /// Steps aside, when the app quits: your tab answers again.
    func leave() {
        guard ready else { return }
        _ = try? DaemonSocket.callSync("DELETE", "/v1/vault")
    }

    /// Your tab seals every credential to this Mac's enclave keys.
    func refresh() async {
        // Say why, rather than doing nothing: the vault needs the signed
        // app (its keys live under prfect's keychain group), and macOS 26.
        guard #available(macOS 26.0, *), let v = vault else {
            problem = Bundle.main.bundleIdentifier == nil
                ? "Keeping credentials needs the signed prfect app; this build can't."
                : "Keeping credentials needs macOS 26 and a Secure Enclave."
            return
        }
        let pub: String
        do { pub = try v.publicKeys(.secrets).rawRepresentation.base64URL } catch {
            problem = "This Mac's vault keys aren't available: \(error)"
            return
        }
        refreshing = true
        problem = nil
        defer { refreshing = false }
        let body = try! JSONSerialization.data(withJSONObject: ["pub": pub])
        let out: Data
        do {
            out = try await DaemonSocket.expectOK("POST", "/v1/vault/refresh", body: body)
        } catch {
            problem = "\(error)"
            return
        }
        struct Reply: Decodable {
            struct Box: Decodable { var id: Int64; var name: String; var hosts: [String]; var env: String?; var box: String }
            var boxes: [Box]
        }
        do {
            let reply = try JSONDecoder().decode(Reply.self, from: out)
            try v.store(try reply.boxes.map { b in
                guard let d = Data(base64URL: b.box) else { throw VaultError.box("credential \(b.id): not base64url") }
                return (CatalogItem(id: b.id, name: b.name, hosts: b.hosts, env: b.env ?? ""), d)
            })
            count = reply.boxes.count
            await register()
        } catch {
            problem = "\(error)"
        }
    }

    // MARK: answering

    /// A request prfectd holds for the vault: answered at once if an unlock
    /// covers it (no prompt), else it waits for you in the menu and window.
    @discardableResult
    func offer(_ s: Session, _ r: Request) -> Bool {
        // The classifier found something off about who's asking (an agent
        // running commands without asking, a binary in /tmp, another
        // repository): an unlock covers the session, not this program, so
        // it waits for you to approve it with Touch ID like any other.
        if r.verdict?.ask == true { return false }
        guard #available(macOS 26.0, *), r.vault == true, let v = vault, v.covering(r.id, session: s.key) != nil else { return false }
        Task { await self.send(s, r, ttl: nil) }
        return true
    }

    /// You approved it: one Touch ID unlocks the session for the period you
    /// chose (ttl seconds, -1 for the session's life), then it opens.
    func approve(_ s: Session, _ r: Request, ttl: Int) async {
        guard #available(macOS 26.0, *), let v = vault else { return }
        do {
            let period: TimeInterval = ttl > 0 ? TimeInterval(ttl) : 12 * 3600
            try await v.unlock(.session(s.key), for: period, reason: "unlock prfect for \(s.label.isEmpty ? s.key : s.label) for \(Self.describe(period))")
            refreshGrants()
        } catch {
            problem = "\(error)"
            return
        }
        await send(s, r, ttl: ttl)
    }

    /// Opens the box and hands its contents to prfectd. ttl nil: what's
    /// left of the unlock that covers it.
    private func send(_ s: Session, _ r: Request, ttl: Int?) async {
        guard #available(macOS 26.0, *), let v = vault else { return }
        let id = Daemon.requestID(s, r)
        guard !answering.contains(id) else { return }
        answering.insert(id)
        defer { answering.remove(id) }
        var lease = ttl ?? 0
        if ttl == nil, let g = v.covering(r.id, session: s.key) {
            lease = max(60, Int(g.until.timeIntervalSinceNow))
        }
        let seconds = lease < 0 ? -1 : max(lease, 60)
        do {
            let plain = try await v.open(r.id, session: s.key, reason: "lend \(r.name) to \(s.label.isEmpty ? s.key : s.label)")
            // The body's only copy of the secret is this Data, wiped once
            // sent (DaemonSocket.call): no String along the way.
            let head = try! JSONSerialization.data(withJSONObject: ["session": s.key, "key": r.key, "ttl": seconds, "unlocked": ttl == nil] as [String: Any])
            var body = Data(head.dropLast())
            body.append(Data(#","secret":""#.utf8))
            plain.appendBase64URL(to: &body)
            body.append(Data(#""}"#.utf8))
            defer { body.resetBytes(in: 0 ..< body.count) }
            try await DaemonSocket.expectOK("POST", "/v1/answer", body: body)
        } catch {
            problem = "\(error)"
        }
    }

    func deny(_ s: Session, _ r: Request) async {
        _ = await CLI.run(["daemon", "answer", s.key, r.key, "deny"])
    }

    // MARK: unlocks

    func lockAll() {
        guard #available(macOS 26.0, *), let v = vault else { return }
        v.lockAll()
        refreshGrants()
    }

    func revoke(session: String) {
        guard #available(macOS 26.0, *), let v = vault else { return }
        v.revoke(.session(session))
        refreshGrants()
    }

    func refreshGrants() {
        guard #available(macOS 26.0, *), let v = vault else { return }
        grants = v.activeGrants.map { g in
            switch g.scope {
            case .device: return GrantInfo(scope: "this Mac", until: g.until)
            case .session(let s): return GrantInfo(scope: s, until: g.until)
            }
        }
    }

    static func describe(_ t: TimeInterval) -> String {
        let f = DateComponentsFormatter()
        f.allowedUnits = [.hour, .minute]
        f.unitsStyle = .full
        f.maximumUnitCount = 1
        return f.string(from: t) ?? "a while"
    }
}

extension Data {
    init?(base64URL s: String) {
        var b = s.replacingOccurrences(of: "-", with: "+").replacingOccurrences(of: "_", with: "/")
        b += String(repeating: "=", count: (4 - b.count % 4) % 4)
        self.init(base64Encoded: b)
    }

    var base64URL: String {
        base64EncodedString().replacingOccurrences(of: "+", with: "-").replacingOccurrences(of: "/", with: "_")
            .replacingOccurrences(of: "=", with: "")
    }
}
