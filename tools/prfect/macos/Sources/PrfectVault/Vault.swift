import CryptoKit
import Foundation
import LocalAuthentication

/// One credential as the catalog lists it: no secret in here.
public struct CatalogItem: Codable, Equatable, Sendable {
    public var id: Int64
    public var name: String
    public var hosts: [String]
    public var env: String
    /// Ask with Touch ID for this one every time, even while unlocked.
    public var alwaysAsk: Bool

    public init(id: Int64, name: String, hosts: [String], env: String = "", alwaysAsk: Bool = false) {
        self.id = id; self.name = name; self.hosts = hosts; self.env = env; self.alwaysAsk = alwaysAsk
    }
}

/// Asks you to prove you're here: Touch ID (or your password).
public protocol Authenticator: Sendable {
    /// An authenticated context, which the enclave accepts in place of
    /// asking again; nil where there's no enclave (tests).
    func authenticate(reason: String) async throws -> LAContext?
}

/// Touch ID through LocalAuthentication.
public struct TouchID: Authenticator {
    public init() {}
    public func authenticate(reason: String) async throws -> LAContext? {
        let ctx = LAContext()
        ctx.localizedCancelTitle = "Don't Allow"
        do {
            try await ctx.evaluatePolicy(.deviceOwnerAuthentication, localizedReason: reason)
        } catch {
            throw VaultError.denied("not approved: \(error.localizedDescription)")
        }
        return ctx
    }
}

/// The vault on this Mac: credentials in device boxes, the catalog in its
/// own box, and the grants that let a session (or the device) open secrets
/// for a while without asking each time.
///
/// What it holds in memory: box files' ciphertext, enclave key handles,
/// and while something is unlocked, one authenticated LAContext (a handle
/// the enclave honours, not a key). A secret is in plaintext only in the
/// SecureBuffer open returns, for as long as the caller keeps it.
@available(macOS 26.0, *)
public final class Vault: @unchecked Sendable {
    let dir: URL
    let auth: Authenticator
    let now: () -> Date
    let recipient: (KeyTier, LAContext?) throws -> BoxRecipient
    private let lock = NSLock()
    private var grants = Grants()
    private var unlocked: LAContext?   // authenticated once, for the grants in force

    /// The vault in dir, with keys in this Mac's Secure Enclave and their
    /// handles in prfect's keychain group (which needs the app signed with
    /// its provisioning profile: macos/build.sh).
    public convenience init(directory: URL, authenticator: Authenticator = TouchID(), now: @escaping () -> Date = Date.init) {
        let keys = KeychainKeyStore()
        self.init(directory: directory, authenticator: authenticator, now: now) { tier, ctx in
            try keys.recipient(tier, context: ctx)
        }
    }

    init(directory: URL, authenticator: Authenticator, now: @escaping () -> Date,
         recipient: @escaping (KeyTier, LAContext?) throws -> BoxRecipient) {
        dir = directory
        auth = authenticator
        self.now = now
        self.recipient = recipient
    }

    public static var isAvailable: Bool { SecureEnclave.isAvailable }

    /// The Mac's public keys for a tier: what the tab (or the CLI) seals to.
    public func publicKeys(_ tier: KeyTier) throws -> BoxPublicKeys {
        try recipient(tier, nil).publicKeys
    }

    // MARK: storing

    private var boxes: URL { dir.appendingPathComponent("boxes") }
    private func boxURL(_ id: Int64) -> URL { boxes.appendingPathComponent("\(id).box") }
    private var catalogURL: URL { dir.appendingPathComponent("catalog.box") }
    private static func aad(_ id: Int64) -> Data { Data("prfect/v1/credential/\(id)".utf8) }
    private static let catalogAAD = Data("prfect/v1/catalog".utf8)

    /// Replaces the vault's contents (a refresh, docs/VAULT-APP.md): each
    /// secret sealed to the secrets keys, the catalog to the catalog keys.
    /// Boxes of credentials no longer listed are deleted. Sealing needs no
    /// Touch ID: only the public keys.
    public func replace(_ items: [(CatalogItem, SecureBuffer)]) throws {
        let to = try publicKeys(.secrets)
        try store(try items.map { item, secret in (item, try Box.seal(secret, to: to, aad: Self.aad(item.id))) })
    }

    /// Replaces the vault's contents with boxes already sealed to this
    /// Mac's secrets keys: what your tab sends on a refresh (it seals each
    /// credential itself, web/crypto.js sealDeviceBox, so its plaintext never
    /// passes through prfectd or this process). Which credentials always ask
    /// is this Mac's setting, so it carries over.
    public func store(_ sealed: [(CatalogItem, Data)]) throws {
        let fm = FileManager.default
        try fm.createDirectory(at: boxes, withIntermediateDirectories: true, attributes: [.posixPermissions: 0o700])
        let asking = Set(((try? catalog()) ?? []).filter(\.alwaysAsk).map(\.id))
        for (item, box) in sealed {
            guard box.first == Box.version, box.count > 1 + Box.ephLength + Box.ctLength + 28 else {
                throw VaultError.box("credential \(item.id): not a device box")
            }
            try write(box, to: boxURL(item.id))
        }
        let keep = Set(sealed.map { "\($0.0.id).box" })
        for f in (try? fm.contentsOfDirectory(atPath: boxes.path)) ?? [] where !keep.contains(f) {
            try? fm.removeItem(at: boxes.appendingPathComponent(f))
        }
        try writeCatalog(sealed.map { item, _ in
            var i = item
            i.alwaysAsk = i.alwaysAsk || asking.contains(i.id)
            return i
        })
    }

    private func writeCatalog(_ items: [CatalogItem]) throws {
        let list = try SecureBuffer(copying: try JSONEncoder().encode(items))
        try write(try Box.seal(list, to: try publicKeys(.catalog), aad: Self.catalogAAD), to: catalogURL)
    }

    /// Marks a credential to ask with Touch ID every time, unlocked or not.
    public func setAlwaysAsk(_ id: Int64, _ on: Bool) throws {
        try writeCatalog(try catalog().map { var i = $0; if i.id == id { i.alwaysAsk = on }; return i })
    }

    private func write(_ d: Data, to u: URL) throws {
        try d.write(to: u, options: [.atomic])
        try FileManager.default.setAttributes([.posixPermissions: 0o600], ofItemAtPath: u.path)
    }

    /// The catalog: opens without Touch ID (its keys don't ask).
    public func catalog() throws -> [CatalogItem] {
        guard let box = try? Data(contentsOf: catalogURL) else { return [] }
        let plain = try Box.open(box, with: try recipient(.catalog, nil), aad: Self.catalogAAD)
        return try plain.withUnsafeBytes { try JSONDecoder().decode([CatalogItem].self, from: Data($0)) }
    }

    // MARK: unlocking for a while

    /// One Touch ID: until `duration` is up, scope's requests open secrets
    /// without asking (except those that always ask). A later unlock while
    /// one is in force reuses its context; the grant is what's new.
    @discardableResult
    public func unlock(_ scope: GrantScope, for duration: TimeInterval, reason: String) async throws -> Grant {
        let ctx = try await auth.authenticate(reason: reason)
        return lock.withLock {
            if let ctx {
                if unlocked == nil { unlocked = ctx } else { ctx.invalidate() }
            }
            return grants.add(scope, for: duration, now: now())
        }
    }

    public var activeGrants: [Grant] { lock.withLock { grants.active(now: now()) } }

    /// The grant that would open credential id for session without asking,
    /// if there is one: the app answers such a request by itself.
    public func covering(_ id: Int64, session: String) -> Grant? {
        let ask = ((try? catalog()) ?? []).first { $0.id == id }?.alwaysAsk ?? false
        return lock.withLock {
            settle()
            if case .open(let g) = grants.decide(session: session, alwaysAsk: ask, now: now()) { return g }
            return nil
        }
    }

    public func revoke(_ scope: GrantScope) {
        lock.withLock {
            grants.revoke(scope)
            settle()
        }
    }

    /// Ends every grant: the screen locked, the Mac slept, you said so.
    public func lockAll() {
        lock.withLock {
            grants.revokeAll()
            settle()
        }
    }

    /// With no grant left, the context goes: the enclave asks again.
    /// Callers hold lock.
    private func settle() {
        if !grants.expire(now: now()) {
            unlocked?.invalidate()
            unlocked = nil
        }
    }

    // MARK: opening

    /// The secret for session, under a grant if one covers it, else after
    /// Touch ID for this one. Its bytes are in plaintext only in the buffer
    /// returned: drop it as soon as it's been handed on.
    public func open(_ id: Int64, session: String, reason: String) async throws -> SecureBuffer {
        guard let box = try? Data(contentsOf: boxURL(id)) else {
            throw VaultError.missing("credential \(id) isn't in this Mac's vault: refresh it")
        }
        let item = try catalog().first { $0.id == id }
        let (decision, ctx): (Decision, LAContext?) = lock.withLock {
            settle()
            return (grants.decide(session: session, alwaysAsk: item?.alwaysAsk ?? false, now: now()), unlocked)
        }
        let plain: SecureBuffer
        switch decision {
        case .open:
            plain = try Box.open(box, with: try recipient(.secrets, ctx), aad: Self.aad(id))
        case .ask:
            let once = try await auth.authenticate(reason: reason)
            defer { once?.invalidate() }
            plain = try Box.open(box, with: try recipient(.secrets, once), aad: Self.aad(id))
        }
        try? FileManager.default.setAttributes([.modificationDate: now()], ofItemAtPath: boxURL(id).path)
        return plain
    }

    // MARK: housekeeping

    /// Deletes boxes not opened or refreshed for maxAge (30 days by
    /// default), so a Mac you stopped using doesn't keep a working copy.
    @discardableResult
    public func sweep(maxAge: TimeInterval = 30 * 86400) -> [Int64] {
        let fm = FileManager.default
        var gone: [Int64] = []
        for f in (try? fm.contentsOfDirectory(atPath: boxes.path)) ?? [] where f.hasSuffix(".box") {
            let u = boxes.appendingPathComponent(f)
            if let m = try? fm.attributesOfItem(atPath: u.path)[.modificationDate] as? Date, now().timeIntervalSince(m) > maxAge {
                try? fm.removeItem(at: u)
                gone.append(Int64(f.dropLast(4)) ?? -1)
            }
        }
        return gone
    }

    /// Deletes the keys and every box: the Mac was removed from your
    /// trusted devices. Without the keys, any copy of the boxes is useless.
    public func forget() throws {
        lockAll()
        try? FileManager.default.removeItem(at: dir)
    }
}
