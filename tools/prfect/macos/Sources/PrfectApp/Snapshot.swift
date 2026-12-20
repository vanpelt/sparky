import Foundation

// prfectd's state, as /v1/events sends it (daemon.go: daemonSnapshot).
// The app never sees a secret: none is in here.

struct Snapshot: Decodable, Equatable {
    var version: String
    var pid: Int
    var server: String
    var ready: Bool
    var fetching: Bool?
    var waiting: String?
    var approver: String?
    var approving: String?
    /// The Mac whose Touch ID is forwarded here (prfect rex approve --host):
    /// requests go there, and this Mac's vault steps aside meanwhile.
    var controlled_from: String?
    /// The host's screen is locked: its device key can't sign, so nothing
    /// can be asked of your tab, and its requests wait for an unlock (lock.go).
    var locked_since: Date?
    /// Locked, but its remote key signs while this Mac is in control
    /// (remotekey.go): nothing waits on an unlock.
    var remote_key: Bool?
    var tab: String?        // the browser your prfect tab answered from last
    var strict: Bool
    var catalog: [CatalogEntry]
    var sessions: [Session]
    var events: [Event]

    var requests: [(Session, Request)] {
        sessions.flatMap { s in s.waiting.map { (s, $0) } }.sorted { $0.1.since < $1.1.since }
    }
    var leaseCount: Int { sessions.reduce(0) { $0 + $1.leases.count } }
    /// Locked while something waits on it: someone has to go unlock it.
    var needsUnlock: Bool { locked_since != nil && (!requests.isEmpty || approving != nil) }

    static func == (a: Snapshot, b: Snapshot) -> Bool {
        a.pid == b.pid && a.ready == b.ready && a.controlled_from == b.controlled_from && a.locked_since == b.locked_since && a.remote_key == b.remote_key && a.sessions == b.sessions && a.approver == b.approver
            && a.events == b.events && a.catalog == b.catalog && a.fetching == b.fetching && a.waiting == b.waiting
    }
}

struct CatalogEntry: Decodable, Equatable, Identifiable {
    var id: Int64
    var name: String
    var hosts: [String]
    var env: String?
    var kind: String?
    var from: String?
    // How it's lent (broker.go catalogEntry), never the secret.
    var sign: String?          // aws-sigv4, google, jwt
    var base_url: String?
    var base_url_env: String?
    var intercept: Bool?
    var project: String?
}

struct Session: Decodable, Equatable, Identifiable {
    var key: String
    var label: String
    var rex: Bool
    var approver: String?
    var waiting: [Request]
    var leases: [Lease]
    var events: [Event]
    var seen: Date
    var id: String { key }
    var title: String { label.isEmpty ? key : label }
}

struct Request: Decodable, Equatable, Identifiable {
    var key: String
    var id: Int64
    var name: String
    var label: String
    var kind: String?
    var hosts: [String]
    var repo: String?
    var perms: [String: String]?
    var command: String
    var why: String?
    var who: String
    var pane: Pane?
    var asked_for: Int64?
    var since: Date
    var expires: Date
    var touch: String?
    /// The vault on this Mac answers it (VaultService), not your tab.
    var vault: Bool?
}

struct Pane: Decodable, Equatable {
    var Block: String?
    var Label: String?
    var App: String?
    var Doing: String?
    var Cwd: String?
}

struct Lease: Decodable, Equatable, Identifiable {
    var key: String
    var id: Int64
    var name: String
    var label: String
    var kind: String?
    var hosts: [String]
    var repo: String?
    var perms: [String: String]?
    var `for`: String
    var granted: Date
    var until: Date?
    var requests: Int
    var unpinned: Int?
    var token_exp: Date?
}

struct Event: Decodable, Equatable, Hashable {
    var at: Date
    var ok: Bool
    var text: String
}

extension JSONDecoder {
    /// Go writes RFC 3339 times, with fractional seconds when there are any.
    static let prfect: JSONDecoder = {
        let d = JSONDecoder()
        let frac = ISO8601DateFormatter()
        frac.formatOptions = [.withInternetDateTime, .withFractionalSeconds]
        let plain = ISO8601DateFormatter()
        plain.formatOptions = [.withInternetDateTime]
        d.dateDecodingStrategy = .custom { dec in
            let s = try dec.singleValueContainer().decode(String.self)
            if let t = frac.date(from: s) ?? plain.date(from: s) { return t }
            // Go's zero time, or something else: the distant past.
            return Date.distantPast
        }
        return d
    }()
}

/// "12m", "1h 5m": how long until a date.
func shortLeft(_ d: Date, now: Date = .now) -> String {
    let s = max(0, Int(d.timeIntervalSince(now)))
    if s < 60 { return "\(s)s" }
    let m = s / 60
    if m < 60 { return "\(m)m" }
    return m % 60 == 0 ? "\(m / 60)h" : "\(m / 60)h \(m % 60)m"
}
