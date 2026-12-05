import Foundation

/// Who an unlock covers.
public enum GrantScope: Hashable, Sendable, CustomStringConvertible {
    /// Every session on this Mac.
    case device
    /// One session (a Rex session's key, or PRFECT_SESSION's).
    case session(String)

    public var description: String {
        switch self {
        case .device: return "this Mac"
        case .session(let s): return "session \(s)"
        }
    }
}

/// One Touch ID that unlocks the vault for a scope until a time: until
/// then, the scope's requests open any secret without asking again, except
/// those marked to always ask (docs/VAULT-APP.md, "Unlocking for a while").
public struct Grant: Equatable, Sendable {
    public let scope: GrantScope
    public let granted: Date
    public let until: Date
}

/// What to do with one request.
public enum Decision: Equatable, Sendable {
    /// Open it under this grant: no prompt.
    case open(Grant)
    /// Ask: Touch ID for this one secret.
    case ask(String)
}

/// The grants in force, and the rules. No keys and no enclave here: it only
/// decides, so it's tested on its own (and the deadlines are checked again
/// on every request, not by a timer that might not fire).
public struct Grants: Sendable {
    public private(set) var all: [Grant] = []
    public init() {}

    public mutating func add(_ scope: GrantScope, for duration: TimeInterval, now: Date) -> Grant {
        let g = Grant(scope: scope, granted: now, until: now.addingTimeInterval(duration))
        all.removeAll { $0.scope == scope }
        all.append(g)
        return g
    }

    public mutating func revoke(_ scope: GrantScope) {
        all.removeAll { $0.scope == scope }
    }

    public mutating func revokeAll() { all = [] }

    /// Drops the expired; says whether any grant is left.
    @discardableResult
    public mutating func expire(now: Date) -> Bool {
        all.removeAll { $0.until <= now }
        return !all.isEmpty
    }

    public func active(now: Date) -> [Grant] { all.filter { $0.until > now } }

    /// A secret marked to always ask is asked about every time. Otherwise a
    /// live grant for this session, or for the device, opens it; the one
    /// that lasts longest is the one named.
    public func decide(session: String, alwaysAsk: Bool, now: Date) -> Decision {
        if alwaysAsk { return .ask("this secret asks every time") }
        let covering = active(now: now).filter { $0.scope == .device || $0.scope == .session(session) }
        if let g = covering.max(by: { $0.until < $1.until }) { return .open(g) }
        return .ask("nothing unlocked for session \(session)")
    }
}
