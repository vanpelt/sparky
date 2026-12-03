import Foundation

/// Keeps the Pocket rolling when the Sony rolls. Pure state: feed it what each camera reports
/// and a clock tick, and it says what to send. The app (or an ESP32 port of this) does the sending.
///
/// - The Sony starts or stops → start or stop the Pocket, unless it's already there.
/// - No answer within `retryAfter` → send once more.
/// - Still out of step after `alertAfter` → raise an alert, cleared once they agree again.
///
/// It only acts on *changes* it sees, so connecting to a camera mid-take doesn't start anything.
public struct RecordRelay {
    public enum Action: Equatable {
        case startPocket
        case stopPocket
        case alert(String)
        case clearAlert
    }

    public var enabled: Bool
    public var retryAfter: TimeInterval
    public var alertAfter: TimeInterval

    public private(set) var sonyRecording: Bool?
    public private(set) var pocketRecording: Bool?
    public private(set) var alerting = false

    private var outOfStepSince: Date?
    private var retried = false

    public init(enabled: Bool = true, retryAfter: TimeInterval = 1.5, alertAfter: TimeInterval = 3) {
        self.enabled = enabled
        self.retryAfter = retryAfter
        self.alertAfter = alertAfter
    }

    public mutating func sony(recording: Bool, at now: Date) -> [Action] {
        let was = sonyRecording
        sonyRecording = recording
        guard was != nil, was != recording else { return tick(at: now) }
        outOfStepSince = nil
        retried = false
        var actions: [Action] = []
        if enabled, pocketRecording != recording { actions.append(recording ? .startPocket : .stopPocket) }
        return actions + tick(at: now)
    }

    public mutating func pocket(recording: Bool, at now: Date) -> [Action] {
        pocketRecording = recording
        return tick(at: now)
    }

    /// Call about once a second, and whenever either camera reports.
    public mutating func tick(at now: Date) -> [Action] {
        guard enabled, let sony = sonyRecording, let pocket = pocketRecording, sony != pocket else {
            outOfStepSince = nil
            retried = false
            if alerting {
                alerting = false
                return [.clearAlert]
            }
            return []
        }
        let since = outOfStepSince ?? now
        outOfStepSince = since
        let waited = now.timeIntervalSince(since)
        if waited >= alertAfter, !alerting {
            alerting = true
            return [.alert(sony ? "The Sony is recording and the Pocket isn't" : "The Pocket is recording and the Sony isn't")]
        }
        // Only the Sony leads, so only retry towards what the Sony is doing.
        if waited >= retryAfter, !retried {
            retried = true
            return [sony ? .startPocket : .stopPocket]
        }
        return []
    }
}
