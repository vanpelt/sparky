import Foundation
import UserNotifications

/// A notification per waiting request, with Approve 15 min / 1 hour /
/// session / Deny. Approving goes to prfectd, which asks for Touch ID before
/// its Secure Enclave key signs; a click alone approves nothing.
@MainActor
final class Notifier: NSObject, UNUserNotificationCenterDelegate {
    static let category = "prfect.request"
    let daemon: Daemon
    /// Opens the request's window (the detail), for a click on the body.
    var show: ((String, String) -> Void)?

    init(daemon: Daemon) {
        self.daemon = daemon
        super.init()
    }

    /// Notifications need a bundled, signed app: run from `swift run`,
    /// there's no center and the menu is the only surface.
    private var center: UNUserNotificationCenter? {
        Bundle.main.bundleIdentifier == nil ? nil : UNUserNotificationCenter.current()
    }

    func setUp() {
        guard let center else { return }
        center.delegate = self
        let actions = [
            UNNotificationAction(identifier: "900", title: "Approve 15 min"),
            UNNotificationAction(identifier: "3600", title: "Approve 1 hour"),
            UNNotificationAction(identifier: "-1", title: "Approve for the session"),
            UNNotificationAction(identifier: "0", title: "Deny", options: [.destructive]),
        ]
        center.setNotificationCategories([UNNotificationCategory(identifier: Self.category, actions: actions, intentIdentifiers: [])])
        center.requestAuthorization(options: [.alert, .sound]) { _, _ in }
    }

    func post(_ s: Session, _ r: Request) {
        guard let center else { return }
        let c = UNMutableNotificationContent()
        c.title = "\(r.who) wants \(r.label)"
        var body = [String]()
        if let why = r.why, !why.isEmpty { body.append("“\(why)”") }
        body.append(r.command)
        body.append("in \(s.title)")
        c.body = body.joined(separator: "\n")
        c.categoryIdentifier = Self.category
        c.sound = .default
        c.userInfo = ["session": s.key, "request": r.key]
        c.interruptionLevel = .timeSensitive
        let id = Daemon.requestID(s, r)
        center.add(UNNotificationRequest(identifier: id, content: c, trigger: nil))
    }

    func remove(_ id: String) {
        center?.removeDeliveredNotifications(withIdentifiers: [id])
    }

    nonisolated func userNotificationCenter(_ center: UNUserNotificationCenter, willPresent n: UNNotification) async -> UNNotificationPresentationOptions {
        [.banner, .sound]
    }

    nonisolated func userNotificationCenter(_ center: UNUserNotificationCenter, didReceive response: UNNotificationResponse) async {
        let info = response.notification.request.content.userInfo
        guard let session = info["session"] as? String, let request = info["request"] as? String else { return }
        let action = response.actionIdentifier
        await MainActor.run {
            if let ttl = Int(action) {
                Task { await self.daemon.answer(session: session, request: request, ttl: ttl) }
            } else {
                self.show?(session, request)
            }
        }
    }
}
