import AppKit
import Foundation
import Observation
import UserNotifications

/// A notification per waiting request. One this Mac can approve (its vault
/// holds the credential, or Touch ID here may approve the session) has
/// Approve 15 min / 1 hour / session / Deny: approving asks for Touch ID, so
/// a click alone approves nothing. One only your tab can answer has Open
/// prfect Tab, and a click on it brings the tab forward.
@MainActor @Observable
final class Notifier: NSObject, UNUserNotificationCenterDelegate {
    /// You turned prfect's notifications off (or never allowed them): the
    /// menu says so, since requests would otherwise wait unseen.
    private(set) var off = false
    static let category = "prfect.request"
    static let tabCategory = "prfect.tab"
    static let reloginCategory = "prfect.relogin"
    @ObservationIgnored let daemon: Daemon
    /// Opens the request's window (the detail), for a click on the body.
    @ObservationIgnored var show: ((String, String) -> Void)?
    /// A remote host's Daemon, by name (Remotes), for answering its requests.
    @ObservationIgnored var remote: ((String) -> Daemon?)?
    /// Shows the credentials, for a relogin notification.
    @ObservationIgnored var reloginShown: ((Int64) -> Void)?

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
            UNNotificationAction(identifier: "900", title: "15 Minutes"),
            UNNotificationAction(identifier: "3600", title: "1 Hour"),
            UNNotificationAction(identifier: "-1", title: "This Session"),
            UNNotificationAction(identifier: "0", title: "Deny", options: [.destructive]),
        ]
        let tab = [
            UNNotificationAction(identifier: "tab", title: "Open Tab", options: [.foreground]),
            UNNotificationAction(identifier: "0", title: "Deny", options: [.destructive]),
        ]
        center.setNotificationCategories([
            UNNotificationCategory(identifier: Self.category, actions: actions, intentIdentifiers: []),
            UNNotificationCategory(identifier: Self.tabCategory, actions: tab, intentIdentifiers: []),
            UNNotificationCategory(identifier: Self.reloginCategory, actions: [
                UNNotificationAction(identifier: "relogin", title: "Sign In Again", options: [.foreground]),
            ], intentIdentifiers: []),
        ])
        center.requestAuthorization(options: [.alert, .sound]) { _, _ in
            Task { @MainActor in self.check() }
        }
    }

    /// Whether macOS will show them: at launch, when the menu opens, and
    /// before each one.
    func check() {
        guard let center else { return }
        center.getNotificationSettings { s in
            let off = s.authorizationStatus == .denied || s.alertSetting == .disabled
            Task { @MainActor in if self.off != off { self.off = off } }
        }
    }

    /// System Settings → Notifications → prfect.
    static func openSettings() {
        let id = Bundle.main.bundleIdentifier ?? "sh.cvp.prfect.app"
        if let u = URL(string: "x-apple.systempreferences:com.apple.Notifications-Settings.extension?id=\(id)") {
            NSWorkspace.shared.open(u)
        }
    }

    func post(_ s: Session, _ r: Request, from d: Daemon? = nil) {
        guard let center else { return }
        let daemon = d ?? self.daemon
        check()
        let c = UNMutableNotificationContent()
        // Short: what, then who and why on one line. The menu and window
        // have the rest (the command, the session).
        c.title = daemon.host.map { "\(r.label) · \($0)" } ?? r.label
        let why = (r.why?.isEmpty == false ? r.why : nil) ?? r.command
        // A remote host's vault request is for the app there: no actions here.
        let theirs = r.vault == true && daemon.host != nil
        let here = !theirs && (r.vault == true || (s.approver ?? daemon.snapshot?.approver) != nil)
        // The classifier asked you: what it saw comes first.
        let flagged = r.verdict.flatMap { v in v.ask ? v.reasons.first?.text : nil }
        c.body = (flagged.map { "⚠︎ " + $0.prefix(1).uppercased() + $0.dropFirst() + "\n" } ?? "") + "\(r.who): \(why)" + (theirs ? "\nWaiting for the prfect app on \(daemon.host ?? "")" : here ? "" : "\nAnswer in your prfect tab")
        c.categoryIdentifier = theirs ? "" : here ? Self.category : Self.tabCategory
        c.sound = .default
        c.userInfo = ["session": s.key, "request": r.key, "tab": !here && !theirs, "host": daemon.host ?? ""]
        c.interruptionLevel = .timeSensitive
        let id = Daemon.requestID(s, r)
        center.add(UNNotificationRequest(identifier: id, content: c, trigger: nil))
    }

    /// A remote host is locked while its requests wait: someone has to go
    /// and unlock it. No actions: there's nothing to answer from here.
    func postUnlock(_ d: Daemon) {
        guard let center, let host = d.host, let s = d.snapshot else { return }
        let c = UNMutableNotificationContent()
        c.title = "Unlock \(host)"
        let n = s.requests.count
        c.body = (n > 0 ? "\(n) request\(n == 1 ? "" : "s") from it can't" : "It can't")
            + " reach your prfect tab while its screen is locked. They wait until someone unlocks it."
        c.sound = .default
        c.userInfo = ["host": host]
        c.interruptionLevel = .timeSensitive
        center.add(UNNotificationRequest(identifier: Self.unlockID(host), content: c, trigger: nil))
    }

    static func unlockID(_ host: String) -> String { "unlock:" + host }

    /// A new session will likely want a credential that needs you to sign
    /// in again: say so now, not when an agent hits it.
    func postRelogin(_ s: Session, _ c: Clue, name: String) {
        guard let center, let id = c.cred else { return }
        let n = UNMutableNotificationContent()
        n.title = "Sign in again for \(name)"
        n.body = "\(s.title) will likely want \(name), and it needs you to sign in again."
        n.categoryIdentifier = Self.reloginCategory
        n.userInfo = ["relogin": NSNumber(value: id)]
        center.add(UNNotificationRequest(identifier: "relogin:\(id)", content: n, trigger: nil))
    }

    func remove(_ id: String) {
        center?.removeDeliveredNotifications(withIdentifiers: [id])
    }

    nonisolated func userNotificationCenter(_ center: UNUserNotificationCenter, willPresent n: UNNotification) async -> UNNotificationPresentationOptions {
        [.banner, .sound]
    }

    nonisolated func userNotificationCenter(_ center: UNUserNotificationCenter, didReceive response: UNNotificationResponse) async {
        let info = response.notification.request.content.userInfo
        if let id = (info["relogin"] as? NSNumber)?.int64Value {
            let action = response.actionIdentifier
            await MainActor.run {
                if action == "relogin" { Relogin.shared.start(id) }
                self.reloginShown?(id)
            }
            return
        }
        guard let session = info["session"] as? String, let request = info["request"] as? String else { return }
        let action = response.actionIdentifier
        let tabOnly = info["tab"] as? Bool == true
        let host = info["host"] as? String ?? ""
        await MainActor.run {
            let daemon = host.isEmpty ? self.daemon : (self.remote?(host) ?? self.daemon)
            if let ttl = Int(action) {
                Task { await daemon.answer(session: session, request: request, ttl: ttl) }
            } else if action == "tab" || (action == UNNotificationDefaultActionIdentifier && tabOnly) {
                // Only the tab can answer it: bring it forward.
                daemon.showTab()
            } else {
                self.show?(session, request)
            }
        }
    }
}
