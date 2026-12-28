import SwiftUI
import Observation

/// Where the window is: the sidebar's section and what's selected in it.
@MainActor @Observable
final class Router {
    let hooks = HookStore()
    var section: SidebarItem = .requests
    var request: RequestRef?
    var session: SessionRef?
    var adding = false      // the New Credential sheet
    var wantsWindow = false // something asked for the window (a notification)

    func show(session: String, request: String) {
        section = .requests
        self.request = RequestRef(session: session, request: request)
        wantsWindow = true
    }
}

struct SessionRef: Hashable {
    var host: String?
    var key: String
}

struct RequestRef: Hashable {
    var session: String
    var request: String
}

enum SidebarItem: String, CaseIterable, Identifiable {
    case requests, sessions, credentials, audit, remotes, activity, hooks
    var id: String { rawValue }

    var title: String {
        switch self {
        case .requests: "Requests"
        case .sessions: "Sessions"
        case .credentials: "Credentials"
        case .audit: "Audit"
        case .remotes: "Remote Hosts"
        case .hooks: "Shells & Agents"
        case .activity: "Activity"
        }
    }

    var symbol: String {
        switch self {
        case .requests: "hand.raised"
        case .sessions: "terminal"
        case .credentials: "key"
        case .audit: "checkmark.shield"
        case .remotes: "desktopcomputer.and.arrow.down"
        case .hooks: "puzzlepiece.extension"
        case .activity: "clock.arrow.circlepath"
        }
    }

    var shortcut: KeyEquivalent {
        switch self {
        case .requests: "1"
        case .sessions: "2"
        case .credentials: "3"
        case .audit: "4"
        case .remotes: "5"
        case .activity: "6"
        case .hooks: "7"
        }
    }
}
