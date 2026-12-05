import Foundation
import ServiceManagement

/// prfectd at login: the app registers its bundled LaunchAgent
/// (Contents/Library/LaunchAgents/sh.cvp.prfect.app.daemon.plist), which runs
/// Contents/Resources/prfect daemon. If `prfect daemon install` already
/// made one, that one runs it and the app leaves it alone.
enum LoginItem {
    static let plist = "sh.cvp.prfect.app.daemon.plist"
    static var service: SMAppService { SMAppService.agent(plistName: plist) }

    /// The CLI's own LaunchAgent (daemon_install.go).
    static var cliAgent: URL {
        FileManager.default.homeDirectoryForCurrentUser
            .appendingPathComponent("Library/LaunchAgents/sh.cvp.prfect.daemon.plist")
    }
    static var cliInstalled: Bool { FileManager.default.fileExists(atPath: cliAgent.path) }

    static var status: String {
        if cliInstalled { return "run by prfect daemon install" }
        switch service.status {
        case .enabled: return "on"
        case .requiresApproval: return "waiting for your OK in System Settings → Login Items"
        case .notRegistered: return "off"
        case .notFound: return "not in this build of the app"
        @unknown default: return "unknown"
        }
    }

    static var enabled: Bool { cliInstalled || service.status == .enabled }

    static func set(_ on: Bool) throws {
        if cliInstalled { return }
        if on {
            try service.register()
            if service.status == .requiresApproval { SMAppService.openSystemSettingsLoginItems() }
        } else {
            try service.unregister()
        }
    }

    /// Registers the agent again: launchd keeps a registration tied to the
    /// app's signature, so a rebuilt (ad-hoc signed) app's agent fails to
    /// spawn (EX_CONFIG) until it's registered anew.
    static func repair() {
        guard !cliInstalled else { return }
        try? service.unregister()
        try? service.register()
    }

    /// Restarts prfectd (it ends every lease).
    static func restart() {
        let label = cliInstalled ? "sh.cvp.prfect.daemon" : "sh.cvp.prfect.app.daemon"
        let p = Process()
        p.executableURL = URL(fileURLWithPath: "/bin/launchctl")
        p.arguments = ["kickstart", "-k", "gui/\(getuid())/\(label)"]
        try? p.run()
        p.waitUntilExit()
    }
}
