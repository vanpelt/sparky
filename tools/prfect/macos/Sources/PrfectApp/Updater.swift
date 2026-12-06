import AppKit
import Foundation
import Observation

/// Keeps the app current, with the checks prfect upgrade makes: the bundled
/// prfect downloads the release's app, checks its SHA-256, build provenance,
/// signature (our team, this bundle id), notarization and version, and only
/// then swaps the bundle (app_update.go). Then the app reopens itself.
/// prfectd, which runs from inside the bundle, restarts on the new binary
/// once nothing is lent.
///
/// Only a release build updates itself: a development build (a version
/// that isn't X.Y.Z, or not a bundle) is left alone.
@MainActor @Observable
final class Updater {
    var latest: String?
    var available = false
    var installing = false
    var problem: String?
    var checked: Date?

    /// Install as soon as one is out and nothing is waiting for you.
    var automatic: Bool {
        didSet { UserDefaults.standard.set(automatic, forKey: "autoUpdate") }
    }

    /// Asked before an automatic install: nothing waiting for an answer.
    @ObservationIgnored var idle: () -> Bool = { true }

    static let checkEvery: Duration = .seconds(6 * 60 * 60)

    init() {
        automatic = UserDefaults.standard.object(forKey: "autoUpdate") as? Bool ?? true
    }

    var current: String { Bundle.main.object(forInfoDictionaryKey: "CFBundleShortVersionString") as? String ?? "dev" }

    /// Whether this build may update itself at all.
    var supported: Bool {
        guard Bundle.main.bundleIdentifier == "sh.cvp.prfect.app", Bundle.main.bundlePath.hasSuffix(".app") else { return false }
        guard ProcessInfo.processInfo.environment["PRFECT_NO_UPDATE_CHECK"] == nil else { return false }
        let parts = current.split(separator: ".")
        return parts.count == 3 && parts.allSatisfy { $0.allSatisfy(\.isNumber) }
    }

    func start() {
        guard supported else { return }
        Task { [weak self] in
            try? await Task.sleep(for: .seconds(30)) // let prfectd and the vault settle first
            while let self {
                await self.check()
                if self.available && self.automatic && self.idle() { await self.install() }
                try? await Task.sleep(for: Self.checkEvery)
            }
        }
    }

    func check() async {
        guard supported else { return }
        let r = await CLI.run(["upgrade", "--app", Bundle.main.bundlePath, "--check", "--json"])
        checked = .now
        struct Reply: Decodable { var latest: String; var newer: Bool }
        guard r.ok, let reply = try? JSONDecoder().decode(Reply.self, from: Data(r.out.utf8)) else {
            problem = r.ok ? "couldn't read the release check" : r.message
            return
        }
        problem = nil
        latest = reply.latest
        available = reply.newer
    }

    /// Downloads, checks and installs the latest, then reopens the app.
    func install() async {
        guard supported, let v = latest, !installing else { return }
        installing = true
        problem = nil
        let r = await CLI.run(["upgrade", "--app", Bundle.main.bundlePath, "--version", v])
        installing = false
        guard r.ok else {
            problem = r.message
            return
        }
        relaunch()
    }

    /// Opens the (new) bundle once this process has gone.
    private func relaunch() {
        let p = Process()
        p.executableURL = URL(fileURLWithPath: "/bin/sh")
        p.arguments = ["-c", "while kill -0 \"$1\" 2>/dev/null; do sleep 0.2; done; /usr/bin/open \"$0\"",
                       Bundle.main.bundlePath, String(ProcessInfo.processInfo.processIdentifier)]
        try? p.run()
        NSApp.terminate(nil)
    }
}
