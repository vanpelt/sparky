import PrfectVault
import SwiftUI

@main
struct PrfectApp: App {
    @NSApplicationDelegateAdaptor(AppDelegate.self) private var delegate

    init() {
        Hardening.apply()
        // The vault's checks that need the signed app (docs/VAULT-APP.md).
        if CommandLine.arguments.contains("--vault-selftest") {
            if #available(macOS 26.0, *) { exit(VaultSelfTest.run() ? 0 : 1) }
            print("FAIL: the vault needs macOS 26"); exit(1)
        }
        // Both ends of prfectd's socket checking each other (DaemonSocket,
        // vault.go): one harmless call that only the app may make.
        if CommandLine.arguments.contains("--socket-selftest") {
            do {
                let (status, body) = try DaemonSocket.callSync("DELETE", "/v1/vault")
                print("prfectd (\(DaemonSocket.path)) is signed by our team; it answered \(status): \(String(decoding: body, as: UTF8.self).trimmingCharacters(in: .whitespacesAndNewlines))")
                exit(status == 200 ? 0 : 1)
            } catch {
                print("refused: \(error)"); exit(1)
            }
        }
    }

    var body: some Scene {
        // The menu bar: a native menu, like any other status item.
        MenuBarExtra {
            StatusMenu()
                .environment(delegate.updater)
                .environment(delegate.daemon)
                .environment(delegate.remotes)
                .environment(delegate.router)
                .environment(delegate.vault)
                .environment(delegate.notifier)
        } label: {
            MenuBarIcon()
                .environment(delegate.daemon)
                .environment(delegate.router)
                .environment(delegate.remotes)
        }
        .menuBarExtraStyle(.menu)

        // The app's window: everything prfectd knows, and setup.
        Window("prfect", id: MainWindow.id) {
            MainWindow()
                .environment(delegate.daemon)
                .environment(delegate.router)
                .environment(delegate.remotes)
        }
        .defaultSize(width: 860, height: 560)
        .windowToolbarStyle(.unified)
        .commands { AppCommands(router: delegate.router) }

        Settings {
            SettingsView()
                .environment(delegate.router)
                .environment(delegate.updater)
                .environment(delegate.daemon)
        }
    }
}

/// The menu bar icon: a key, filled while something's lent, with the count
/// of requests waiting for you.
struct MenuBarIcon: View {
    @Environment(Daemon.self) private var daemon
    @Environment(Remotes.self) private var remotes
    @Environment(Router.self) private var router
    @Environment(\.openWindow) private var openWindow

    var body: some View {
        let s = daemon.snapshot
        let waiting = (s?.requests.count ?? 0) + remotes.following.reduce(0) { $0 + ($1.snapshot?.requests.count ?? 0) }
        let lent = (s?.leaseCount ?? 0) > 0
        // Up if this Mac's prfectd is, or a remote host's this Mac approves for.
        let up = daemon.connected || remotes.following.contains { $0.connected }
        HStack(spacing: 3) {
            // "key.horizontal.slash" isn't an SF Symbol: it drew nothing.
            Image(systemName: !up ? "key.slash" : (lent || waiting > 0) ? "key.horizontal.fill" : "key.horizontal")
            if waiting > 0 { Text("\(waiting)").monospacedDigit() }
        }
        // A notification's body was clicked (Notifier): show its request.
        .onChange(of: router.wantsWindow) { _, want in
            guard want else { return }
            router.wantsWindow = false
            MainWindow.bringForward(openWindow)
        }
    }
}

struct AppCommands: Commands {
    let router: Router
    @Environment(\.openWindow) private var openWindow

    var body: some Commands {
        CommandGroup(replacing: .newItem) {
            Button("New Credential…") {
                router.section = .credentials
                router.adding = true
                openWindow(id: MainWindow.id)
            }
            .keyboardShortcut("n")
        }
        CommandGroup(after: .sidebar) {
            ForEach(SidebarItem.allCases) { item in
                Button(item.title) { router.section = item }
                    .keyboardShortcut(item.shortcut, modifiers: .command)
            }
            Divider()
        }
    }
}

@MainActor
final class AppDelegate: NSObject, NSApplicationDelegate {
    let daemon = Daemon()
    let vault = VaultService()
    let remotes = Remotes()
    let updater = Updater()
    let router = Router()
    lazy var notifier = Notifier(daemon: daemon)

    func applicationDidFinishLaunching(_ n: Notification) {
        Task { await router.hooks.refresh() }
        // Renders the New Credential sheet's steps to PNGs, then quits: a
        // look at the UI without clicking through it.
        if let i = CommandLine.arguments.firstIndex(of: "--tour-add-credential"), i + 1 < CommandLine.arguments.count {
            Task { await AddCredentialTour.run(into: CommandLine.arguments[i + 1]) }
            return
        }
        if let i = CommandLine.arguments.firstIndex(of: "--tour-classifier"), i + 1 < CommandLine.arguments.count {
            Task { await ClassifierTour.run(into: CommandLine.arguments[i + 1]) }
            return
        }
        // One copy at a time. Two (say /Applications and a build, both
        // sh.cvp.prfect.app, the second launched by a notification's click)
        // each forward to the same remote hosts, and cut each other off.
        if let id = Bundle.main.bundleIdentifier,
           let other = NSRunningApplication.runningApplications(withBundleIdentifier: id)
               .first(where: { $0 != .current && !$0.isTerminated }) {
            other.activate()
            NSApp.terminate(nil)
            return
        }
        // A menu bar app: in the Dock only while its window is open.
        NSApp.setActivationPolicy(.accessory)
        // prfectd at login, the first time: the app is its home on a Mac.
        if !UserDefaults.standard.bool(forKey: "registeredDaemon") {
            UserDefaults.standard.set(true, forKey: "registeredDaemon")
            try? LoginItem.set(true)
        }
        notifier.setUp()
        notifier.show = { [weak self] session, request in
            self?.router.show(session: session, request: request)
        }
        daemon.vault = vault
        daemon.onNewRequest = { [weak self] s, r in
            // A session you unlocked is answered at once: nothing to notify.
            if self?.vault.offer(s, r) == true { return }
            self?.notifier.post(s, r)
        }
        daemon.onRequestGone = { [weak self] id in self?.notifier.remove(id) }
        daemon.onRelogin = { [weak self] s, c, name in self?.notifier.postRelogin(s, c, name: name) }
        notifier.reloginShown = { [weak self] _ in
            self?.router.section = .credentials
            self?.router.wantsWindow = true
        }
        // A remote host's prfectd (through its forward): its requests notify
        // here too, and their answers go back to it (remote.go).
        notifier.remote = { [weak self] host in self?.remotes.daemon(host) }
        remotes.configure = { [weak self] d in
            d.onNewRequest = { s, r in self?.notifier.post(s, r, from: d) }
            d.onRequestGone = { id in self?.notifier.remove(id) }
            d.onNeedsUnlock = { [weak d] needs in
                guard let d, let host = d.host else { return }
                if needs { self?.notifier.postUnlock(d) } else { self?.notifier.remove(Notifier.unlockID(host)) }
            }
        }
        daemon.start()
        vault.start()
        remotes.startEnabled()
        // Updates install on their own only while nothing waits for you.
        updater.idle = { [weak self] in
            guard let self else { return false }
            return (self.daemon.snapshot?.requests.isEmpty ?? true)
                && self.remotes.following.allSatisfy { $0.snapshot?.requests.isEmpty ?? true }
                && !self.vault.refreshing
        }
        updater.start()
        // prfectd should be running but isn't reachable (a rebuilt app's
        // agent can fail to spawn): register its agent again, at most every
        // 30 seconds.
        Task { [daemon] in
            try? await Task.sleep(for: .seconds(4))
            while true {
                if !daemon.connected && LoginItem.service.status == .enabled {
                    LoginItem.repair()
                }
                try? await Task.sleep(for: .seconds(30))
            }
        }
    }

    func applicationShouldHandleReopen(_ sender: NSApplication, hasVisibleWindows: Bool) -> Bool {
        if !hasVisibleWindows { router.wantsWindow = true }
        return true
    }

    func applicationWillTerminate(_ n: Notification) {
        vault.leave()
        remotes.stopAll()
    }
}
