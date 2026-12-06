import SwiftUI

/// The menu bar menu. A native menu: what's waiting first, each with its
/// answers; then the sessions and what they hold; then the window.
struct StatusMenu: View {
    @Environment(Daemon.self) private var daemon
    @Environment(Router.self) private var router
    @Environment(VaultService.self) private var vault
    @Environment(Notifier.self) private var notifier
    @Environment(\.openWindow) private var openWindow

    var body: some View {
        if notifier.off {
            Button("Notifications Are Off — Turn On…") { Notifier.openSettings() }
            Divider()
        }
        if let s = daemon.snapshot, daemon.connected {
            if !s.ready && s.fetching == true {
                Button("Approve Sharing in Your prfect Tab…") { daemon.showTab() }
            } else {
                Text(statusLine(s))
            }
            if !s.ready && s.fetching != true {
                Button("Share Credential List from Your Tab…") { Task { await daemon.connect() } }
            }
            let reqs = s.requests
            if !reqs.isEmpty {
                Divider()
                Section("Waiting for You") {
                    ForEach(reqs, id: \.1.key) { session, r in
                        Menu("\(r.label) — \(r.who)") {
                            Text(r.why.map { "“\($0)”" } ?? r.command)
                            Text("in \(session.title)")
                            Divider()
                            if r.vault == true || (session.approver ?? s.approver) != nil {
                                Button("Approve for 15 Minutes") { answer(session, r, 900) }
                                Button("Approve for 1 Hour") { answer(session, r, 3600) }
                                Button("Approve for This Session") { answer(session, r, -1) }
                            } else {
                                Button("Approve in Your prfect Tab…") { daemon.showTab() }
                            }
                            Button("Deny") { answer(session, r, 0) }
                            Divider()
                            Button("Show Details…") {
                                router.show(session: session.key, request: r.key)
                                openMain()
                            }
                        }
                    }
                }
            }
            if VaultService.supported && s.ready {
                Divider()
                Section("This Mac's Vault") {
                    if vault.refreshing {
                        Button("Approve in Your prfect Tab…") { daemon.showTab() }
                        if let fp = vault.fingerprint { Text("Your tab should show \(fp)") }
                    } else {
                        Button(vault.count == 0 ? "Keep Credentials on This Mac…" : "Refresh from Your Tab (\(vault.count) kept)") {
                            Task { await vault.refresh() }
                        }
                    }
                    ForEach(vault.grants) { g in
                        Text("Unlocked for \(g.scope), \(shortLeft(g.until)) left")
                    }
                    if !vault.grants.isEmpty {
                        Button("Lock Now") { vault.lockAll() }
                    }
                    if let p = vault.problem { Text(p).foregroundStyle(.secondary) }
                }
            }
            let held = s.sessions.filter { !$0.leases.isEmpty }
            if !held.isEmpty {
                Divider()
                Section("Lent") {
                    ForEach(held) { session in
                        Menu(session.title) {
                            ForEach(session.leases) { l in
                                Button("Revoke \(l.label) (\(l.until.map { shortLeft($0) + " left" } ?? "this session"))") {
                                    Task { await daemon.revoke(session: session.key, lease: l.key) }
                                }
                            }
                            Divider()
                            Button("End Session") { Task { await daemon.end(session: session.key) } }
                        }
                    }
                    Button("Revoke Everything") { Task { await daemon.revokeAll() } }
                }
            }
        } else {
            Text("prfectd isn't running")
            SettingsLink { Text("Start It at Login…") }
        }
        Divider()
        Button("Open prfect") { openMain() }
            .keyboardShortcut("o")
            .onAppear { notifier.check() } // the menu opened: still allowed?
        Button("New Credential…") {
            router.section = .credentials
            router.adding = true
            openMain()
        }
        SettingsLink { Text("Settings…") }
            .keyboardShortcut(",")
        Divider()
        Button("Quit prfect") { NSApp.terminate(nil) }
            .keyboardShortcut("q")
    }

    private func statusLine(_ s: Snapshot) -> String {
        guard s.ready else { return s.fetching == true ? "Approve sharing your credential list in your prfect tab" : "No credential list yet" }
        let n = s.leaseCount
        return n == 0 ? "Nothing lent · \(s.catalog.count) credentials" : "\(n) lent · \(s.catalog.count) credentials"
    }

    private func answer(_ s: Session, _ r: Request, _ ttl: Int) {
        Task { await daemon.answer(session: s.key, request: r.key, ttl: ttl) }
    }

    private func openMain() {
        openWindow(id: MainWindow.id)
        NSApp.activate()
    }
}
