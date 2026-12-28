import SwiftUI

/// The menu bar menu. A native menu: what's waiting first, each with its
/// answers; then the sessions and what they hold; then the window.
struct StatusMenu: View {
    @Environment(Daemon.self) private var daemon
    @Environment(Remotes.self) private var remotes
    @Environment(Router.self) private var router
    @Environment(VaultService.self) private var vault
    @Environment(Notifier.self) private var notifier
    @Environment(Updater.self) private var updater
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
        } else {
            Text("prfectd isn't running on this Mac")
            // Following remote hosts, this Mac can be only their approver.
            if remotes.following.isEmpty { SettingsLink { Text("Start It at Login…") } }
        }
        // A host nobody's at, locked while something waits on it.
        let locked = remotes.following.filter { $0.snapshot?.needsUnlock == true }
        if !locked.isEmpty {
            Divider()
            ForEach(locked, id: \.place) { d in
                Label("Unlock \(d.host ?? "") so its requests can go through", systemImage: "lock.fill")
            }
        }
        // This Mac's requests, then each remote host's (remote.go).
        let reqs = ((daemon.connected ? [daemon] : []) + remotes.following).flatMap { d in (d.snapshot?.requests ?? []).map { (d, $0.0, $0.1) } }
        if !reqs.isEmpty {
            Divider()
            Section("Waiting for You") {
                ForEach(reqs, id: \.2.key) { d, session, r in
                    Menu("\(r.label) — \(r.who)" + (d.host.map { " on \($0)" } ?? "")) {
                        Text(r.why.map { "“\($0)”" } ?? r.command)
                        Text("in \(session.title)" + (d.host.map { " on \($0)" } ?? ""))
                        if let v = r.verdict {
                            if let s = v.summary { Text(s) }
                            if v.ask {
                                Section("Why prfect asks") {
                                    ForEach(v.reasons, id: \.self) { c in Text((c.level == "ask" ? "✗ " : "! ") + c.text) }
                                }
                            }
                        }
                        Divider()
                        if r.vault == true && d.host != nil {
                            Text("Waiting for the prfect app on \(d.host ?? "")")
                        } else if r.vault == true || (session.approver ?? d.snapshot?.approver) != nil {
                            Button("Approve for 15 Minutes") { answer(d, session, r, 900) }
                            Button("Approve for 1 Hour") { answer(d, session, r, 3600) }
                            Button("Approve for This Session") { answer(d, session, r, -1) }
                        } else {
                            Button("Approve in Your prfect Tab…") { d.showTab() }
                        }
                        Button("Deny") { answer(d, session, r, 0) }
                        Divider()
                        Button("Show Details…") {
                            router.show(session: session.key, request: r.key)
                            openMain()
                        }
                    }
                }
            }
        }
        if let s = daemon.snapshot, daemon.connected {
            if let from = s.controlled_from {
                Divider()
                Text("Controlled from \(from): requests go there")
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
        }
        Divider()
        if updater.installing {
            Text("Updating to prfect \(updater.latest ?? "")…")
        } else if updater.available, let v = updater.latest {
            Button("Update to prfect \(v) and Relaunch") { Task { await updater.install() } }
        }
        if let p = updater.problem, updater.available { Text("Update failed: \(p)").foregroundStyle(.secondary) }
        if router.hooks.needsSetup {
            Button("Connect a Shell or Agent…") {
                router.section = .hooks
                openMain()
            }
        }
        Button("Open prfect") { openMain() }
            .keyboardShortcut("o")
            .onAppear { notifier.check(); Task { await router.hooks.refresh() } } // the menu opened: still allowed?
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

    private func answer(_ d: Daemon, _ s: Session, _ r: Request, _ ttl: Int) {
        Task { await d.answer(session: s.key, request: r.key, ttl: ttl) }
    }

    private func openMain() {
        MainWindow.bringForward(openWindow)
    }
}
