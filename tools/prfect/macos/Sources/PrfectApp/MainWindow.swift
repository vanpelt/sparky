import SwiftUI

/// The app's window: a sidebar of what prfect does, and its content.
struct MainWindow: View {
    static let id = "main"

    /// Opens the window and brings it in front of every other app's.
    /// openWindow alone leaves a window that's already open where it is
    /// (behind other apps, or minimized), and NSApp.activate() is only a
    /// request on macOS 14+, which the system turns down while the menu bar
    /// menu that asked is still closing. So: become a regular app, open,
    /// then on the next turn of the run loop (the menu gone) activate and
    /// order the window front ourselves.
    @MainActor static func bringForward(_ openWindow: OpenWindowAction) {
        NSApp.setActivationPolicy(.regular)
        openWindow(id: id)
        DispatchQueue.main.async {
            NSApp.activate(ignoringOtherApps: true)
            // SwiftUI names the window after its id (sometimes with a suffix).
            guard let w = NSApp.windows.first(where: { $0.identifier?.rawValue.hasPrefix(id) == true })
                ?? NSApp.windows.first(where: { $0.canBecomeMain }) else { return }
            if w.isMiniaturized { w.deminiaturize(nil) }
            w.makeKeyAndOrderFront(nil)
            w.orderFrontRegardless()
        }
    }
    @Environment(Daemon.self) private var daemon
    @Environment(Remotes.self) private var remotes
    @Environment(Router.self) private var router

    var body: some View {
        @Bindable var router = router
        NavigationSplitView {
            List(selection: Binding(get: { router.section }, set: { if let s = $0 { router.section = s } })) {
                Section {
                    ForEach([SidebarItem.requests, .sessions, .credentials]) { row($0) }
                }
                Section("Setup") {
                    ForEach([SidebarItem.hooks, .audit, .remotes]) { row($0) }
                }
                Section("History") {
                    row(.activity)
                }
            }
            .listStyle(.sidebar)
            .navigationSplitViewColumnWidth(min: 180, ideal: 200, max: 260)
            .safeAreaInset(edge: .bottom) {
                VStack(alignment: .leading, spacing: 12) {
                    if router.hooks.needsSetup {
                        Button { router.section = .hooks } label: {
                            Label("Connect a shell or agent", systemImage: "exclamationmark.circle.fill")
                                .font(.callout).foregroundStyle(.orange).fixedSize(horizontal: false, vertical: true)
                        }.buttonStyle(.plain)
                    }
                    DaemonStatus()
                }.padding(10)
            }
        } detail: {
            Group {
                let remoteView = !remotes.following.isEmpty && [.requests, .sessions, .credentials].contains(router.section)
                let needsLocal = !remoteView && ![.remotes, .audit, .hooks].contains(router.section)
                if needsLocal && !daemon.connected {
                    NotRunningView()
                } else if needsLocal, let s = daemon.snapshot, !s.ready {
                    NoCatalogView(snapshot: s)
                } else {
                    switch router.section {
                    case .requests: RequestsView()
                    case .sessions: SessionsView()
                    case .credentials: CredentialsView()
                    case .hooks: AgentSettings()
                    case .audit: AuditView()
                    case .remotes: RemoteHostsView()
                    case .activity: ActivityView()
                    }
                }
            }
            .frame(minWidth: 520, maxWidth: .infinity, minHeight: 400, maxHeight: .infinity)
            // Every state of the detail is titled for its section; a view
            // with its own title (and subtitle) overrides it.
            .navigationTitle(router.section.title)
            .modifier(BlendedToolbar())
        }
        .sheet(isPresented: $router.adding) { AddCredentialSheet() }
        .onAppear { NSApp.setActivationPolicy(.regular) }
        .onReceive(NotificationCenter.default.publisher(for: NSApplication.didBecomeActiveNotification)) { _ in
            Task { await router.hooks.refresh() }
        }
        .onDisappear { NSApp.setActivationPolicy(.accessory) }
    }

    private func row(_ item: SidebarItem) -> some View {
        let ds = [daemon] + remotes.following
        let count = item == .requests ? ds.reduce(0) { $0 + ($1.snapshot?.requests.count ?? 0) }
            : item == .sessions ? ds.reduce(0) { $0 + ($1.snapshot?.sessions.count ?? 0) } : 0
        return Label(item.title, systemImage: item.symbol)
            .badge(count)
            .tag(item)
    }
}

/// The sidebar's footer: is prfectd running, and who approves.
struct DaemonStatus: View {
    @Environment(Daemon.self) private var daemon

    var body: some View {
        HStack(spacing: 8) {
            Circle().fill(color).frame(width: 8, height: 8)
            VStack(alignment: .leading, spacing: 1) {
                Text(title).font(.callout)
                Text(detail).font(.caption).foregroundStyle(.secondary).lineLimit(1)
            }
            Spacer(minLength: 0)
        }
        .help(daemon.snapshot.map { "prfectd \($0.version), pid \($0.pid), \($0.server)" } ?? "")
    }

    private var color: Color {
        guard daemon.connected, let s = daemon.snapshot else { return .red }
        return s.ready ? .green : .orange
    }
    private var title: String {
        guard daemon.connected, let s = daemon.snapshot else { return "prfectd stopped" }
        return s.ready ? "prfectd running" : s.fetching == true ? "Approve in your tab" : "No credential list"
    }
    private var detail: String {
        guard let s = daemon.snapshot, daemon.connected else { return "No credentials can be lent" }
        return s.approver ?? "Approve in your prfect tab"
    }
}

struct NotRunningView: View {
    var body: some View {
        ContentUnavailableView {
            Label("prfectd Isn't Running", systemImage: "bolt.horizontal.circle")
        } description: {
            Text("prfectd lends your credentials to agents and shells on this Mac, one approval at a time. To only approve for other machines, add them under Remote Hosts instead.")
        } actions: {
            Button("Start prfectd") {
                try? LoginItem.set(true)
                LoginItem.restart()
            }
            .buttonStyle(.borderedProminent)
        }
    }
}

struct NoCatalogView: View {
    @Environment(Daemon.self) private var daemon
    let snapshot: Snapshot

    var body: some View {
        ContentUnavailableView {
            Label("Share Your Credential List", systemImage: "list.bullet.rectangle.portrait")
        } description: {
            Text("prfectd needs the names and hosts of your credentials (never a secret) from your prfect tab before agents can ask for one.")
            if let w = snapshot.waiting, snapshot.fetching != true {
                Text(w).font(.caption).foregroundStyle(.secondary)
            }
        } actions: {
            if snapshot.fetching == true {
                ProgressView("Waiting for you to approve it in your prfect tab…").controlSize(.small)
                Button("Show My prfect Tab") { daemon.showTab() }
                    .buttonStyle(.borderedProminent)
            } else {
                Button("Open Your prfect Tab") { Task { await daemon.connect() } }
                    .buttonStyle(.borderedProminent)
            }
        }
    }
}

// ---- Requests ----

struct RequestsView: View {
    @Environment(Daemon.self) private var daemon
    @Environment(Remotes.self) private var remotes
    @Environment(Router.self) private var router

    var body: some View {
        // This Mac's, then each remote host's (remote.go); each card answers
        // through its own prfectd.
        let all = ([daemon] + remotes.following).flatMap { d in (d.snapshot?.requests ?? []).map { (d, $0.0, $0.1) } }
        let reqs = all.map { ($0.1, $0.2) }
        Group {
            if reqs.isEmpty {
                ContentUnavailableView("Nothing Waiting", systemImage: "hand.raised",
                                       description: Text("When an agent needs a credential, its request appears here and in a notification."))
            } else {
                ScrollView {
                    VStack(spacing: 16) {
                        ForEach(Array(reqs.enumerated()), id: \.element.1.key) { i, pair in
                            let (session, r) = pair
                            let selected = router.request == RequestRef(session: session.key, request: r.key)
                            // Return and Escape answer the selected request, else the oldest.
                            RequestCard(session: session, request: r, selected: selected,
                                        primary: router.request.map { $0.request == r.key } ?? (i == 0))
                                .environment(all[i].0)
                        }
                    }
                    .padding(20)
                    .frame(maxWidth: 640)
                    .frame(maxWidth: .infinity)
                }
            }
        }
        .navigationTitle("Requests")
        .navigationSubtitle(reqs.isEmpty ? "" : "\(reqs.count) waiting")
    }
}

/// A waiting request in full: who, why, what it would reach, and the answers.
struct RequestCard: View {
    @Environment(Daemon.self) private var daemon
    let session: Session
    let request: Request
    var selected = false
    var primary = false

    var body: some View {
        // A remote host's vault request waits for the prfect app there:
        // only it can supply the secret (vault.go), so it isn't ours to approve.
        let theirVault = request.vault == true && daemon.host != nil
        let canApprove = !theirVault && (request.vault == true || (session.approver ?? daemon.snapshot?.approver) != nil)
        VStack(alignment: .leading, spacing: 14) {
            HStack(alignment: .firstTextBaseline) {
                VStack(alignment: .leading, spacing: 4) {
                    Text("\(shortWho) wants \(request.label)")
                        .font(.title3.weight(.semibold))
                    Text(session.title + (daemon.host.map { " on \($0)" } ?? "")).foregroundStyle(.secondary)
                }
                Spacer()
                TimelineView(.periodic(from: .now, by: 1)) { ctx in
                    Label(shortLeft(request.expires, now: ctx.date), systemImage: "timer")
                        .font(.callout.monospacedDigit())
                        .foregroundStyle(.secondary)
                        .help("The request gives up after this long without an answer")
                }
            }
            if let host = daemon.host, daemon.snapshot?.locked_since != nil {
                Label("\(host) is locked. It can't reach your prfect tab until someone unlocks it, so this waits.",
                      systemImage: "lock.fill")
                    .font(.callout).foregroundStyle(.orange)
            }
            if let v = request.verdict {
                VerdictView(verdict: v)
            }
            if let why = request.why, !why.isEmpty {
                Text("“\(why)”")
                    .font(.body)
                    .padding(10)
                    .frame(maxWidth: .infinity, alignment: .leading)
                    .background(.quaternary.opacity(0.5), in: RoundedRectangle(cornerRadius: 8))
            }
            Grid(alignment: .leading, horizontalSpacing: 16, verticalSpacing: 6) {
                fact("Request", request.command, mono: true)
                if let p = request.pane?.Label, !p.isEmpty { fact("Pane", p) }
                if let repo = request.repo, !repo.isEmpty {
                    if request.kind == "github-app" {
                        fact("Repository", "\(repo) only")
                        fact("Can", (request.perms ?? [:]).sorted { $0.key < $1.key }.map { "\($0.key) \($0.value)" }.joined(separator: ", "))
                    } else {
                        fact("Repository", "\(repo) — REST and git; GraphQL isn't pinned")
                        fact("Token", "Yours: it can do what you can")
                    }
                } else {
                    fact("Sent to", request.hosts.joined(separator: ", "))
                }
                if let limits = request.allow, !limits.isEmpty {
                    fact("Limited to", limits.joined(separator: "\n"), mono: true)
                }
                if let a = request.asked_for, a > 0 {
                    fact("Asked for", shortLeft(Date.now.addingTimeInterval(TimeInterval(a))))
                }
            }
            Divider()
            HStack {
                Button("Deny", role: .destructive) { answer(0) }
                    .keyboardShortcut(primary ? .cancelAction : nil)
                Spacer()
                if let t = request.touch, !t.isEmpty {
                    Text(t).font(.callout).foregroundStyle(.secondary)
                }
                if theirVault {
                    Text("Waiting for the prfect app on \(daemon.host ?? "")").foregroundStyle(.secondary)
                } else if canApprove {
                    Menu("Approve for 15 Minutes") {
                        Button("Approve for 1 Hour") { answer(3600) }
                        Button("Approve for This Session") { answer(-1) }
                    } primaryAction: { answer(900) }
                    .menuStyle(.borderedButton)
                    .fixedSize()
                    .keyboardShortcut(primary ? .defaultAction : nil)
                } else {
                    Button("Approve in Your prfect Tab…") { daemon.showTab() }
                        .keyboardShortcut(primary ? .defaultAction : nil)
                }
            }
            if let busy = daemon.busy {
                Label(busy, systemImage: "hourglass").font(.caption).foregroundStyle(.secondary)
            } else if let flash = daemon.flash {
                // An answer that failed said nothing before: Approve seemed dead.
                Label(flash, systemImage: "exclamationmark.triangle.fill")
                    .font(.caption).foregroundStyle(.red).textSelection(.enabled)
            }
            if theirVault {
                Label("\(daemon.host ?? "That host")'s own prfect vault holds this credential, so only Touch ID there can approve it. It hands requests to this Mac once your prfect tab has allowed Touch ID on this Mac for it.",
                      systemImage: "touchid")
                    .font(.caption).foregroundStyle(.secondary)
            }
            if canApprove {
                Label(request.vault == true
                      ? "This Mac's vault answers it. One Touch ID unlocks this session for the time you choose."
                      : daemon.snapshot?.controlled_from.map { "Approving asks for Touch ID on \($0). Your tab checks the signature, so a click alone can't approve." }
                        ?? "Approving asks for Touch ID. Your tab checks the signature, so a click alone can't approve.",
                      systemImage: "touchid")
                    .font(.caption).foregroundStyle(.secondary)
            }
        }
        .padding(20)
        .background(.background, in: RoundedRectangle(cornerRadius: 12))
        .overlay(RoundedRectangle(cornerRadius: 12).strokeBorder(selected ? Color.accentColor : Color.secondary.opacity(0.2), lineWidth: selected ? 2 : 1))
    }

    /// Who's asking, without the agent's mode when the verdict below says it.
    private var shortWho: String {
        guard let s = request.verdict?.summary, request.who.hasPrefix(s), let open = s.lastIndex(of: "(") else { return request.who }
        return String(s[..<open]).trimmingCharacters(in: .whitespaces) + request.who.dropFirst(s.count)
    }

    private func fact(_ k: String, _ v: String, mono: Bool = false) -> some View {
        GridRow {
            Text(k).foregroundStyle(.secondary).gridColumnAlignment(.trailing)
            Text(v).font(mono ? .body.monospaced() : .body).textSelection(.enabled)
        }
    }

    private func answer(_ ttl: Int) {
        Task { await daemon.answer(session: session.key, request: request.key, ttl: ttl) }
    }
}

/// The detail column is one surface, toolbar included: no lighter band and
/// no rule above the content, as in Finder or Mail. The surface runs under
/// the toolbar, and the toolbar draws no background of its own.
struct BlendedToolbar: ViewModifier {
    func body(content: Content) -> some View {
        let surfaced = content.background(Color(nsColor: .windowBackgroundColor).ignoresSafeArea())
        if #available(macOS 15.0, *) {
            surfaced.toolbarBackgroundVisibility(.hidden, for: .windowToolbar)
        } else {
            surfaced.toolbarBackground(.hidden, for: .windowToolbar)
        }
    }
}
