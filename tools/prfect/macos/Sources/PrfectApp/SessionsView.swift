import SwiftUI

/// Every session prfectd serves, and what each holds.
struct SessionsView: View {
    @Environment(Daemon.self) private var daemon
    @Environment(Remotes.self) private var remotes
    @Environment(Router.self) private var router

    private var daemons: [Daemon] { [daemon] + remotes.following }

    var body: some View {
        @Bindable var router = router
        let all = daemons.flatMap { d in (d.connected ? d.snapshot?.sessions ?? [] : []).map { (d, $0) } }
        let refs = all.map { SessionRef(host: $0.0.host, key: $0.1.key) }
        HSplitView {
            List(selection: $router.session) {
                ForEach(daemons, id: \.place) { d in
                    let ss = d.connected ? d.snapshot?.sessions ?? [] : []
                    if !ss.isEmpty || !remotes.following.isEmpty {
                        Section(d.place) {
                            if !d.connected {
                                Text("Not reachable").foregroundStyle(.secondary)
                            } else if ss.isEmpty {
                                Text("No active sessions").foregroundStyle(.secondary)
                            }
                            ForEach(ss) { s in
                                SessionListRow(session: s).tag(SessionRef(host: d.host, key: s.key))
                            }
                        }
                    }
                }
            }
            .frame(minWidth: 220, idealWidth: 240, maxWidth: 320)
            Group {
                if let ref = router.session, let (d, s) = all.first(where: { $0.0.host == ref.host && $0.1.key == ref.key }) {
                    SessionDetail(session: s).environment(d).id(ref)
                } else if refs.isEmpty {
                    ContentUnavailableView("No Sessions", systemImage: "terminal",
                                           description: Text("A session appears when a shell or agent asks prfect for credentials."))
                } else {
                    ContentUnavailableView("Select a Session", systemImage: "sidebar.left")
                }
            }
            .frame(minWidth: 320, maxWidth: .infinity, maxHeight: .infinity)
        }
        .navigationTitle("Sessions")
        .toolbar {
            ToolbarItem {
                Button("Revoke All on This Mac", systemImage: "xmark.octagon") { Task { await daemon.revokeAll() } }
                    .disabled((daemon.snapshot?.leaseCount ?? 0) == 0)
                    .help("End every lease on this Mac")
            }
        }
        .onChange(of: refs, initial: true) { _, updated in
            if router.session.map(updated.contains) != true { router.session = updated.first }
        }
    }
}

struct SessionListRow: View {
    let session: Session
    var body: some View {
        HStack {
            Image(systemName: session.rex ? "terminal" : "sparkles")
                .foregroundStyle(.secondary).frame(width: 18)
            VStack(alignment: .leading, spacing: 2) {
                Text(session.title).lineLimit(1)
                Text(summary).font(.caption).foregroundStyle(.secondary)
            }
            Spacer()
            if !session.waiting.isEmpty {
                Image(systemName: "hand.raised.fill").foregroundStyle(.orange)
                    .help("\(session.waiting.count) waiting for you")
            } else if session.suggest?.contains(where: { $0.action == "relogin" }) == true {
                Image(systemName: "exclamationmark.triangle.fill").foregroundStyle(.orange)
                    .help("It will likely want a credential that needs you to sign in again")
            }
        }
        .padding(.vertical, 2)
    }
    private var summary: String {
        let n = session.leases.count
        if let src = session.source, !src.isEmpty { return src + (n == 0 ? "" : " · \(n) lent") }
        return n == 0 ? (session.rex ? "Rex session" : "Session") + " · nothing lent" : "\(n) lent"
    }
}

struct SessionDetail: View {
    @Environment(Daemon.self) private var daemon
    let session: Session
    @State private var confirmEnd = false

    var body: some View {
        Form {
            Section {
                LabeledContent("Kind", value: session.rex ? "Rex session" : "Named session")
                LabeledContent("ID") { Text(session.key).textSelection(.enabled).font(.callout.monospaced()) }
                LabeledContent("Last request") { Text(session.seen, style: .relative) + Text(" ago") }
                LabeledContent("Approves with", value: session.approver ?? "Your prfect tab")
                if let src = session.source, !src.isEmpty {
                    LabeledContent("Started in") { Text(src).font(.body.monospaced()).textSelection(.enabled) }
                }
            }
            if daemon.host == nil, let sug = session.suggest, !sug.isEmpty {
                Section("Likely to Want") {
                    ForEach(sug, id: \.self) { SuggestionRow(clue: $0) }
                }
            }
            ForEach(session.waiting) { r in
                Section("Waiting") { RequestCard(session: session, request: r) }
            }
            Section("Lent") {
                if session.leases.isEmpty {
                    Text("Nothing. Agents ask when they need something.").foregroundStyle(.secondary)
                }
                ForEach(session.leases) { l in LeaseRow(session: session, lease: l) }
            }
            Section("Recent") {
                ForEach(session.events.suffix(12).reversed(), id: \.self) { e in EventRow(event: e) }
            }
        }
        .formStyle(.grouped)
        .toolbar {
            ToolbarItem {
                Button("End Session", systemImage: "stop.circle") { confirmEnd = true }
                    .help("End this session and every lease it holds")
            }
        }
        .confirmationDialog("End “\(session.title)”?", isPresented: $confirmEnd) {
            Button("End Session", role: .destructive) { Task { await daemon.end(session: session.key) } }
        } message: {
            Text("Every credential it holds is revoked now. It starts again the next time something in it asks.")
        }
    }
}

struct LeaseRow: View {
    @Environment(Daemon.self) private var daemon
    let session: Session
    let lease: Lease

    var body: some View {
        HStack(alignment: .firstTextBaseline) {
            Image(systemName: "circle.fill").font(.system(size: 8)).foregroundStyle(.green)
            VStack(alignment: .leading, spacing: 3) {
                Text(lease.label)
                Text("\(lease.who ?? lease.for) · \(lease.requests) request\(lease.requests == 1 ? "" : "s")")
                    .font(.caption).foregroundStyle(.secondary)
                if let p = lease.perms, !p.isEmpty {
                    Text(p.sorted { $0.key < $1.key }.map { "\($0.key) \($0.value)" }.joined(separator: ", "))
                        .font(.caption).foregroundStyle(.secondary)
                }
            }
            Spacer()
            TimelineView(.periodic(from: .now, by: 30)) { ctx in
                Text(lease.until.map { shortLeft($0, now: ctx.date) + " left" } ?? "Until the session ends")
                    .font(.callout.monospacedDigit()).foregroundStyle(.secondary)
            }
            Button("Revoke") { Task { await daemon.revoke(session: session.key, lease: lease.key) } }
                .controlSize(.small)
        }
    }
}

struct EventRow: View {
    let event: Event
    var body: some View {
        HStack(alignment: .firstTextBaseline, spacing: 8) {
            Image(systemName: event.ok ? "checkmark.circle.fill" : "circle")
                .foregroundStyle(event.ok ? .green : .secondary).font(.caption)
            Text(event.text).fixedSize(horizontal: false, vertical: true)
            Spacer()
            Text(event.at, style: .time).font(.caption).foregroundStyle(.secondary)
        }
    }
}
