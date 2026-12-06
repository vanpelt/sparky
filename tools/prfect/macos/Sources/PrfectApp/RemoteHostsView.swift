import SwiftUI

/// Rex hosts this Mac approves for, with Touch ID (prfect rex approve).
struct RemoteHostsView: View {
    @Environment(Remotes.self) private var remotes
    @Environment(Daemon.self) private var daemon
    @State private var adding = false
    @State private var newHost = ""

    var body: some View {
        Form {
            Section {
                ForEach(remotes.hosts) { h in
                    HStack {
                        Image(systemName: "server.rack").foregroundStyle(.secondary)
                        VStack(alignment: .leading, spacing: 2) {
                            Text(h.name)
                            Text(remotes.state[h.name] ?? "Off").font(.caption).foregroundStyle(.secondary).lineLimit(2)
                            if h.enabled, let d = remotes.daemons[h.name] {
                                Text(hostSummary(d)).font(.caption).foregroundStyle(.secondary).lineLimit(1)
                            }
                        }
                        Spacer()
                        Toggle("Approve for \(h.name)", isOn: Binding(get: { h.enabled }, set: { remotes.set(h.name, enabled: $0) }))
                            .labelsHidden().toggleStyle(.switch)
                    }
                    .contextMenu {
                        Button("Remove", role: .destructive) { remotes.remove(h.name) }
                    }
                }
                if remotes.hosts.isEmpty {
                    Text("No hosts yet").foregroundStyle(.secondary)
                }
            } header: {
                Text("Controls")
            } footer: {
                Text("For Rex sessions that run on another machine, like a Mac mini or a Linux box: prfect forwards this Mac's Touch ID there, so its requests show and are approved here. Your prfect tab allows each Mac once.")
                    .foregroundStyle(.secondary)
            }
            // The other direction: a Mac you're at forwards its Touch ID
            // here, so this Mac's requests go to it (remote.go).
            Section {
                if let from = daemon.snapshot?.controlled_from {
                    HStack {
                        Image(systemName: "laptopcomputer.and.arrow.down").foregroundStyle(.secondary)
                        VStack(alignment: .leading, spacing: 2) {
                            Text(from)
                            Text("Its Touch ID approves this Mac's requests, and it shows this Mac's sessions. This Mac's vault steps aside while it's connected.")
                                .font(.caption).foregroundStyle(.secondary)
                        }
                    }
                } else if let pending = daemon.snapshot?.approving {
                    Text("\(pending) is connected: allow it in your prfect tab").foregroundStyle(.secondary)
                } else {
                    Text("No other Mac. On the Mac you're at, add \(Host.current().localizedName ?? "this Mac") above, there.")
                        .foregroundStyle(.secondary)
                }
            } header: {
                Text("Controlled From")
            }
        }
        .formStyle(.grouped)
        .navigationTitle("Remote Hosts")
        .toolbar {
            ToolbarItem(placement: .primaryAction) {
                Button("Add Host", systemImage: "plus") { adding = true }
            }
        }
        .alert("Add a Rex Host", isPresented: $adding) {
            TextField("Host", text: $newHost, prompt: Text("home-lab-m6"))
            Button("Cancel", role: .cancel) { newHost = "" }
            Button("Add") {
                remotes.add(newHost)
                newHost = ""
            }
        } message: {
            Text("The name rex -S takes for it.")
        }
    }
}

/// Everything prfectd did, newest first, across its sessions.
struct ActivityView: View {
    @Environment(Daemon.self) private var daemon
    @State private var search = ""

    struct Row: Identifiable {
        var id: Int
        var at: Date
        var ok: Bool
        var text: String
        var session: String
    }

    var body: some View {
        let rows = all.filter { search.isEmpty || $0.text.localizedCaseInsensitiveContains(search) || $0.session.localizedCaseInsensitiveContains(search) }
        Table(rows) {
            TableColumn("Time") { r in Text(r.at, format: .dateTime.hour().minute().second()).foregroundStyle(.secondary).monospacedDigit() }
                .width(min: 70, ideal: 80, max: 100)
            TableColumn("") { r in
                Image(systemName: r.ok ? "checkmark.circle.fill" : "circle").foregroundStyle(r.ok ? .green : .secondary)
            }
            .width(16)
            TableColumn("Session") { r in Text(r.session).foregroundStyle(.secondary) }
                .width(min: 80, ideal: 140)
            TableColumn("What happened") { r in Text(r.text) }
        }
        .overlay {
            if all.isEmpty {
                ContentUnavailableView("No Activity Yet", systemImage: "clock.arrow.circlepath")
            } else if rows.isEmpty {
                ContentUnavailableView.search(text: search)
            }
        }
        .searchable(text: $search, placement: .toolbar)
        .navigationTitle("Activity")
    }

    private var all: [Row] {
        guard let s = daemon.snapshot else { return [] }
        var out = s.events.map { (e: $0, session: "prfectd") }
        for session in s.sessions { out += session.events.map { (e: $0, session: session.title) } }
        return out.sorted { $0.e.at > $1.e.at }.enumerated().map {
            Row(id: $0.offset, at: $0.element.e.at, ok: $0.element.e.ok, text: $0.element.e.text, session: $0.element.session)
        }
    }
}

/// One line about a remote host's prfectd, as its forward shows it.
@MainActor
private func hostSummary(_ d: Daemon) -> String {
    guard d.connected, let s = d.snapshot else { return "prfectd not reachable yet" }
    let waiting = s.requests.count
    let lent = s.leaseCount
    var parts = ["prfectd \(s.version)", "\(s.sessions.count) session\(s.sessions.count == 1 ? "" : "s")"]
    if lent > 0 { parts.append("\(lent) lent") }
    if waiting > 0 { parts.append("\(waiting) waiting") }
    return parts.joined(separator: " · ")
}
