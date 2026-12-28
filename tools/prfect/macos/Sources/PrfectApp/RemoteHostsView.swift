import SwiftUI

/// Rex hosts this Mac approves for, with Touch ID (prfect rex approve).
struct RemoteHostsView: View {
    @Environment(Remotes.self) private var remotes
    @Environment(Daemon.self) private var daemon
    @State private var adding = false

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
                                if let since = d.snapshot?.locked_since {
                                    Label("Locked since \(since.formatted(date: .omitted, time: .shortened)): its requests wait until someone unlocks it",
                                          systemImage: "lock.fill")
                                        .font(.caption).foregroundStyle(d.snapshot?.needsUnlock == true ? .orange : .secondary)
                                } else if d.snapshot?.remote_key == true {
                                    Label("Locked: its remote key signs while you're in control", systemImage: "lock.open.fill")
                                        .font(.caption).foregroundStyle(.secondary)
                                }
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
        .sheet(isPresented: $adding) { AddHostSheet() }
    }
}

/// Adding a host: the ones Rex knows (prfect rex hosts), or any name
/// rex -S takes.
struct AddHostSheet: View {
    @Environment(Remotes.self) private var remotes
    @Environment(\.dismiss) private var dismiss
    @State private var known: [RexHost]?
    @State private var problem: String?
    @State private var typed = ""

    struct RexHost: Decodable, Identifiable {
        var name: String
        var endpoint: String?
        var id: String { name }
    }

    var body: some View {
        let added = Set(remotes.hosts.map(\.name))
        Form {
            Section {
                if let known {
                    let fresh = known.filter { !added.contains($0.name) }
                    if fresh.isEmpty {
                        Text(known.isEmpty ? "Rex knows no other hosts yet" : "You've added every host Rex knows")
                            .foregroundStyle(.secondary)
                    }
                    ForEach(fresh) { h in
                        Button { add(h.name) } label: {
                            HStack {
                                Image(systemName: "server.rack").foregroundStyle(.secondary)
                                VStack(alignment: .leading, spacing: 2) {
                                    Text(h.name)
                                    if let e = h.endpoint { Text(e).font(.caption).foregroundStyle(.secondary).lineLimit(1) }
                                }
                                Spacer()
                                Image(systemName: "plus.circle").foregroundStyle(.secondary)
                            }
                            .contentShape(Rectangle())
                        }
                        .buttonStyle(.plain)
                    }
                } else if let problem {
                    Text(problem).foregroundStyle(.secondary)
                } else {
                    ProgressView().controlSize(.small)
                }
            } header: {
                Text("Hosts Rex Knows")
            }
            Section {
                TextField("Host", text: $typed, prompt: Text("home-lab-m6"))
                    .onSubmit { add(typed) }
            } header: {
                Text("Another Host")
            } footer: {
                Text("Any name or address rex -S takes.").foregroundStyle(.secondary)
            }
        }
        .formStyle(.grouped)
        .frame(width: 420, height: 380)
        .toolbar {
            ToolbarItem(placement: .cancellationAction) { Button("Cancel") { dismiss() } }
            ToolbarItem(placement: .confirmationAction) {
                Button("Add") { add(typed) }.disabled(typed.trimmingCharacters(in: .whitespaces).isEmpty)
            }
        }
        .task {
            let r = await CLI.run(["rex", "hosts", "--json"])
            if r.ok, let h = try? JSONDecoder().decode([RexHost].self, from: Data(r.out.utf8)) {
                known = h
            } else {
                problem = r.ok ? "Couldn't read Rex's hosts" : r.message
            }
        }
    }

    private func add(_ name: String) {
        guard !name.trimmingCharacters(in: .whitespaces).isEmpty else { return }
        remotes.add(name)
        dismiss()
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
    if s.ready { parts.append("\(s.catalog.count) credential\(s.catalog.count == 1 ? "" : "s")") }
    if lent > 0 { parts.append("\(lent) lent") }
    if waiting > 0 { parts.append("\(waiting) waiting") }
    return parts.joined(separator: " · ")
}
