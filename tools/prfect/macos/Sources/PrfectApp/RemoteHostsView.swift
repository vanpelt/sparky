import SwiftUI

/// Rex hosts this Mac approves for, with Touch ID (prfect rex approve).
struct RemoteHostsView: View {
    @Environment(Remotes.self) private var remotes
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
                Text("Approve with This Mac's Touch ID")
            } footer: {
                Text("For Rex sessions that run on another machine, like a Mac mini or a Linux box: prfect forwards this Mac's Touch ID there, so requests from it are approved here. Your prfect tab allows each Mac once.")
                    .foregroundStyle(.secondary)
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
