import SwiftUI

/// What agents can ask for: the catalog your tab shared (names and hosts,
/// never a secret), and who holds each now.
struct CredentialsView: View {
    @Environment(Daemon.self) private var daemon
    @Environment(Remotes.self) private var remotes
    @State private var selectedPlace: String?

    static func source(local: Daemon, following: [Daemon], selected: String?) -> Daemon {
        let hosts = [local] + following
        if let selected, let match = hosts.first(where: { $0.place == selected }) { return match }
        return hosts.first { $0.connected && $0.snapshot?.catalog.isEmpty == false } ?? following.first ?? local
    }

    var body: some View {
        let hosts = [daemon] + remotes.following
        let source = Self.source(local: daemon, following: remotes.following, selected: selectedPlace)
        VStack(spacing: 0) {
            if hosts.count > 1 {
                HStack {
                    Picker("Host", selection: Binding(get: { source.place }, set: { selectedPlace = $0 })) {
                        ForEach(hosts, id: \.place) { d in
                            Text("\(d.place) · \(d.connected ? String(d.snapshot?.catalog.count ?? 0) : "Offline")").tag(d.place)
                        }
                    }.fixedSize()
                    Spacer()
                    if source.host != nil { Text("Remote credentials").foregroundStyle(.secondary) }
                }.padding(12)
                Divider()
            }
            CredentialTable().environment(source).id(source.place)
        }
    }
}

private struct CredentialTable: View {
    @Environment(Daemon.self) private var daemon
    @Environment(Router.self) private var router
    @State private var selection: CatalogEntry.ID?
    @State private var search = ""

    var body: some View {
        let s = daemon.connected ? daemon.snapshot : nil
        let all = s?.catalog ?? []
        let rows = search.isEmpty ? all : all.filter {
            $0.name.localizedCaseInsensitiveContains(search) || $0.hosts.joined().localizedCaseInsensitiveContains(search)
        }
        VStack(spacing: 0) {
        if daemon.host == nil, let h = s?.health, !h.isEmpty { HealthBanner(health: h) }
        Table(rows, selection: $selection) {
            TableColumn("Name") { c in
                HStack(spacing: 8) {
                    ServiceIcon(style: ServiceStyle.of(c), size: 20)
                    Text(c.name)
                    if let h = s?.health?.first(where: { $0.id == c.id }) {
                        Image(systemName: "exclamationmark.triangle.fill").foregroundStyle(.orange)
                            .help(h.hint ?? h.problem)
                    }
                }
            }
            TableColumn("Sent to") { c in Text(c.hosts.joined(separator: ", ")).foregroundStyle(.secondary) }
            TableColumn("Variable") { c in Text(c.variable.map { "$" + $0 } ?? "").font(.body.monospaced()) }
                .width(min: 90, ideal: 150)
            TableColumn("Lent to") { c in
                let n = holders(c.id, s).count
                Text(n == 0 ? "—" : "\(n) session\(n == 1 ? "" : "s")").foregroundStyle(n == 0 ? .secondary : .primary)
            }
            .width(min: 70, ideal: 90)
            TableColumn("From") { c in Text(c.from.map { "Team \($0)" } ?? "Your vault").foregroundStyle(.secondary) }
                .width(min: 70, ideal: 100)
        }
        .overlay {
            if !daemon.connected {
                ContentUnavailableView("Host Unavailable", systemImage: "network.slash", description: Text(daemon.place))
            } else if daemon.host != nil && all.isEmpty {
                ContentUnavailableView("No Remote Credentials", systemImage: "key",
                                       description: Text(s?.waiting ?? "No credentials shared by this host yet."))
            } else if all.isEmpty {
                ContentUnavailableView {
                    Label("No Credentials", systemImage: "key")
                } description: {
                    Text("Add an API key and agents can ask for it. The secret is sealed for your vault and never stored on this Mac.")
                } actions: {
                    Button("New Credential…") { router.adding = true }.buttonStyle(.borderedProminent)
                }
            } else if rows.isEmpty {
                ContentUnavailableView.search(text: search)
            }
        }
        }
        .searchable(text: $search, placement: .toolbar, prompt: "Name or host")
        .navigationTitle("Credentials")
        .navigationSubtitle(daemon.host ?? (all.isEmpty ? "" : "\(all.count) in your vault"))
        .toolbar {
            ToolbarItem {
                Button("Fetch Again", systemImage: "arrow.clockwise") { Task { await daemon.connect() } }
                    .help("Ask your prfect tab for the credential list again")
                    .keyboardShortcut("r")
            }
            if daemon.host == nil {
                ToolbarItem(placement: .primaryAction) {
                    Button("New Credential", systemImage: "plus") { router.adding = true }
                        .help("Add a credential to your vault")
                }
            }
        }
        .inspector(isPresented: Binding(get: { selection != nil }, set: { if !$0 { selection = nil } })) {
            if let c = all.first(where: { $0.id == selection }) {
                CredentialInspector(entry: c, holders: holders(c.id, s), health: s?.health?.first { $0.id == c.id }, classifying: s?.classifying == true, remote: daemon.host != nil)
                    .inspectorColumnWidth(min: 240, ideal: 280)
            }
        }
    }

    private func holders(_ id: Int64, _ s: Snapshot?) -> [(Session, Lease)] {
        (s?.sessions ?? []).flatMap { session in session.leases.filter { $0.id == id }.map { (session, $0) } }
    }
}

struct CredentialInspector: View {
    let entry: CatalogEntry
    let holders: [(Session, Lease)]
    var health: CredHealth?
    var classifying = false
    var remote = false

    var body: some View {
        Form {
            if let h = health {
                Section {
                    Label((h.hint ?? h.problem).capitalizedFirst, systemImage: "exclamationmark.triangle.fill")
                        .foregroundStyle(.orange)
                    if !remote && h.canRelogin { ReloginButton(id: h.id) }
                }
            }
            Section {
                HStack(spacing: 10) {
                    ServiceIcon(style: ServiceStyle.of(entry), size: 34)
                    VStack(alignment: .leading, spacing: 1) {
                        Text(entry.name).font(.headline)
                        Text("#\(entry.id) · " + ServiceStyle.of(entry).name).font(.caption).foregroundStyle(.secondary)
                    }
                }
                if entry.sign == "oauth" {
                    LabeledContent("Tool receives", value: entry.lentAs)
                    LabeledContent("prfect sends", value: "A short-lived OAuth access token")
                        .multilineTextAlignment(.trailing)
                } else {
                    LabeledContent("Lent as", value: entry.lentAs)
                }
                if entry.env == "GH_TOKEN" && entry.hosts.contains("api.github.com") {
                    LabeledContent("gh routing", value: "Unix socket when available")
                    if entry.kind != "github-app" {
                        LabeledContent("Token refresh", value: entry.sign == "oauth" ? "Automatic through prfect" : "Manual")
                        if !remote && entry.sign != "oauth" {
                            Text("To switch to rotating tokens, run prfect relogin '#\(entry.id)' --expiring in Terminal.")
                                .font(.caption).foregroundStyle(.secondary).textSelection(.enabled)
                        }
                    }
                }
                if let env = entry.variable { LabeledContent("Variable") { Text("$" + env).font(.body.monospaced()) } }
                if let b = entry.base_url_env { LabeledContent("Base URL") { Text("$" + b).font(.body.monospaced()) } }
                if let p = entry.project { LabeledContent("Project", value: p) }
                LabeledContent("Certificate", value: entry.needsCA ? "prfect's, per session" : "None needed")
                if entry.require_approval == true {
                    LabeledContent("Approval") {
                        VStack(alignment: .trailing, spacing: 2) {
                            Text("Always ask")
                            Text("Every session asks you before it gets this one, whatever the program asking looks like. Change it in your tab.")
                                .font(.caption).foregroundStyle(.secondary).multilineTextAlignment(.trailing)
                        }
                    }
                } else if classifying && entry.kind != "github-app" {
                    LabeledContent("Approval") {
                        VStack(alignment: .trailing, spacing: 2) {
                            Text("Automatic")
                            Text("Lent without asking unless something about the program asking looks off. Mark it “always ask” in your tab to approve every session.")
                                .font(.caption).foregroundStyle(.secondary).multilineTextAlignment(.trailing)
                        }
                    }
                }
            }
            Section("Only sent to") {
                ForEach(entry.hosts, id: \.self) { Text($0).font(.body.monospaced()) }
            }
            if let limits = entry.allow, !limits.isEmpty {
                Section("Limited to") {
                    ForEach(limits, id: \.self) { Text($0).font(.body.monospaced()) }
                }
            }
            Section("Lent now") {
                if holders.isEmpty { Text("To no one").foregroundStyle(.secondary) }
                ForEach(holders, id: \.1.key) { s, l in
                    LabeledContent(s.title, value: l.until.map { shortLeft($0) + " left" } ?? "Session")
                }
            }
        }
        .formStyle(.grouped)
    }
}

extension CatalogEntry {
    /// The variable tools read it from (AWS's own pair, Google's metadata
    /// server: none of theirs is the secret).
    var variable: String? {
        switch sign {
        case "aws-sigv4": "AWS_ACCESS_KEY_ID"
        case "google": nil
        default: env
        }
    }

    var lentAs: String {
        if kind == "github-app" { return "A token for one repository" }
        switch sign {
        case "aws-sigv4": return "Each request signed again"
        case "google": return "Access tokens (metadata server)"
        case "jwt": return "A fresh token per request"
        case "oauth":
            let placeholder = !(env ?? "").isEmpty
            if !(base_url_env ?? "").isEmpty {
                return placeholder ? "A placeholder and a local base URL" : "A local base URL"
            }
            return placeholder ? "A placeholder" : "No credentials"
        default: return base_url_env != nil ? "Base URL, and a placeholder" : "A placeholder"
        }
    }

    /// Lent through HTTPS_PROXY, so tools trust prfect's per-session CA.
    var needsCA: Bool {
        if let intercept { return intercept }
        switch sign {
        case "aws-sigv4", "google": return false
        default: return base_url == nil
        }
    }
}
