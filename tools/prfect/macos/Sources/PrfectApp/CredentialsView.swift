import SwiftUI

/// What agents can ask for: the catalog your tab shared (names and hosts,
/// never a secret), and who holds each now.
struct CredentialsView: View {
    @Environment(Daemon.self) private var daemon
    @Environment(Router.self) private var router
    @State private var selection: CatalogEntry.ID?
    @State private var search = ""

    var body: some View {
        let s = daemon.snapshot
        let all = s?.catalog ?? []
        let rows = search.isEmpty ? all : all.filter {
            $0.name.localizedCaseInsensitiveContains(search) || $0.hosts.joined().localizedCaseInsensitiveContains(search)
        }
        Table(rows, selection: $selection) {
            TableColumn("Name") { c in
                Label(c.name, systemImage: c.kind == "github-app" ? "app.badge" : "key")
            }
            TableColumn("Sent to") { c in Text(c.hosts.joined(separator: ", ")).foregroundStyle(.secondary) }
            TableColumn("Variable") { c in Text(c.env.map { "$" + $0 } ?? "").font(.body.monospaced()) }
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
            if all.isEmpty {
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
        .searchable(text: $search, placement: .toolbar, prompt: "Name or host")
        .navigationTitle("Credentials")
        .navigationSubtitle(all.isEmpty ? "" : "\(all.count) in your vault")
        .toolbar {
            ToolbarItem {
                Button("Fetch Again", systemImage: "arrow.clockwise") { Task { await daemon.connect() } }
                    .help("Ask your prfect tab for the credential list again")
                    .keyboardShortcut("r")
            }
            ToolbarItem(placement: .primaryAction) {
                Button("New Credential", systemImage: "plus") { router.adding = true }
                    .help("Add a credential to your vault")
            }
        }
        .inspector(isPresented: Binding(get: { selection != nil }, set: { if !$0 { selection = nil } })) {
            if let c = all.first(where: { $0.id == selection }) {
                CredentialInspector(entry: c, holders: holders(c.id, s))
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

    var body: some View {
        Form {
            Section {
                LabeledContent("Name", value: entry.name)
                LabeledContent("Kind", value: entry.kind == "github-app" ? "GitHub App" : "API credential")
                if let env = entry.env { LabeledContent("Variable") { Text("$" + env).font(.body.monospaced()) } }
                LabeledContent("Number", value: "#\(entry.id)")
            }
            Section("Only sent to") {
                ForEach(entry.hosts, id: \.self) { Text($0).font(.body.monospaced()) }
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

/// New Credential: prfect add's presets. The secret goes to the bundled
/// binary on stdin; it's sealed for your vault and prfectd fetches the list
/// again.
struct AddCredentialSheet: View {
    struct Preset: Identifiable {
        var id: String
        var name: String
        var hint: String
    }
    static let presets = [
        Preset(id: "github", name: "GitHub", hint: "A token from github.com/settings/tokens, or your gh login"),
        Preset(id: "openai", name: "OpenAI", hint: "platform.openai.com/api-keys"),
        Preset(id: "anthropic", name: "Anthropic", hint: "console.anthropic.com/settings/keys"),
        Preset(id: "cloudflare", name: "Cloudflare", hint: "dash.cloudflare.com/profile/api-tokens"),
        Preset(id: "huggingface", name: "Hugging Face", hint: "huggingface.co/settings/tokens"),
        Preset(id: "npm", name: "npm", hint: "npmjs.com → Access Tokens"),
        Preset(id: "custom", name: "Other Service", hint: "Any API that takes a key in a header"),
    ]
    @Environment(\.dismiss) private var dismiss
    @Environment(Daemon.self) private var daemon
    @State private var preset = "github"
    @State private var name = ""
    @State private var secret = ""
    @State private var fromGH = false
    @State private var hosts = ""
    @State private var env = ""
    @State private var header = "Authorization: Bearer {secret}"
    @State private var running = false
    @State private var failure: String?

    var body: some View {
        let p = Self.presets.first { $0.id == preset }!
        VStack(spacing: 0) {
            Form {
                Section {
                    Picker("Service", selection: $preset) {
                        ForEach(Self.presets) { Text($0.name).tag($0.id) }
                    }
                    TextField("Name", text: $name, prompt: Text(preset == "custom" ? "Required" : p.name))
                } footer: {
                    Text(p.hint).foregroundStyle(.secondary)
                }
                Section {
                    if preset == "github" {
                        Toggle("Use my gh login", isOn: $fromGH)
                    }
                    if !(preset == "github" && fromGH) {
                        SecureField("Secret", text: $secret, prompt: Text("Paste the key"))
                    }
                } footer: {
                    Text(preset == "github" && fromGH
                         ? "Moves the token gh uses (gh auth token) into your vault. GitHub tokens are lent one repository at a time."
                         : "Sealed on this Mac for your vault. Only your prfect tab can open it.")
                        .foregroundStyle(.secondary)
                }
                if preset == "custom" {
                    Section("Where it goes") {
                        TextField("Hosts", text: $hosts, prompt: Text("api.example.com, uploads.example.com"))
                        TextField("Variable", text: $env, prompt: Text("EXAMPLE_API_KEY"))
                        TextField("Header", text: $header)
                    }
                }
                if let failure {
                    Label(failure, systemImage: "exclamationmark.triangle.fill").foregroundStyle(.red)
                }
            }
            .formStyle(.grouped)
            .scrollDisabled(true)
            Divider()
            HStack {
                if running { ProgressView().controlSize(.small) }
                Spacer()
                Button("Cancel", role: .cancel) { dismiss() }.keyboardShortcut(.cancelAction)
                Button("Add Credential") { Task { await add() } }
                    .keyboardShortcut(.defaultAction)
                    .disabled(!valid || running)
            }
            .padding(16)
        }
        .frame(width: 480)
        .fixedSize(horizontal: false, vertical: true)
    }

    private var valid: Bool {
        if preset == "custom" && (name.isEmpty || hosts.isEmpty || (env.isEmpty && header.isEmpty)) { return false }
        return !secret.isEmpty || (preset == "github" && fromGH)
    }

    private func add() async {
        running = true
        failure = nil
        defer { running = false }
        var args = ["add", preset]
        if !name.isEmpty { args += ["--name", name] }
        if preset == "github" && fromGH { args.append("--from-gh") }
        if preset == "custom" {
            args += ["--hosts", hosts]
            if !env.isEmpty { args += ["--env", env] }
            if !header.isEmpty { args += ["--header", header] }
        }
        let input = (preset == "github" && fromGH) ? Data() : Data(secret.utf8)
        let r = await CLI.run(args, stdin: input)
        secret = ""
        if r.ok {
            dismiss()
        } else {
            failure = r.message
        }
    }
}
