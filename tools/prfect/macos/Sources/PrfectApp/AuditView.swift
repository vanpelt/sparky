import SwiftUI

/// prfect audit: secrets sitting on this Mac outside prfect, grouped by
/// where they are, with Move for the ones prfect can take over.
struct AuditView: View {
    struct Finding: Decodable, Identifiable, Hashable {
        var area: String
        var `where`: String
        var what: String
        var move: String?
        var note: String?
        var lends: Bool?
        var id: String { area + "|" + `where` }
    }
    @State private var findings: [Finding]?
    @State private var failure: String?
    @State private var confirm: Finding?
    @State private var moved: [String: CLI.Result] = [:]
    @State private var loading = false

    private static let areas: [(String, String, String)] = [
        ("env", "Environment Variables", "dollarsign.square"),
        ("shell", "Shell Startup Files", "terminal"),
        ("file", "Config Files", "doc.text"),
        ("keychain", "Keychain", "key.viewfinder"),
        ("ssh", "SSH Keys", "lock.shield"),
        ("prfect", "prfect", "checkmark.seal"),
    ]

    var body: some View {
        Group {
            if let findings {
                if findings.isEmpty {
                    ContentUnavailableView("No Secrets Found", systemImage: "checkmark.shield",
                                           description: Text("Nothing in your environment, shell files, keychain or the usual config files."))
                } else {
                    List {
                        ForEach(Self.areas, id: \.0) { area, title, symbol in
                            let items = findings.filter { $0.area == area }
                            if !items.isEmpty {
                                Section {
                                    ForEach(items) { row($0) }
                                } header: {
                                    Label(title, systemImage: symbol)
                                }
                            }
                        }
                    }
                    .listStyle(.inset(alternatesRowBackgrounds: false))
                }
            } else if let failure {
                ContentUnavailableView("Couldn't Check", systemImage: "exclamationmark.triangle", description: Text(failure))
            } else {
                ProgressView("Checking this Mac…")
            }
        }
        .navigationTitle("Audit")
        .navigationSubtitle(subtitle)
        .toolbar {
            ToolbarItem {
                Button("Check Again", systemImage: "arrow.clockwise") { Task { await load() } }
                    .disabled(loading)
                    .keyboardShortcut("r")
            }
        }
        .task { if findings == nil { await load() } }
        .confirmationDialog("Move this secret into prfect?", isPresented: Binding(get: { confirm != nil }, set: { if !$0 { confirm = nil } }), presenting: confirm) { f in
            Button("Move") { Task { await move(f) } }
        } message: { f in
            Text("prfect runs this in your login shell:\n\n\(f.move ?? "")")
        }
    }

    private var subtitle: String {
        guard let f = findings else { return "" }
        let movable = f.filter { $0.move != nil && moved[$0.id]?.ok != true }.count
        return movable == 0 ? "\(f.count) found" : "\(f.count) found · \(movable) can move into prfect"
    }

    private func row(_ f: Finding) -> some View {
        HStack(alignment: .firstTextBaseline) {
            VStack(alignment: .leading, spacing: 3) {
                Text(f.what)
                Text(f.where).font(.callout.monospaced()).foregroundStyle(.secondary).textSelection(.enabled)
                if let r = moved[f.id] {
                    Label(r.ok ? "Moved into prfect" : r.message, systemImage: r.ok ? "checkmark.circle.fill" : "xmark.octagon.fill")
                        .font(.caption).foregroundStyle(r.ok ? .green : .red)
                } else if let n = f.note {
                    Text(n).font(.caption).foregroundStyle(.secondary)
                }
            }
            Spacer()
            if f.move != nil, moved[f.id]?.ok != true {
                Button("Move…") { confirm = f }
            }
        }
        .padding(.vertical, 3)
    }

    private func load() async {
        loading = true
        defer { loading = false }
        failure = nil
        // Your home folder, not the app's working directory (/): prfect skips
        // the folders macOS asks about (Documents, Desktop, other volumes…).
        let r = await CLI.run(["audit", "--json", "--dir", FileManager.default.homeDirectoryForCurrentUser.path])
        struct Out: Decodable { var findings: [Finding]? }
        if let o = try? JSONDecoder().decode(Out.self, from: Data(r.out.utf8)) {
            findings = o.findings ?? []
        } else {
            failure = r.message
        }
    }

    /// The suggested command, with prfect being the bundled one, in a login
    /// shell, so variables from your shell files are there (--from-env).
    private func move(_ f: Finding) async {
        guard var cmd = f.move else { return }
        if cmd.hasPrefix("prfect ") {
            cmd = "'" + CLI.path.replacingOccurrences(of: "'", with: "'\\''") + "'" + cmd.dropFirst("prfect".count)
        }
        moved[f.id] = await Shell.run(cmd)
    }
}

enum Shell {
    /// Runs a command in your login shell, with no terminal.
    static func run(_ cmd: String) async -> CLI.Result {
        await withCheckedContinuation { cont in
            DispatchQueue.global().async {
                let p = Process()
                p.executableURL = URL(fileURLWithPath: ProcessInfo.processInfo.environment["SHELL"] ?? "/bin/zsh")
                p.arguments = ["-lic", cmd]
                let out = Pipe(), err = Pipe()
                p.standardOutput = out
                p.standardError = err
                p.standardInput = FileHandle.nullDevice
                do { try p.run() } catch {
                    cont.resume(returning: CLI.Result(status: -1, out: "", err: error.localizedDescription))
                    return
                }
                let o = out.fileHandleForReading.readDataToEndOfFile()
                let e = err.fileHandleForReading.readDataToEndOfFile()
                p.waitUntilExit()
                cont.resume(returning: CLI.Result(status: p.terminationStatus, out: String(decoding: o, as: UTF8.self), err: String(decoding: e, as: UTF8.self)))
            }
        }
    }
}
