import SwiftUI

/// The audit's last findings, kept between visits and launches
/// (Application Support/prfect/audit.json: names, lengths and locations,
/// never a secret). Shown at once; checked again in the background when
/// they're a day old, or when you ask, with the old ones up meanwhile.
@MainActor @Observable
final class AuditStore {
    static let shared = AuditStore()
    static let maxAge: TimeInterval = 24 * 3600

    struct Finding: Codable, Identifiable, Hashable {
        var area: String
        var `where`: String
        var what: String
        var move: String?
        var note: String?
        var lends: Bool?
        var copies: Bool { move?.contains(" --from-keychain ") == true }
        var id: String { area + "|" + `where` }
    }

    /// What was moved into prfect on this Mac (prfect restore --json: no
    /// secrets), each with Move Back.
    struct Moved: Decodable, Identifiable, Hashable {
        var credential: Int64
        var name: String
        var kind: String
        var path: String?
        var key: String?
        var service: String?
        var id: String { "\(credential)|\(kind)|\(path ?? "")|\(key ?? "")|\(service ?? "")" }

        var place: String {
            switch kind {
            case "gh-keychain": return "gh's keychain item (\(key ?? ""))"
            case "git-helper": return "git's stored login for \(service ?? "")"
            case "shell": return "\(path ?? "") ($\(key ?? ""))"
            case "netrc", "git-credentials": return "\(path ?? "") (\(key ?? ""))"
            default: return path ?? kind
            }
        }
    }

    private(set) var moved: [Moved] = []
    private(set) var movingBack: Int64?
    var movedBack: [Int64: CLI.Result] = [:]

    private(set) var findings: [Finding]?
    private(set) var checked: Date?
    private(set) var checking = false
    private(set) var failure: String?
    var results: [String: CLI.Result] = [:]

    private struct Saved: Codable {
        var version = 2
        var checked: Date
        var findings: [Finding]
    }

    private static var file: URL {
        FileManager.default.urls(for: .applicationSupportDirectory, in: .userDomainMask)[0]
            .appendingPathComponent("prfect/audit.json")
    }

    private static let decoder: JSONDecoder = {
        let d = JSONDecoder()
        d.dateDecodingStrategy = .iso8601
        return d
    }()

    private init() {
        if let d = try? Data(contentsOf: Self.file), let s = try? Self.decoder.decode(Saved.self, from: d), s.version == 2 {
            (findings, checked) = (s.findings, s.checked)
        }
    }

    var stale: Bool { checked.map { -$0.timeIntervalSinceNow > Self.maxAge } ?? true }

    /// Checks again if they're a day old (or never were).
    func refreshIfStale() async {
        if stale { await check() }
    }

    func check() async {
        guard !checking else { return }
        checking = true
        defer { checking = false }
        // Your home folder, not the app's working directory (/): prfect skips
        // the folders macOS asks about (Documents, Desktop, other volumes…).
        let r = await CLI.run(["audit", "--json", "--dir", FileManager.default.homeDirectoryForCurrentUser.path])
        struct Out: Decodable { var findings: [Finding]? }
        guard let o = try? JSONDecoder().decode(Out.self, from: Data(r.out.utf8)) else {
            failure = r.message
            return
        }
        failure = nil
        (findings, checked) = (o.findings ?? [], Date())
        // What moved is gone from (or changed in) the new findings.
        results = results.filter { id, _ in findings?.contains { $0.id == id } == true }
        save()
        await loadMoved()
    }

    private func save() {
        guard let findings, let checked else { return }
        let enc = JSONEncoder()
        enc.dateEncodingStrategy = .iso8601
        guard let d = try? enc.encode(Saved(checked: checked, findings: findings)) else { return }
        try? FileManager.default.createDirectory(at: Self.file.deletingLastPathComponent(), withIntermediateDirectories: true)
        try? d.write(to: Self.file, options: [.atomic])
        try? FileManager.default.setAttributes([.posixPermissions: 0o600], ofItemAtPath: Self.file.path)
    }

    /// The suggested command, with prfect being the bundled one, in a login
    /// shell, so variables from your shell files are there (--from-env).
    /// Then checks again, in the background.
    func move(_ f: Finding) async {
        guard var cmd = f.move else { return }
        if cmd.hasPrefix("prfect ") {
            cmd = "'" + CLI.path.replacingOccurrences(of: "'", with: "'\\''") + "'" + cmd.dropFirst("prfect".count)
        }
        let r = await Shell.run(cmd)
        results[f.id] = r
        if r.ok { await check() }
    }

    func loadMoved() async {
        let r = await CLI.run(["restore", "--json"])
        struct Out: Decodable { var moved: [Moved] }
        if let o = try? JSONDecoder().decode(Out.self, from: Data(r.out.utf8)) { moved = o.moved }
    }

    /// Puts a credential's secret back everywhere it was moved from. Your
    /// prfect tab asks first (it opens the vault item).
    func moveBack(_ credential: Int64) async {
        movingBack = credential
        defer { movingBack = nil }
        let r = await CLI.run(["restore", String(credential)])
        movedBack[credential] = r
        await check()
    }
}

/// prfect audit: secrets sitting on this Mac outside prfect, grouped by
/// where they are, with Move for the ones prfect can take over.
struct AuditView: View {
    typealias Finding = AuditStore.Finding
    @Environment(Daemon.self) private var daemon
    @State private var store = AuditStore.shared
    @State private var confirm: Finding?
    @State private var confirmBack: Int64?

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
            if let findings = store.findings {
                if findings.isEmpty && store.moved.isEmpty {
                    ContentUnavailableView("No Secrets Found", systemImage: "checkmark.shield",
                                           description: Text("Nothing in your environment, shell files, keychain or the usual config files."))
                } else {
                    List {
                        if !daemon.connected, findings.contains(where: { $0.move != nil }) {
                            noDaemonNote
                        }
                        if let f = store.failure {
                            Label("Couldn't check again: \(f)", systemImage: "exclamationmark.triangle")
                                .font(.callout).foregroundStyle(.secondary)
                        }
                        if !store.moved.isEmpty {
                            Section {
                                ForEach(movedGroups, id: \.0) { id, places in movedRow(id, places) }
                            } header: {
                                Label("Moved into prfect", systemImage: "arrow.right.to.line")
                            } footer: {
                                Text("Each place holds a placeholder of the secret's shape. Move Back puts the real one there again; your prfect tab asks first.")
                                    .font(.caption).foregroundStyle(.secondary)
                            }
                        }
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
            } else if let failure = store.failure {
                ContentUnavailableView("Couldn't Check", systemImage: "exclamationmark.triangle", description: Text(failure))
            } else {
                ProgressView("Checking this Mac…")
            }
        }
        .navigationTitle("Audit")
        .navigationSubtitle(subtitle)
        .toolbar {
            ToolbarItem {
                if store.checking {
                    ProgressView().controlSize(.small)
                } else {
                    Button("Check Again", systemImage: "arrow.clockwise") { Task { await store.check() } }
                        .keyboardShortcut("r")
                }
            }
        }
        // At once if stale; then again whenever they turn a day old while
        // you're here.
        .task {
            await store.loadMoved()
            while !Task.isCancelled {
                await store.refreshIfStale()
                let left = store.checked.map { AuditStore.maxAge + $0.timeIntervalSinceNow } ?? 60
                try? await Task.sleep(for: .seconds(max(60, left)))
            }
        }
        .confirmationDialog("Put this secret back?", isPresented: Binding(get: { confirmBack != nil }, set: { if !$0 { confirmBack = nil } }), presenting: confirmBack) { id in
            Button("Move Back") { Task { await store.moveBack(id) } }
        } message: { id in
            let places = store.moved.filter { $0.credential == id }.map(\.place).joined(separator: "\n")
            Text("The real secret goes back in:\n\n\(places)\n\nAnything running as you can read it there again. The vault keeps its copy.")
        }
        .confirmationDialog(confirm?.copies == true ? "Copy this token into prfect?" : "Move this secret into prfect?", isPresented: Binding(get: { confirm != nil }, set: { if !$0 { confirm = nil } }), presenting: confirm) { f in
            Button(f.copies ? "Copy" : "Move") { Task { await store.move(f) } }
        } message: { f in
            Text("\(f.note ?? "")\n\nprfect runs this in your login shell:\n\n\(f.move ?? "")")
        }
    }

    /// Why Move is off: what a move leaves behind is a stand-in, and only
    /// prfectd puts the real secret back in a request.
    private var noDaemonNote: some View {
        HStack(alignment: .firstTextBaseline, spacing: 10) {
            Image(systemName: "bolt.horizontal.circle").foregroundStyle(.orange)
            VStack(alignment: .leading, spacing: 4) {
                Text("Moving a secret needs prfectd running on this Mac")
                Text("A move leaves a stand-in where the secret was, and prfectd is what lends the real one to the shells and agents that need it. Without it, whatever used the secret here would stop working. This list is only a look: nothing has changed.")
                    .font(.callout).foregroundStyle(.secondary)
                    .fixedSize(horizontal: false, vertical: true)
                Button("Start prfectd") {
                    try? LoginItem.set(true)
                    LoginItem.restart()
                }
                .controlSize(.small)
                .padding(.top, 2)
            }
        }
        .padding(.vertical, 4)
    }

    private var subtitle: String {
        guard let f = store.findings else { return "" }
        var parts = ["\(f.count) found"]
        let movable = f.filter { $0.move != nil && store.results[$0.id]?.ok != true }.count
        if movable > 0 { parts.append(daemon.connected ? "\(movable) can move into prfect" : "\(movable) could move into prfect with prfectd running") }
        if store.checking {
            parts.append("checking…")
        } else if let c = store.checked {
            parts.append("checked " + c.formatted(.relative(presentation: .named)))
        }
        return parts.joined(separator: " · ")
    }

    private var movedGroups: [(Int64, [AuditStore.Moved])] {
        Dictionary(grouping: store.moved, by: \.credential).sorted { $0.key < $1.key }.map { ($0.key, $0.value) }
    }

    private func movedRow(_ id: Int64, _ places: [AuditStore.Moved]) -> some View {
        HStack(alignment: .firstTextBaseline) {
            VStack(alignment: .leading, spacing: 3) {
                Text("\(places[0].name)  #\(id)")
                ForEach(places) { p in
                    Text(p.place).font(.callout.monospaced()).foregroundStyle(.secondary).textSelection(.enabled)
                }
                if let r = store.movedBack[id], !r.ok {
                    Label(r.message, systemImage: "xmark.octagon.fill").font(.caption).foregroundStyle(.red)
                }
            }
            Spacer()
            if store.movingBack == id {
                ProgressView().controlSize(.small)
            } else {
                Button("Move Back…") { confirmBack = id }
                    .disabled(store.movingBack != nil)
            }
        }
        .padding(.vertical, 3)
    }

    private func row(_ f: Finding) -> some View {
        HStack(alignment: .firstTextBaseline) {
            VStack(alignment: .leading, spacing: 3) {
                Text(f.what)
                Text(f.where).font(.callout.monospaced()).foregroundStyle(.secondary).textSelection(.enabled)
                if let r = store.results[f.id] {
                    Label(r.ok ? (f.copies ? "Copied into prfect" : "Moved into prfect") : r.message, systemImage: r.ok ? "checkmark.circle.fill" : "xmark.octagon.fill")
                        .font(.caption).foregroundStyle(r.ok ? .green : .red)
                } else if let n = f.note {
                    Text(n).font(.caption).foregroundStyle(.secondary)
                }
            }
            Spacer()
            if f.move != nil, store.results[f.id]?.ok != true {
                Button(f.copies ? "Copy…" : "Move…") { confirm = f }
                    .disabled(!f.copies && !daemon.connected)
                    .help(f.copies || daemon.connected ? "" : "Moving needs prfectd running on this Mac")
            }
        }
        .padding(.vertical, 3)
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
