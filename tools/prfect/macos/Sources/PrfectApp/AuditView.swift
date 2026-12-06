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
        var id: String { area + "|" + `where` }
    }

    private(set) var findings: [Finding]?
    private(set) var checked: Date?
    private(set) var checking = false
    private(set) var failure: String?
    var moved: [String: CLI.Result] = [:]

    private struct Saved: Codable {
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
        if let d = try? Data(contentsOf: Self.file), let s = try? Self.decoder.decode(Saved.self, from: d) {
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
        moved = moved.filter { id, _ in findings?.contains { $0.id == id } == true }
        save()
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
        moved[f.id] = r
        if r.ok { await check() }
    }
}

/// prfect audit: secrets sitting on this Mac outside prfect, grouped by
/// where they are, with Move for the ones prfect can take over.
struct AuditView: View {
    typealias Finding = AuditStore.Finding
    @State private var store = AuditStore.shared
    @State private var confirm: Finding?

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
                if findings.isEmpty {
                    ContentUnavailableView("No Secrets Found", systemImage: "checkmark.shield",
                                           description: Text("Nothing in your environment, shell files, keychain or the usual config files."))
                } else {
                    List {
                        if let f = store.failure {
                            Label("Couldn't check again: \(f)", systemImage: "exclamationmark.triangle")
                                .font(.callout).foregroundStyle(.secondary)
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
            while !Task.isCancelled {
                await store.refreshIfStale()
                let left = store.checked.map { AuditStore.maxAge + $0.timeIntervalSinceNow } ?? 60
                try? await Task.sleep(for: .seconds(max(60, left)))
            }
        }
        .confirmationDialog("Move this secret into prfect?", isPresented: Binding(get: { confirm != nil }, set: { if !$0 { confirm = nil } }), presenting: confirm) { f in
            Button("Move") { Task { await store.move(f) } }
        } message: { f in
            Text("prfect runs this in your login shell:\n\n\(f.move ?? "")")
        }
    }

    private var subtitle: String {
        guard let f = store.findings else { return "" }
        var parts = ["\(f.count) found"]
        let movable = f.filter { $0.move != nil && store.moved[$0.id]?.ok != true }.count
        if movable > 0 { parts.append("\(movable) can move into prfect") }
        if store.checking {
            parts.append("checking…")
        } else if let c = store.checked {
            parts.append("checked " + c.formatted(.relative(presentation: .named)))
        }
        return parts.joined(separator: " · ")
    }

    private func row(_ f: Finding) -> some View {
        HStack(alignment: .firstTextBaseline) {
            VStack(alignment: .leading, spacing: 3) {
                Text(f.what)
                Text(f.where).font(.callout.monospaced()).foregroundStyle(.secondary).textSelection(.enabled)
                if let r = store.moved[f.id] {
                    Label(r.ok ? "Moved into prfect" : r.message, systemImage: r.ok ? "checkmark.circle.fill" : "xmark.octagon.fill")
                        .font(.caption).foregroundStyle(r.ok ? .green : .red)
                } else if let n = f.note {
                    Text(n).font(.caption).foregroundStyle(.secondary)
                }
            }
            Spacer()
            if f.move != nil, store.moved[f.id]?.ok != true {
                Button("Move…") { confirm = f }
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
