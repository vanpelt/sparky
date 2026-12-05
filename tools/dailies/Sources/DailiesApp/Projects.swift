import AppKit
import DailiesKit
import Foundation
import Observation

/// A Resolve project as Dailies last read it (`resolve.py media --json`, read-only): every file its timelines use,
/// with the spans of source they use, and the media pool's other files. What goes hot or cold for a project is
/// exactly these files; what prefetch reads is exactly these spans.
struct ResolveProject: Decodable, Identifiable, Equatable {
    struct Use: Decodable, Equatable {
        var path: String
        var `in`: Double
        var out: Double
        var duration: Double?
    }

    struct Timeline: Decodable, Equatable, Identifiable {
        var name: String
        var uses: [Use]
        var id: String { name }
        var files: Set<String> { Set(uses.map(\.path)) }
        var sourceSeconds: Double { uses.reduce(0) { $0 + max(0, $1.out - $1.in) } }
    }

    var project: String
    var currentTimeline: String?
    var timelines: [Timeline]
    var unusedInPool: [String]
    /// When it was read (the snapshot file's date).
    var readAt: Date = .distantPast
    /// The snapshot on disk, for `dailies-cloud prefetch`.
    var file: URL = URL(fileURLWithPath: "/")

    var id: String { project }

    enum CodingKeys: String, CodingKey { case project, currentTimeline, timelines, unusedInPool }

    /// Every file the project uses on a timeline, as R2-drive keys (files elsewhere, like rendered titles on local
    /// disk, have none and stay out of hot/cold).
    var usedKeys: [String] { keys(Set(timelines.flatMap(\.files))) }
    /// Used files plus the media pool's others: what "keep the whole project" means.
    var allKeys: [String] { keys(Set(timelines.flatMap(\.files)).union(unusedInPool)) }
    var outsideKeys: Int { Set(timelines.flatMap(\.files)).filter { Footage.key($0) == nil }.count }

    private func keys(_ paths: Set<String>) -> [String] { paths.compactMap(Footage.key).sorted() }
}

@MainActor @Observable
final class Projects {
    private(set) var all: [ResolveProject] = []
    private(set) var reading = false
    private(set) var error: String?
    private(set) var prefetching: String?

    static var directory: URL {
        let d = Catalog.supportDirectory.appendingPathComponent("projects", isDirectory: true)
        try? FileManager.default.createDirectory(at: d, withIntermediateDirectories: true)
        return d
    }

    init() { load() }

    func load() {
        let fm = FileManager.default
        let files = (try? fm.contentsOfDirectory(at: Self.directory, includingPropertiesForKeys: [.contentModificationDateKey])) ?? []
        let dec = JSONDecoder()
        dec.keyDecodingStrategy = .convertFromSnakeCase
        all = files.filter { $0.pathExtension == "json" }.compactMap { url in
            guard let data = try? Data(contentsOf: url), var p = try? dec.decode(ResolveProject.self, from: data) else { return nil }
            p.readAt = (try? url.resourceValues(forKeys: [.contentModificationDateKey]).contentModificationDate) ?? .distantPast
            p.file = url
            return p
        }.sorted { $0.readAt > $1.readAt }
    }

    func project(_ name: String) -> ResolveProject? { all.first { $0.project == name } }

    /// Read the project open in Resolve (never switches project or timeline) and keep it. Returns its name.
    /// Read the open project when Dailies comes forward and Resolve is running (at most every two minutes;
    /// quiet: a failure isn't shown). So a project shows up here once it has been open while you used Dailies.
    func readOpenQuietly(then: @escaping @MainActor (String?) -> Void = { _ in }) {
        guard !reading, Date().timeIntervalSince(lastQuietRead) > 120,
              !NSRunningApplication.runningApplications(withBundleIdentifier: Library.resolveBundleID).isEmpty
        else { return }
        lastQuietRead = Date()
        let shown = error
        readOpen { name in
            if name == nil { self.error = shown }
            then(name)
        }
    }
    @ObservationIgnored private var lastQuietRead = Date.distantPast

    func readOpen(then: @escaping @MainActor (String?) -> Void = { _ in }) {
        guard !reading else { return }
        reading = true
        Task {
            defer { reading = false }
            do {
                let out = try await ResolveScript.run(["media", "--json"], reporter: Reporter())
                guard let start = out.firstIndex(of: "{") else { throw DailiesError("no JSON from resolve.py media") }
                let json = Data(out[start...].utf8)
                let dec = JSONDecoder()
                dec.keyDecodingStrategy = .convertFromSnakeCase
                let p = try dec.decode(ResolveProject.self, from: json)
                // An empty project (Resolve's "Untitled Project") has nothing to move: don't keep it.
                guard p.timelines.contains(where: { !$0.uses.isEmpty }) || !p.unusedInPool.isEmpty else {
                    throw DailiesError("“\(p.project)” has no media yet")
                }
                let safe = p.project.replacingOccurrences(of: "/", with: "-")
                try json.write(to: Self.directory.appendingPathComponent("\(safe).json"), options: .atomic)
                error = nil
                load()
                then(p.project)
            } catch {
                self.error = "\(error)"
                then(nil)
            }
        }
    }

    func forget(_ p: ResolveProject) {
        try? FileManager.default.removeItem(at: p.file)
        load()
    }

    /// `dailies-cloud prefetch`: the timeline's spans, read through the R2 drive into its cache.
    func prefetch(_ p: ResolveProject, timeline: String, jobs: Jobs) {
        prefetching = timeline
        let args = ["run", "--quiet", "dailies-cloud", "prefetch", p.file.path, "--timeline", timeline, "--progress"]
        jobs.run("Prefetching \(timeline)") { r in
            let relay = Reporter(log: { line in
                if line.hasPrefix("@progress ") {
                    let parts = line.dropFirst(10).split(separator: " ", maxSplits: 1)
                    if let f = Double(parts.first ?? "") { r.progress(f, parts.count > 1 ? String(parts[1]) : "") }
                } else {
                    r.log(line)
                }
            }, progress: r.progress)
            _ = try await ResolveScript.uv(args, in: "dailies/cloud", reporter: relay, echo: "dailies-cloud prefetch \"\(timeline)\"")
        } done: { _ in
            self.prefetching = nil
        }
    }
}
