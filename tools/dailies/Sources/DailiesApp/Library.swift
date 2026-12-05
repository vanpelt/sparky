import AppKit
import DailiesKit
import Foundation
import Observation

/// A day in the catalogue, for the sidebar.
struct DaySummary: Identifiable, Hashable {
    var id: String { day }
    var day: String
    var clips: Int
    var duration: Double
    var cameras: [Camera]
    var proxies: Int
    var hasSelects: Bool

    var date: Date? { Clip.dayFormatter.date(from: day) }
}

enum DetailTab: String, CaseIterable, Identifiable {
    case scenes = "Scenes", selects = "Selects"
    var id: String { rawValue }
}

@MainActor @Observable
final class Library {
    var catalog = Catalog.load()
    var days: [DaySummary] = []
    /// A day, or `Library.storageTag` for the R2 drive.
    var selectedDay: String? {
        didSet {
            if selectedDay != oldValue { openDay() }
            if selectedDay != Self.storageTag && projectName == nil { lastDay = selectedDay }
        }
    }
    /// The sidebar's R2 drive row, which shares the day list's selection.
    static let storageTag = "storage:r2"
    var showingStorage: Bool { selectedDay == Self.storageTag }
    /// Sidebar tags of Resolve projects: "project:<name>".
    static func projectTag(_ name: String) -> String { "project:" + name }
    var projectName: String? {
        guard let d = selectedDay, d.hasPrefix("project:") else { return nil }
        return String(d.dropFirst(8))
    }
    /// The day to go back to from the drive.
    private(set) var lastDay: String?
    var shoot: Shoot?
    var selects: Selects?
    var tab: DetailTab = .scenes
    /// The pick the player is on (its key), if any.
    var activePick: String?
    /// Bumped when files on disk change (proxies, selects), so views re-read them.
    var revision = 0
    var gapMinutes: Double = UserDefaults.standard.object(forKey: "gapMinutes") as? Double ?? 5 {
        didSet { UserDefaults.standard.set(gapMinutes, forKey: "gapMinutes"); openDay() }
    }

    // Selects settings
    var preset: InterestWeights.Preset = .blend
    var query = ""
    /// Seconds; nil = automatic (15% of the footage).
    var length: Double?

    let jobs = Jobs()
    let player = PlayerModel()
    let storage = Storage()
    let ingest = Ingest()
    let projects = Projects()

    /// Every file whose hot/cold state the app shows: the catalog's clips and the Resolve projects' files.
    var tierKeys: [String] {
        Array(Set(Storage.keys(Array(catalog.clips.values)) + projects.all.flatMap(\.allKeys)))
    }
    var driveError: String?

    init() {
        refreshDays()
        selectedDay = days.first?.day
        openDay()
        // `Dailies --storage`: open on the R2 drive pane.
        if CommandLine.arguments.contains("--storage") { selectedDay = Self.storageTag }
        // `Dailies --open project:<name>` (or a day): open on that page.
        if let i = CommandLine.arguments.firstIndex(of: "--open"), i + 1 < CommandLine.arguments.count {
            selectedDay = CommandLine.arguments[i + 1]
        }
    }

    // MARK: Catalogue

    func refreshDays() {
        let byDay = Dictionary(grouping: catalog.clips.values, by: \.day)
        days = byDay.map { day, clips in
            DaySummary(day: day, clips: clips.count, duration: clips.map(\.duration).reduce(0, +),
                       cameras: Camera.allCases.filter { c in clips.contains { $0.camera == c } },
                       proxies: clips.filter(Shoot.hasProxy).count,
                       hasSelects: FileManager.default.fileExists(atPath: Selects.url(day).path))
        }.sorted { $0.day > $1.day }
    }

    /// Back to the last shoot, on the given tab.
    func showShoot(_ t: DetailTab) {
        tab = t
        if showingStorage || projectName != nil { selectedDay = lastDay ?? days.first?.day }
    }

    func openDay() {
        if showingStorage || projectName != nil { return }  // keep the shoot (and the player) as they were
        guard let day = selectedDay else { shoot = nil; selects = nil; return }
        let clips = catalog.clips(on: day)
        shoot = clips.isEmpty ? nil : Shoot(day: day, clips: clips, gap: gapMinutes * 60)
        selects = Selects.load(day)
        activePick = nil
        if let first = shoot?.clips.first(where: Shoot.hasProxy), player.clip.map({ c in !clips.contains { $0.id == c.id } }) ?? true {
            player.load(first, at: 0, autoplay: false)
        }
    }

    /// Probe new files on the Drive mount (headers only).
    func scan(day: String? = nil) {
        let start = catalog
        jobs.run("Scanning Google Drive") { r in
            var c = start
            r.progress(0, "listing camera folders")
            let report = try await c.scan(day: day) { r.log($0) }
            r.log("probed \(report.probed) new file(s), \(report.reused) already known, read \(report.probeBytes.human) from Drive")
            for f in report.failed { r.log("could not read \(f)") }
            let result = c
            await MainActor.run { self.catalog = result }
        } done: { ok in
            self.driveError = ok ? nil : self.jobs.current?.error
            self.reload()
        }
    }

    func reload() {
        revision += 1
        refreshDays()
        if selectedDay == nil { selectedDay = days.first?.day }
        openDay()
    }

    // MARK: Steps

    var missingProxies: [Clip] { shoot.map { Workflow.proxyTodo($0) } ?? [] }

    func makeProxies() {
        guard let shoot else { return }
        jobs.run("Making proxies for \(shoot.day)") { r in
            _ = try await Workflow.makeProxies(shoot, reporter: r)
        } done: { _ in self.reload() }
    }

    func findSelects() {
        guard let shoot else { return }
        let preset = preset, length = length
        let q = query.trimmingCharacters(in: .whitespaces)
        jobs.run(q.isEmpty ? "Finding the best moments" : "Searching for “\(q)”") { r in
            _ = try await Workflow.makeSelects(shoot, preset: preset, query: q.isEmpty ? nil : q, length: length, reporter: r)
        } done: { ok in
            self.reload()
            if ok { self.tab = .selects }
        }
    }

    func freeCache() {
        guard let shoot else { return }
        jobs.run("Freeing Drive's local copies") { r in _ = Workflow.evict(shoot, reporter: r) } done: { _ in self.reload() }
    }

    /// Bytes of the day's originals Drive holds locally.
    var cachedBytes: Int64 { shoot?.clips.reduce(Int64(0)) { $0 + DriveFile.cached($1.path) } ?? 0 }

    // MARK: Resolve

    /// Writes the manifest and builds (or updates) the shoot's Resolve project and timeline.
    func sendShoot(switching: Bool = false) {
        guard let shoot, resolveIsOpen(retry: { self.sendShoot() }) else { return }
        let gap = gapMinutes
        jobs.run("Sending \(shoot.day) to Resolve") { r in
            let url = Shoot.folder(shoot.day).appendingPathComponent("manifest.json")
            try Manifest(shoot: shoot).write(to: url)
            r.log("wrote \(url.path) (scenes split at \(Int(gap)) min gaps)")
            _ = try await ResolveScript.run(["import-shoot", url.path] + (switching ? ["--switch"] : []), reporter: r)
        } done: { ok in
            if !ok { self.offerSwitch { self.sendShoot(switching: true) } }
        }
    }

    /// Makes sure the project exists and is open, then adds a Selects timeline of the kept picks.
    func sendSelects(switching: Bool = false) {
        guard let shoot, let selects else { return }
        guard selects.picks.contains(where: { !$0.isDropped }), resolveIsOpen(retry: { self.sendSelects() }) else { return }
        jobs.run("Sending selects to Resolve") { r in
            let manifest = Shoot.folder(shoot.day).appendingPathComponent("manifest.json")
            try Manifest(shoot: shoot).write(to: manifest)
            _ = try await ResolveScript.run(["import-shoot", manifest.path] + (switching ? ["--switch"] : []), reporter: r)
            _ = try await ResolveScript.run(["selects", Selects.url(shoot.day).path, "--show"], reporter: r)
        } done: { ok in
            if !ok { self.offerSwitch { self.sendSelects(switching: true) } }
        }
    }

    static let resolveBundleID = "com.blackmagic-design.DaVinciResolve"

    /// Resolve has to be running for its scripting API; offer to open it (the step runs again
    /// once it is up).
    private func resolveIsOpen(retry: @escaping () -> Void) -> Bool {
        if !NSRunningApplication.runningApplications(withBundleIdentifier: Self.resolveBundleID).isEmpty { return true }
        guard !jobs.isRunning else { return false }
        jobs.current = Jobs.Job(title: "DaVinci Resolve isn't open", running: false, error: "Open it, then send again")
        jobs.ask(.init(question: "", button: "Open DaVinci Resolve") {
            guard let url = NSWorkspace.shared.urlForApplication(withBundleIdentifier: Self.resolveBundleID) else { return }
            NSWorkspace.shared.openApplication(at: url, configuration: NSWorkspace.OpenConfiguration())
        })
        return false
    }

    /// resolve.py refuses to leave the project Resolve has open; ask before letting it.
    private func offerSwitch(_ retry: @escaping () -> Void) {
        guard let err = jobs.current?.error, err.contains("--switch"),
              let name = err.range(of: #"project "[^"]+""#, options: .regularExpression).map({ String(err[$0].dropFirst(8).dropLast()) })
        else { return }
        jobs.ask(.init(question: "Resolve has “\(name)” open. Save it and switch to this shoot's project?",
                       button: "Save and Switch", action: retry))
    }

    // MARK: Picks

    func pick(_ key: String) -> Selects.Pick? { selects?.picks.first { $0.key == key } }

    func clip(id: String) -> Clip? { shoot?.clips.first { $0.id == id } }

    func play(_ p: Selects.Pick) {
        guard let c = clip(id: p.id) else { return }
        activePick = p.key
        player.load(c, at: p.inTime, range: p.inTime...p.outTime, autoplay: true)
    }

    func play(_ c: Clip, at t: Double) {
        activePick = nil
        player.load(c, at: t, autoplay: true)
    }

    func setDropped(_ key: String, _ dropped: Bool) {
        edit(key) { $0.dropped = dropped ? true : nil }
    }

    func trim(_ key: String, inBy di: Double = 0, outBy dout: Double = 0) {
        guard let p = pick(key), let c = clip(id: p.id) else { return }
        guard let q = edit(key, { $0.trim(in: p.inTime + di, out: p.outTime + dout, frames: c.frames) }) else { return }
        // Show the edge that moved: the new start, or the last two seconds before the new end.
        if player.clip?.id != c.id { player.load(c, at: q.inTime, autoplay: false) }
        activePick = q.key
        player.range = q.inTime...q.outTime
        player.seek(to: di != 0 ? q.inTime : max(q.inTime, q.outTime - 2))
    }

    @discardableResult
    private func edit(_ key: String, _ change: (inout Selects.Pick) -> Void) -> Selects.Pick? {
        guard var s = selects, let i = s.picks.firstIndex(where: { $0.key == key }) else { return nil }
        change(&s.picks[i])
        selects = s
        if activePick == key { activePick = s.picks[i].key }
        do { try s.write(to: Selects.url(s.shoot)) } catch { NSSound.beep() }
        return s.picks[i]
    }

    func revealFolder() {
        guard let shoot else { return }
        NSWorkspace.shared.open(Shoot.folder(shoot.day))
    }
}
