import AppKit
import DailiesKit
import Darwin
import Foundation
import Observation

/// A mount `dailies-cloud mount` made: its entry in ~/Library/Application Support/Dailies/cloud/mounts.json.
struct MountEntry: Decodable, Equatable {
    var mountpoint: String
    var mode: String?
    var profile: String?
    var flags: [String]?
    var remote: String?
    var cacheDir: String?
    var rcPort: Int
    var rcUser: String
    /// The rc password: as good as the R2 secret (rc can dump the remote's config). Kept in memory
    /// for the rc calls only, never logged or shown.
    var rcPass: String
    var log: String?
    var pid: Int32?
    var label: String?
    var driveInboxes: [String]?
    var coldTier: String?

    /// The last value of a flag (rclone takes the last one).
    func flag(_ name: String) -> String? {
        guard let f = flags, let i = f.lastIndex(of: name), i + 1 < f.count else { return nil }
        return f[i + 1]
    }

    static var stateDirectory: URL { ToolPaths.cloudState }

    /// The registry, keyed by mountpoint (real path).
    static func registry() -> [String: MountEntry] {
        let url = stateDirectory.appendingPathComponent("mounts.json")
        guard let d = try? Data(contentsOf: url) else { return [:] }
        let dec = JSONDecoder()
        dec.keyDecodingStrategy = .convertFromSnakeCase
        return (try? dec.decode([String: MountEntry].self, from: d)) ?? [:]
    }
}

/// The R2 remote drive: the mount's state, live rclone stats, and mount / unmount / warm through
/// `tools/dailies/cloud` (`dailies-cloud`), which owns the mounting itself.
@MainActor @Observable
final class Storage {
    enum State: Equatable {
        case unmounted
        /// rclone is serving it.
        case mounted
        /// In the mount table, but rclone is gone: reads fail until it's unmounted.
        case dead
        /// Something else is mounted there.
        case foreign(String)
    }

    struct Transfer: Identifiable, Equatable {
        var id: String { name }
        var name: String
        var size: Int64
        var bytes: Int64
        var speed: Double
        var fraction: Double? { size > 0 ? Double(bytes) / Double(size) : nil }
    }

    /// One rc poll.
    struct Stats: Equatable {
        var cacheUsed: Int64 = 0
        var cacheFiles = 0
        var outOfSpace = false
        var erroredFiles = 0
        var uploadsQueued = 0
        /// The live limits (nil: no limit).
        var capBytes: Int64?
        var minFreeBytes: Int64?
        var bytesFetched: Int64 = 0
        var transfers = 0
        var errors = 0
        var elapsed: Double = 0
        var transferring: [Transfer] = []
        var metadataFiles = 0
        var metadataDirs = 0
    }

    var settings = CloudSettings.load() {
        didSet { if settings != oldValue { settings.save() } }
    }
    private(set) var entry: MountEntry?
    private(set) var state: State = .unmounted
    private(set) var stats: Stats?
    /// Why the last rc poll failed (rclone up but rc not answering, wrong password ...).
    private(set) var rcError: String?
    /// Fetch rate, bits per second, one sample per poll (newest last).
    private(set) var rate: [Double] = []
    private(set) var diskFree: Int64?
    private(set) var diskTotal: Int64?
    /// What `dailies-cloud profiles --json` says (name -> description), in its order.
    private(set) var profiles: [(name: String, doc: String)] = [
        ("default", "rclone defaults + full VFS cache"),
        ("tuned", "parallel 16M chunk streams, 512M disk read-ahead: mixed use"),
        ("scrub", "small chunks, little read-ahead: cheapest random access"),
        ("stream", "wide parallel 32M chunks, 2G read-ahead: sustained playback"),
    ]
    /// Mount or unmount in progress: what it's doing.
    private(set) var busy: String?
    /// The last mount/unmount outcome: (ok, message).
    var notice: (ok: Bool, text: String)?

    static let historyLength = 120
    @ObservationIgnored private var last: (bytes: Int64, at: Date)?
    @ObservationIgnored private lazy var session: URLSession = {
        let c = URLSessionConfiguration.ephemeral
        c.connectionProxyDictionary = [:]  // rc is loopback: never through a proxy
        c.timeoutIntervalForRequest = 2
        return URLSession(configuration: c)
    }()

    init() { refreshMount() }

    // MARK: Mount state

    func refreshMount() {
        let mp = settings.mountURL.path
        let e = MountEntry.registry()[mp]
        if e != entry { entry = e; last = nil; rate = [] }
        let fsType = Self.mountTable()[mp]
        if let fsType {
            if let e {
                state = (e.pid.map(Self.isRclone) ?? true) ? .mounted : .dead
            } else {
                state = .foreign(fsType)
            }
        } else {
            state = .unmounted
        }
        if state != .mounted { stats = nil; rcError = nil }
        refreshDisk()
    }

    private func refreshDisk() {
        // The cache's disk: its folder, or the nearest existing parent (the tool's default lives in
        // ~/Library/Caches, on the boot volume).
        let dir = entry?.cacheDir ?? (settings.cacheDir.isEmpty ? ToolPaths.cloudCache.path : settings.cacheDir)
        var url = URL(fileURLWithPath: (dir as NSString).expandingTildeInPath)
        while !FileManager.default.fileExists(atPath: url.path), url.path != "/" { url.deleteLastPathComponent() }
        var s = statfs()
        if statfs(url.path, &s) == 0 {
            diskFree = Int64(s.f_bavail) * Int64(s.f_bsize)
            diskTotal = Int64(s.f_blocks) * Int64(s.f_bsize)
        }
    }

    /// Mountpoint -> filesystem type, from the kernel's table without touching any mount (a stat
    /// on a dead NFS mount can hang).
    static func mountTable() -> [String: String] {
        var buf: UnsafeMutablePointer<statfs>?
        let n = getmntinfo(&buf, MNT_NOWAIT)
        guard n > 0, let buf else { return [:] }
        var out: [String: String] = [:]
        for i in 0..<Int(n) {
            var s = buf[i]
            let on = withUnsafeBytes(of: &s.f_mntonname) { String(cString: $0.bindMemory(to: CChar.self).baseAddress!) }
            let type = withUnsafeBytes(of: &s.f_fstypename) { String(cString: $0.bindMemory(to: CChar.self).baseAddress!) }
            out[on] = type
        }
        return out
    }

    static func isRclone(_ pid: Int32) -> Bool {
        guard pid > 0, kill(pid, 0) == 0 || errno == EPERM else { return false }
        var path = [CChar](repeating: 0, count: 4096)
        guard proc_pidpath(pid, &path, UInt32(path.count)) > 0 else { return true }
        return String(cString: path).hasSuffix("rclone")
    }

    // MARK: Live stats

    /// Polls about once a second until cancelled (the pane's `.task`).
    func poll() async {
        loadProfiles()
        last = nil  // a gap since the pane was last open isn't one sample
        var tick = 0
        while !Task.isCancelled {
            if tick % 10 == 0 { refreshLogin() }  // approval happens in System Settings
            tick += 1
            refreshMount()
            if state == .mounted, let e = entry { await sample(e) }
            try? await Task.sleep(for: .seconds(1))
        }
    }

    private func sample(_ e: MountEntry) async {
        do {
            async let vfs = rc(e, "vfs/stats")
            async let core = rc(e, "core/stats")
            let (v, c) = try await (vfs, core)
            var s = Stats()
            let dc = v["diskCache"] as? [String: Any] ?? [:]
            s.cacheUsed = int(dc["bytesUsed"])
            s.cacheFiles = Int(int(dc["files"]))
            s.outOfSpace = dc["outOfSpace"] as? Bool ?? false
            s.erroredFiles = Int(int(dc["erroredFiles"]))
            s.uploadsQueued = Int(int(dc["uploadsQueued"]))
            let md = v["metadataCache"] as? [String: Any] ?? [:]
            s.metadataFiles = Int(int(md["files"]))
            s.metadataDirs = Int(int(md["dirs"]))
            let opt = v["opt"] as? [String: Any] ?? [:]
            let cap = int(opt["CacheMaxSize"]), floor = int(opt["CacheMinFreeSpace"])
            s.capBytes = cap > 0 ? cap : nil
            s.minFreeBytes = floor > 0 ? floor : nil
            s.bytesFetched = int(c["bytes"])
            s.transfers = Int(int(c["transfers"]))
            s.errors = Int(int(c["errors"]))
            s.elapsed = c["elapsedTime"] as? Double ?? 0
            s.transferring = (c["transferring"] as? [[String: Any]] ?? []).map {
                Transfer(name: $0["name"] as? String ?? "?", size: int($0["size"]), bytes: int($0["bytes"]),
                         speed: $0["speed"] as? Double ?? 0)
            }.sorted { $0.name < $1.name }
            let now = Date()
            if let l = last {
                let dt = now.timeIntervalSince(l.at)
                // core/stats bytes only grows; a drop means rclone restarted.
                let bits = s.bytesFetched >= l.bytes && dt > 0 ? Double(s.bytesFetched - l.bytes) * 8 / dt : 0
                rate.append(bits)
                if rate.count > Self.historyLength { rate.removeFirst(rate.count - Self.historyLength) }
            }
            last = (s.bytesFetched, now)
            stats = s
            rcError = nil
        } catch {
            rcError = error.localizedDescription
        }
    }

    private func int(_ v: Any?) -> Int64 {
        switch v {
        case let n as NSNumber: n.int64Value
        case let i as Int: Int64(i)
        default: 0
        }
    }

    private func rc(_ e: MountEntry, _ method: String) async throws -> [String: Any] {
        var req = URLRequest(url: URL(string: "http://127.0.0.1:\(e.rcPort)/\(method)")!)
        req.httpMethod = "POST"
        req.setValue("application/json", forHTTPHeaderField: "Content-Type")
        req.setValue("Basic " + Data("\(e.rcUser):\(e.rcPass)".utf8).base64EncodedString(), forHTTPHeaderField: "Authorization")
        req.httpBody = Data("{}".utf8)
        let (data, resp) = try await session.data(for: req)
        if let h = resp as? HTTPURLResponse, h.statusCode != 200 {
            throw DailiesError("rclone rc \(method): HTTP \(h.statusCode)")
        }
        return try JSONSerialization.jsonObject(with: data) as? [String: Any] ?? [:]
    }

    /// Fetch rate now, bits per second (mean of the last few samples, so one burst doesn't flicker).
    var currentRate: Double {
        let tail = rate.suffix(3)
        return tail.isEmpty ? 0 : tail.reduce(0, +) / Double(tail.count)
    }

    // MARK: Settings

    /// What `--cache-max-size auto` will come to: min(50 GB, 25% of what the cache could use).
    var autoCapBytes: Int64? {
        guard let free = diskFree else { return nil }
        let gib: Int64 = 1 << 30
        let room = free + (stats?.cacheUsed ?? 0)
        return max(gib, min(50 * gib, room / 4) / gib * gib)
    }

    /// The live mount differs from the settings: they take effect on a remount.
    var settingsPending: Bool {
        guard state == .mounted, let e = entry else { return false }
        if let p = e.profile, p != settings.profile { return true }
        let gib = 1 << 30
        if !settings.autoCap, let cap = stats?.capBytes, cap != Int64(settings.capGB.rounded()) * Int64(gib) { return true }
        if let floor = stats?.minFreeBytes, floor != Int64(settings.minFreeGB.rounded()) * Int64(gib) { return true }
        if !settings.cacheDir.isEmpty, let d = e.cacheDir,
           URL(fileURLWithPath: (settings.cacheDir as NSString).expandingTildeInPath).standardized.path != d { return true }
        if (e.driveInboxes ?? []) != settings.inboxes { return true }
        if e.coldTier != settings.coldFolder { return true }
        return false
    }

    func loadProfiles() {
        Task {
            guard let out = try? await ResolveScript.uv(["run", "--quiet", "dailies-cloud", "profiles", "--json"],
                                                        in: "dailies/cloud", reporter: Reporter(), echo: "dailies-cloud profiles --json"),
                  let start = out.firstIndex(of: "{"),
                  let obj = try? JSONSerialization.jsonObject(with: Data(out[start...].utf8)) as? [String: Any],
                  let p = obj["profiles"] as? [String: [String: Any]] else { return }
            // JSON objects are unordered: keep the tool's documented order, then anything new.
            let order = ["default", "tuned", "scrub", "stream"]
            let names = order.filter { p[$0] != nil } + p.keys.filter { !order.contains($0) }.sorted()
            profiles = names.map { ($0, p[$0]?["doc"] as? String ?? "") }
        }
    }

    // MARK: Actions

    static let resolveBundleID = "com.blackmagic-design.DaVinciResolve"
    var resolveIsRunning: Bool { !NSRunningApplication.runningApplications(withBundleIdentifier: Self.resolveBundleID).isEmpty }

    func mount() {
        run("Mounting", settings.mountArguments()) { ok, out in
            ok ? (out.split(separator: "\n").first { $0.hasPrefix("mounted ") }.map(String.init) ?? "Mounted") : out
        }
    }

    func unmount(then next: (() -> Void)? = nil) {
        run("Unmounting", ["run", "--quiet", "dailies-cloud", "unmount", settings.mountURL.path]) { ok, out in
            if ok { DispatchQueue.main.async { next?() } }
            return ok ? "Unmounted \(self.settings.mountpoint)" : out
        }
    }

    /// Unmount, then mount with the current settings.
    func remount() { unmount { self.mount() } }

    private func run(_ what: String, _ args: [String], message: @escaping (Bool, String) -> String) {
        guard busy == nil else { return }
        busy = what + "…"
        notice = nil
        Task {
            var ok = true
            var text: String
            do {
                text = try await ResolveScript.uv(args, in: "dailies/cloud", reporter: Reporter(),
                                                  echo: "dailies-cloud " + args.dropFirst(3).joined(separator: " "))
            } catch {
                ok = false
                text = "\(error)"
            }
            busy = nil
            refreshMount()
            notice = (ok, message(ok, text.trimmingCharacters(in: .whitespacesAndNewlines)))
        }
    }

    // MARK: Mount at login

    private(set) var loginState: LoginMount.State = LoginMount.state

    func refreshLogin() { loginState = LoginMount.state }

    func setMountAtLogin(_ on: Bool) {
        do {
            try on ? LoginMount.enable() : LoginMount.disable()
            notice = nil
        } catch {
            notice = (false, "Mount at login: \(error)")
        }
        refreshLogin()
    }

    // MARK: Tools

    var resultsURL: URL? {
        if !settings.resultsDir.isEmpty { return URL(fileURLWithPath: (settings.resultsDir as NSString).expandingTildeInPath) }
        return ResolveScript.toolsDirectory?.appendingPathComponent("dailies/cloud/results")
    }

    var hasResults: Bool {
        guard let r = resultsURL, let items = try? FileManager.default.contentsOfDirectory(atPath: r.path) else { return false }
        return items.contains { $0.hasSuffix(".json") }
    }

    /// `dailies-cloud warm LIST --what WHAT`, as a job (it can take minutes).
    func warm(_ list: URL, what: String, jobs: Jobs) {
        jobs.run("Warming the R2 cache (\(what))") { r in
            _ = try await ResolveScript.uv(["run", "--quiet", "dailies-cloud", "warm", list.path, "--what", what],
                                           in: "dailies/cloud", reporter: r, echo: "dailies-cloud warm \(list.lastPathComponent) --what \(what)")
        }
    }

    // MARK: Google Drive

    /// Signed in to Drive for the tool (rclone wrote gdrive.conf).
    var driveConnected: Bool {
        _ = driveSignInGeneration
        return FileManager.default.fileExists(atPath: ToolPaths.cloudState.appendingPathComponent("gdrive.conf").path)
    }

    /// The command that connects Drive (opens Google's sign-in in the browser).
    var driveSignInCommand: String {
        "rclone config create gdrive drive scope=drive --config " + abbreviate(ToolPaths.cloudState.appendingPathComponent("gdrive.conf").path)
    }

    /// The Desktop-app OAuth client JSON downloaded from Google Cloud Console (see GOOGLE_CLIENT.md).
    var googleClientSaved: Bool {
        FileManager.default.fileExists(atPath: ToolPaths.cloudState.appendingPathComponent("google-client.json").path)
    }

    /// Drive is signed in with rclone's shared Google client (an empty client_id), which is being retired.
    var driveUsesSharedClient: Bool {
        _ = driveSignInGeneration
        guard let s = try? String(contentsOf: ToolPaths.cloudState.appendingPathComponent("gdrive.conf"), encoding: .utf8) else { return false }
        let id = s.split(separator: "\n").first { $0.hasPrefix("client_id") }?.split(separator: "=", maxSplits: 1).last
        return (id.map { $0.trimmingCharacters(in: .whitespaces) } ?? "").isEmpty
    }

    var googleClientSteps: URL? {
        ToolPaths.toolsDirectory?.appendingPathComponent("dailies/cloud/GOOGLE_CLIENT.md")
    }

    /// `dailies-cloud drive-signin`, as a job: signs Drive in with the user's own client (browser opens).
    func driveSignIn(jobs: Jobs) {
        jobs.run("Signing in to Google Drive") { r in
            _ = try await ResolveScript.uv(["run", "--quiet", "dailies-cloud", "drive-signin"],
                                           in: "dailies/cloud", reporter: r, echo: "dailies-cloud drive-signin")
        } done: { ok in
            self.driveSignInGeneration += 1
            if ok { self.refreshTiers() }
        }
    }

    /// Bumped after a sign-in so views re-read the Drive state.
    private(set) var driveSignInGeneration = 0

    // MARK: Hot and cold
    //
    // Drive is home: the inbox folders cameras upload to, and the cold folder for everything else. R2 is a fast
    // copy for editing. `dailies-cloud hot|archive|cold` move between them; none deletes from Drive.

    /// `dailies-cloud tiers --json`: one bucket folder, by where its files are.
    struct TierFolder: Decodable, Identifiable, Equatable {
        var id: String { path }
        var path: String
        /// A Drive inbox folder (cameras upload here): its Drive copy is the inbox itself.
        var inbox: Bool
        var hotOnlyFiles: Int
        var hotOnlyBytes: Int64
        var bothFiles: Int
        var bothBytes: Int64
        var coldOnlyFiles: Int
        var coldOnlyBytes: Int64
        var differsFiles: Int
        /// What R2 holds (and bills) for this folder.
        var hotBytes: Int64
        var driveBytes: Int64
    }

    enum TierVerb: String {
        case hot, archive, cold
    }

    private(set) var tiers: [TierFolder] = []
    private(set) var tiersHotUSD: Double?
    private(set) var tiersError: String?
    private(set) var tiersChecking = false
    private(set) var tiersCheckedAt: Date?
    /// The folder a job is working on right now (one job at a time, but shown on its row).
    private(set) var tierMoving: String?
    @ObservationIgnored private var tiersRecheck = false

    /// The live mount shows the Drive folders the settings name (or nothing is mounted). Making a shoot cold
    /// while the mount can't see its Drive home would make it vanish from the drive.
    var mountShowsDrive: Bool {
        guard state == .mounted, let e = entry else { return true }
        return e.coldTier == settings.coldFolder && Set(e.driveInboxes ?? []) == Set(settings.inboxes)
    }

    /// `--drive-inbox` and `--cold-tier` for the tier commands.
    var tierArguments: [String] {
        settings.inboxes.flatMap { ["--drive-inbox", $0] } + ["--cold-tier", settings.coldFolder ?? CloudSettings.defaultColdFolder]
    }

    func refreshTiers() {
        guard driveConnected else { return }
        guard !tiersChecking else { tiersRecheck = true; return }
        tiersChecking = true
        Task {
            defer {
                tiersChecking = false
                if tiersRecheck { tiersRecheck = false; refreshTiers() }
            }
            do {
                let out = try await ResolveScript.uv(["run", "--quiet", "dailies-cloud", "tiers", "--json"] + tierArguments,
                                                     in: "dailies/cloud", reporter: Reporter(), echo: "dailies-cloud tiers --json")
                guard let start = out.firstIndex(of: "{") else { throw DailiesError("no JSON from dailies-cloud tiers") }
                struct Doc: Decodable { var folders: [TierFolder]; var hotUsdMonth: Double? }
                let dec = JSONDecoder()
                dec.keyDecodingStrategy = .convertFromSnakeCase
                let doc = try dec.decode(Doc.self, from: Data(out[start...].utf8))
                tiers = doc.folders.filter { !$0.path.isEmpty }
                tiersHotUSD = doc.hotUsdMonth
                tiersError = nil
                tiersCheckedAt = Date()
            } catch {
                tiersError = "\(error)"
            }
        }
    }

    /// `dailies-cloud hot|archive|cold PATH`, as a job.
    func tier(_ verb: TierVerb, _ path: String, jobs: Jobs) {
        tierMoving = path
        let title: String = switch verb {
        case .hot: "Copying \(path) to R2"
        case .archive: "Archiving \(path) to Drive"
        case .cold: "Making \(path) cold"
        }
        let args = ["run", "--quiet", "dailies-cloud", verb.rawValue, path] + tierArguments
        jobs.run(title) { r in
            _ = try await ResolveScript.uv(args, in: "dailies/cloud", reporter: r,
                                           echo: "dailies-cloud \(verb.rawValue) \"\(path)\"")
        } done: { _ in
            self.tierMoving = nil
            self.refreshTiers()
        }
    }


    // MARK: Shoots, hot and cold
    //
    // What moves between hot and cold is a shoot: its clips' originals and camera proxies, wherever their folders
    // are. `tiers --files-from` gives each file's state; a verb runs on exactly a shoot's files.

    struct FileTier: Decodable, Equatable {
        var state: String
        var size: Int64
    }

    /// Where a shoot's files are.
    struct ShootTier: Equatable {
        var hotOnly = 0, both = 0, coldOnly = 0, missing = 0
        var hotOnlyBytes: Int64 = 0, bothBytes: Int64 = 0, coldOnlyBytes: Int64 = 0
        var files: Int { hotOnly + both + coldOnly + missing }
        /// Bytes in R2 (what it costs to keep hot).
        var hotBytes: Int64 { hotOnlyBytes + bothBytes }
        var totalBytes: Int64 { hotOnlyBytes + bothBytes + coldOnlyBytes }

        enum State { case hot, cold, mixed, unknown }
        var state: State {
            if hotOnly + both + coldOnly == 0 { return .unknown }
            if coldOnly == 0 { return .hot }
            if hotOnly + both == 0 { return .cold }
            return .mixed
        }
        /// Some of it is only in R2: not backed up to Drive.
        var atRisk: Bool { hotOnly > 0 }
    }

    /// By key (path in the R2 drive), for every file the catalog knows.
    private(set) var fileTiers: [String: FileTier] = [:]
    private(set) var fileTiersChecking = false
    private(set) var fileTiersError: String?
    /// The shoot day a tier job is working on.
    private(set) var shootMoving: String?
    @ObservationIgnored private var fileTiersAgain: [String]?

    static func keys(_ clips: [Clip]) -> [String] {
        clips.flatMap { [$0.path, $0.cameraProxyPath].compactMap { $0.flatMap(Footage.key) } }
    }

    func shootTier(_ clips: [Clip]) -> ShootTier? { tier(of: Self.keys(clips)) }

    /// Where these files are (keys in the R2 drive), once `refreshFileTiers` has seen them.
    func tier(of keys: [String]) -> ShootTier? {
        guard !fileTiers.isEmpty else { return nil }
        var t = ShootTier()
        for k in keys {
            guard let f = fileTiers[k] else { t.missing += 1; continue }
            switch f.state {
            case "hot_only": t.hotOnly += 1; t.hotOnlyBytes += f.size
            case "both", "differs": t.both += 1; t.bothBytes += f.size
            case "cold_only": t.coldOnly += 1; t.coldOnlyBytes += f.size
            default: t.missing += 1
            }
        }
        return t
    }

    /// One `tiers --files-from` over these files (a listing of R2 and the Drive homes, a second or two).
    func refreshFileTiers(_ keys: [String]) {
        guard driveConnected, !keys.isEmpty else { return }
        guard !fileTiersChecking else { fileTiersAgain = keys; return }
        fileTiersChecking = true
        let list = FileManager.default.temporaryDirectory.appendingPathComponent("dailies-tiers-\(UUID().uuidString).txt")
        let args = ["run", "--quiet", "dailies-cloud", "tiers", "--files-from", list.path] + tierArguments
        Task {
            defer {
                try? FileManager.default.removeItem(at: list)
                fileTiersChecking = false
                if let again = fileTiersAgain { fileTiersAgain = nil; refreshFileTiers(again) }
            }
            do {
                try keys.joined(separator: "\n").write(to: list, atomically: true, encoding: .utf8)
                let out = try await ResolveScript.uv(args, in: "dailies/cloud", reporter: Reporter(), echo: "dailies-cloud tiers --files-from")
                guard let start = out.firstIndex(of: "{") else { throw DailiesError("no JSON from dailies-cloud tiers") }
                struct Doc: Decodable { var files: [String: FileTier] }
                fileTiers = try JSONDecoder().decode(Doc.self, from: Data(out[start...].utf8)).files
                fileTiersError = nil
            } catch {
                fileTiersError = "\(error)"
            }
        }
    }

    /// `dailies-cloud hot|archive|cold --files-from` over a shoot's (or a project's) files, as a job. `day` names
    /// it in the UI; `all` is what to re-check afterwards.
    func tierFiles(_ verb: TierVerb, day: String, keys: [String], all: [String], jobs: Jobs) {
        let list = FileManager.default.temporaryDirectory.appendingPathComponent("dailies-files-\(UUID().uuidString).txt")
        guard (try? keys.joined(separator: "\n").write(to: list, atomically: true, encoding: .utf8)) != nil else { return }
        shootMoving = day
        let title: String = switch verb {
        case .hot: "Making \(day) hot"
        case .archive: "Archiving \(day) to Drive"
        case .cold: "Making \(day) cold"
        }
        let args = ["run", "--quiet", "dailies-cloud", verb.rawValue, "--files-from", list.path] + tierArguments
        jobs.run(title) { r in
            _ = try await ResolveScript.uv(args, in: "dailies/cloud", reporter: r,
                                           echo: "dailies-cloud \(verb.rawValue) --files-from <\(day)>")
        } done: { _ in
            try? FileManager.default.removeItem(at: list)
            self.shootMoving = nil
            self.refreshFileTiers(all)
            self.refreshTiers()
        }
    }

    /// `dailies-cloud report` over the results folder, written next to them and opened.
    func openReport(jobs: Jobs) {
        guard let dir = resultsURL else { return }
        let out = dir.appendingPathComponent("REPORT.md")
        jobs.run("Benchmark report") { r in
            _ = try await ResolveScript.uv(["run", "--quiet", "dailies-cloud", "report", dir.path, "--out", out.path],
                                           in: "dailies/cloud", reporter: r, echo: "dailies-cloud report")
        } done: { ok in
            if ok { NSWorkspace.shared.open(out) }
        }
    }
}

/// Bytes the way Finder and the R2 bill count them (1 GB = 10^9).
func decimalBytes(_ n: Int64) -> String {
    let f = ByteCountFormatter()
    f.countStyle = .decimal
    f.allowedUnits = [.useMB, .useGB, .useTB]
    return f.string(fromByteCount: n)
}

/// Bytes the way rclone counts them (1G = 2^30), which is what the settings take.
func binaryBytes(_ n: Int64) -> String {
    let f = ByteCountFormatter()
    f.countStyle = .binary
    f.allowedUnits = [.useMB, .useGB, .useTB]
    return f.string(fromByteCount: n)
}

func formatBits(_ bps: Double) -> String {
    if bps >= 1e9 { return String(format: "%.2f Gbit/s", bps / 1e9) }
    if bps >= 1e6 { return String(format: "%.0f Mbit/s", bps / 1e6) }
    if bps >= 1e3 { return String(format: "%.0f kbit/s", bps / 1e3) }
    return bps > 0 ? "<1 kbit/s" : "idle"
}
