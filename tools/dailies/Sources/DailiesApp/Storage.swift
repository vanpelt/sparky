import AppKit
import DailiesKit
import Darwin
import Foundation
import Observation

/// How the next mount is made. Saved in UserDefaults; a live mount keeps the settings it was
/// made with until it is remounted.
struct CloudSettings: Codable, Equatable {
    var mountpoint = "~/r2"
    /// A `dailies-cloud profiles` name.
    var profile = "tuned"
    /// Cap the VFS cache at min(50 GB, 25% of free disk), worked out at mount time.
    var autoCap = true
    var capGB = 30.0
    /// rclone evicts from the cache to keep this much of the disk free.
    var minFreeGB = 10.0
    /// Empty: the tool's default (~/.config/dailies-cloud/cache/<id>).
    var cacheDir = ""
    /// Where `dailies-cloud bench`/`warm` wrote results. Empty: tools/dailies/cloud/results.
    var resultsDir = ""

    var mountURL: URL { URL(fileURLWithPath: (mountpoint as NSString).expandingTildeInPath).resolvingSymlinksInPath() }

    static let key = "cloudSettings"

    static func load() -> CloudSettings {
        guard let d = UserDefaults.standard.data(forKey: key),
              let s = try? JSONDecoder().decode(CloudSettings.self, from: d) else { return CloudSettings() }
        return s
    }

    func save() {
        if let d = try? JSONEncoder().encode(self) { UserDefaults.standard.set(d, forKey: Self.key) }
    }
}

/// A mount `dailies-cloud mount` made: its entry in ~/.config/dailies-cloud/mounts.json.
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

    /// The last value of a flag (rclone takes the last one).
    func flag(_ name: String) -> String? {
        guard let f = flags, let i = f.lastIndex(of: name), i + 1 < f.count else { return nil }
        return f[i + 1]
    }

    static var stateDirectory: URL {
        if let h = ProcessInfo.processInfo.environment["DAILIES_CLOUD_HOME"] {
            return URL(fileURLWithPath: (h as NSString).expandingTildeInPath)
        }
        return FileManager.default.homeDirectoryForCurrentUser.appendingPathComponent(".config/dailies-cloud")
    }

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
        // ~/.config, on the boot volume).
        let dir = entry?.cacheDir ?? (settings.cacheDir.isEmpty ? MountEntry.stateDirectory.path : settings.cacheDir)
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
        while !Task.isCancelled {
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

    var capArgument: String { settings.autoCap ? "auto" : "\(Int(settings.capGB.rounded()))G" }

    /// The live mount differs from the settings: they take effect on a remount.
    var settingsPending: Bool {
        guard state == .mounted, let e = entry else { return false }
        if let p = e.profile, p != settings.profile { return true }
        let gib = 1 << 30
        if !settings.autoCap, let cap = stats?.capBytes, cap != Int64(settings.capGB.rounded()) * Int64(gib) { return true }
        if let floor = stats?.minFreeBytes, floor != Int64(settings.minFreeGB.rounded()) * Int64(gib) { return true }
        if !settings.cacheDir.isEmpty, let d = e.cacheDir,
           URL(fileURLWithPath: (settings.cacheDir as NSString).expandingTildeInPath).standardized.path != d { return true }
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
        var args = ["run", "--quiet", "dailies-cloud", "mount", settings.mountURL.path, "--profile", settings.profile,
                    "--mode", "nfsmount", "--cache-max-size", capArgument,
                    "--cache-min-free", "\(Int(settings.minFreeGB.rounded()))G"]
        if !settings.cacheDir.isEmpty { args += ["--cache-dir", (settings.cacheDir as NSString).expandingTildeInPath] }
        run("Mounting", args) { ok, out in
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
