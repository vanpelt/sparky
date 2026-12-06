import Foundation
import ServiceManagement

/// How the R2 drive is mounted (`tools/dailies/cloud`, `dailies-cloud mount`). Saved in the app's
/// defaults; read by the app and by the login item (`dailies-cli mount-r2`).
public struct CloudSettings: Codable, Equatable, Sendable {
    public var mountpoint = "~/r2"
    /// A `dailies-cloud profiles` name.
    public var profile = "tuned"
    /// Cap the VFS cache at min(50 GB, 25% of free disk), worked out at mount time.
    public var autoCap = true
    public var capGB = 30.0
    /// rclone evicts from the cache to keep this much of the disk free.
    public var minFreeGB = 10.0
    /// Empty: the tool's default (~/Library/Caches/dev.sparky.dailies/rclone/<id>).
    public var cacheDir = ""
    /// Where `dailies-cloud bench`/`warm` wrote results. Empty: tools/dailies/cloud/results.
    public var resultsDir = ""
    /// Top-level My Drive folders cameras upload to. Each is the Drive home of its own paths: the mount shows
    /// it merged with R2 at the same paths (`--drive-inbox`). Optional so older settings still decode.
    public var driveInboxes: [String]?
    /// The My Drive folder that is home to every other path (shoots made cold, renders archived), shown in
    /// the mount at their usual paths. Nil: "Dailies Cold".
    public var coldTier: String?

    public var inboxes: [String] { driveInboxes ?? [] }
    public var coldFolder: String? {
        let t = (coldTier ?? Self.defaultColdFolder).trimmingCharacters(in: .whitespaces).trimmingCharacters(in: CharacterSet(charactersIn: "/"))
        return t.isEmpty ? nil : t
    }
    public static let defaultColdFolder = "Dailies Cold"

    public init() {}

    public var mountURL: URL { URL(fileURLWithPath: (mountpoint as NSString).expandingTildeInPath).resolvingSymlinksInPath() }
    public var capArgument: String { autoCap ? "auto" : "\(Int(capGB.rounded()))G" }

    /// `uv` arguments for `dailies-cloud mount` with these settings (run in tools/dailies/cloud).
    public func mountArguments(ifNeeded: Bool = false, wait: Int = 0) -> [String] {
        var a = ["run", "--quiet", "dailies-cloud", "mount", mountURL.path, "--profile", profile,
                 "--mode", "nfsmount", "--cache-max-size", capArgument, "--cache-min-free", "\(Int(minFreeGB.rounded()))G"]
        if !cacheDir.isEmpty { a += ["--cache-dir", (cacheDir as NSString).expandingTildeInPath] }
        for f in inboxes { a += ["--drive-inbox", f] }
        if let c = coldFolder { a += ["--cold-tier", c] }
        if ifNeeded { a.append("--if-needed") }
        if wait > 0 { a += ["--wait", "\(wait)"] }
        return a
    }

    static let key = "cloudSettings"
    public static let appDomain = "dev.sparky.dailies"

    /// The app's defaults, also from a helper run outside the app.
    public static var defaults: UserDefaults {
        Bundle.main.bundleIdentifier == appDomain ? .standard : (UserDefaults(suiteName: appDomain) ?? .standard)
    }

    public static func load() -> CloudSettings {
        guard let d = defaults.data(forKey: key), let s = try? JSONDecoder().decode(CloudSettings.self, from: d) else {
            return CloudSettings()
        }
        return s
    }

    public func save() {
        if let d = try? JSONEncoder().encode(self) { Self.defaults.set(d, forKey: Self.key) }
    }
}

/// Where the repo's Python tools and uv are.
public enum ToolPaths {
    /// `tools/` in the repo: $DAILIES_TOOLS, the bundle's Info.plist (a local bundle.sh build writes it), the
    /// folder found last time (so a release build from CI, which can't know it, finds the checkout a local
    /// build used; or `defaults write dev.sparky.dailies DailiesTools <repo>/tools`), or found by walking up
    /// from the executable.
    public static var toolsDirectory: URL? {
        let fm = FileManager.default
        let valid = { (p: String) in fm.fileExists(atPath: p + "/resolve/resolve.py") }
        if let p = ProcessInfo.processInfo.environment["DAILIES_TOOLS"] { return URL(fileURLWithPath: p) }
        var found = [Bundle.main.object(forInfoDictionaryKey: "DailiesTools") as? String,
                     UserDefaults.standard.string(forKey: "DailiesTools")].compactMap { $0 }.first(where: valid)
        if found == nil {
            var dir = Bundle.main.executableURL?.deletingLastPathComponent()
            while let d = dir, d.path != "/", found == nil {
                if valid(d.path) { found = d.path }
                dir = d.deletingLastPathComponent()
            }
        }
        guard let found else { return nil }
        if UserDefaults.standard.string(forKey: "DailiesTools") != found {
            UserDefaults.standard.set(found, forKey: "DailiesTools")
        }
        return URL(fileURLWithPath: found)
    }

    public static var uv: String? {
        let fm = FileManager.default
        let home = fm.homeDirectoryForCurrentUser.path
        let candidates = [Bundle.main.object(forInfoDictionaryKey: "DailiesUV") as? String,
                          "/opt/homebrew/bin/uv", "/usr/local/bin/uv", "\(home)/.local/bin/uv", "\(home)/.cargo/bin/uv"]
        return candidates.compactMap { $0 }.first { fm.isExecutableFile(atPath: $0) }
    }

    /// launchd and apps opened from Finder get a bare PATH: rclone and uv live in Homebrew.
    public static var environment: [String: String] {
        var env = ProcessInfo.processInfo.environment
        let home = FileManager.default.homeDirectoryForCurrentUser.path
        env["PATH"] = "/opt/homebrew/bin:/usr/local/bin:\(home)/.local/bin:/usr/bin:/bin:/usr/sbin:/sbin:" + (env["PATH"] ?? "")
        env["PYTHONUNBUFFERED"] = "1"
        return env
    }

    /// The tool's state (mount registry, Drive sign-in): ~/Library/Application Support/Dailies/cloud, or
    /// $DAILIES_CLOUD_HOME, as `dailies-cloud paths` has it. Until the tool's first run after the move out of
    /// ~/.config/dailies-cloud, that folder is still where the registry is.
    public static var cloudState: URL {
        if let h = ProcessInfo.processInfo.environment["DAILIES_CLOUD_HOME"] {
            return URL(fileURLWithPath: (h as NSString).expandingTildeInPath)
        }
        let home = FileManager.default.homeDirectoryForCurrentUser
        let current = home.appendingPathComponent("Library/Application Support/Dailies/cloud")
        let legacy = home.appendingPathComponent(".config/dailies-cloud")
        let fm = FileManager.default
        if !fm.fileExists(atPath: current.appendingPathComponent("mounts.json").path),
           fm.fileExists(atPath: legacy.appendingPathComponent("mounts.json").path) { return legacy }
        return current
    }

    /// rclone's read caches: ~/Library/Caches/dev.sparky.dailies/rclone (Time Machine skips it).
    public static var cloudCache: URL {
        if let h = ProcessInfo.processInfo.environment["DAILIES_CLOUD_HOME"] {
            return URL(fileURLWithPath: (h as NSString).expandingTildeInPath).appendingPathComponent("cache")
        }
        return FileManager.default.homeDirectoryForCurrentUser.appendingPathComponent("Library/Caches/\(CloudSettings.appDomain)/rclone")
    }

    /// ~/Library/Logs/Dailies: the mount and login-item logs, where Console.app looks.
    public static var logs: URL {
        if let h = ProcessInfo.processInfo.environment["DAILIES_CLOUD_HOME"] {
            return URL(fileURLWithPath: (h as NSString).expandingTildeInPath).appendingPathComponent("logs")
        }
        return FileManager.default.homeDirectoryForCurrentUser.appendingPathComponent("Library/Logs/Dailies")
    }
}

/// "Mount at login": a launchd agent that runs `dailies-cli mount-r2` (inside Dailies.app) at
/// login, which mounts the drive with the saved settings unless it's already up. Registered with
/// SMAppService from the plist bundle.sh puts in Contents/Library/LaunchAgents; if that's refused,
/// a plist in ~/Library/LaunchAgents does the same job.
public enum LoginMount {
    public static let label = "dev.sparky.dailies.r2mount"
    static let plistName = label + ".plist"

    public enum State: Equatable, Sendable {
        case off
        case on
        /// Registered, but the user has to allow it in System Settings → Login Items.
        case needsApproval
        /// Running from somewhere SMAppService can't use and no fallback plist: off.
        case unavailable(String)
    }

    static var service: SMAppService { .agent(plistName: plistName) }

    static var fallbackPlist: URL {
        FileManager.default.homeDirectoryForCurrentUser.appendingPathComponent("Library/LaunchAgents/\(plistName)")
    }

    public static var log: URL { ToolPaths.logs.appendingPathComponent("login-mount.log") }

    /// The helper inside the app bundle.
    static var helper: URL { Bundle.main.bundleURL.appendingPathComponent("Contents/MacOS/dailies-cli") }

    public static var state: State {
        if FileManager.default.fileExists(atPath: fallbackPlist.path) { return .on }
        switch service.status {
        case .enabled: return .on
        case .requiresApproval: return .needsApproval
        case .notFound: return Bundle.main.bundleURL.pathExtension == "app" ? .off : .unavailable("run from Dailies.app")
        default: return .off
        }
    }

    /// Where the agent is registered from, for the UI.
    public static var usesFallback: Bool { FileManager.default.fileExists(atPath: fallbackPlist.path) }

    public static func enable() throws {
        do {
            try service.register()
        } catch {
            // SMAppService can refuse an ad-hoc signed or moved bundle: a plain LaunchAgent works too.
            try writeFallback()
        }
    }

    public static func disable() throws {
        if usesFallback {
            _ = launchctl(["bootout", "gui/\(getuid())/\(label)"])
            try FileManager.default.removeItem(at: fallbackPlist)
        }
        if service.status != .notRegistered && service.status != .notFound {
            try service.unregister()
        }
    }

    public static func openLoginItemsSettings() { SMAppService.openSystemSettingsLoginItems() }

    static func writeFallback() throws {
        guard FileManager.default.isExecutableFile(atPath: helper.path) else {
            throw DailiesError("no \(helper.path): build Dailies.app with bundle.sh")
        }
        let plist: [String: Any] = [
            "Label": label,
            "ProgramArguments": [helper.path, "mount-r2"],
            "RunAtLoad": true,
            // dailies-cloud starts rclone in its own session and exits; don't take rclone down with it.
            "AbandonProcessGroup": true,
            "ProcessType": "Background",
        ]
        let data = try PropertyListSerialization.data(fromPropertyList: plist, format: .xml, options: 0)
        try FileManager.default.createDirectory(at: fallbackPlist.deletingLastPathComponent(), withIntermediateDirectories: true)
        try data.write(to: fallbackPlist)
        _ = launchctl(["bootstrap", "gui/\(getuid())", fallbackPlist.path])
    }

    @discardableResult
    static func launchctl(_ args: [String]) -> Int32 {
        let p = Process()
        p.executableURL = URL(fileURLWithPath: "/bin/launchctl")
        p.arguments = args
        p.standardOutput = FileHandle.nullDevice
        p.standardError = FileHandle.nullDevice
        do { try p.run() } catch { return -1 }
        p.waitUntilExit()
        return p.terminationStatus
    }

    /// The agent's job (`dailies-cli mount-r2`): mount with the saved settings if it isn't already,
    /// waiting up to `wait` seconds for the network. Output goes to `log`. Returns the exit status.
    /// `mountpoint` overrides the saved one (for trying it on a scratch mount point).
    public static func run(wait: Int = 180, mountpoint: String? = nil) -> Int32 {
        var settings = CloudSettings.load()
        if let mountpoint { settings.mountpoint = mountpoint }
        let fm = FileManager.default
        try? fm.createDirectory(at: log.deletingLastPathComponent(), withIntermediateDirectories: true,
                                attributes: [.posixPermissions: 0o700])
        if !fm.fileExists(atPath: log.path) { fm.createFile(atPath: log.path, contents: nil, attributes: [.posixPermissions: 0o600]) }
        guard let out = try? FileHandle(forWritingTo: log) else { return 1 }
        out.seekToEndOfFile()
        func note(_ s: String) { out.write(Data((s + "\n").utf8)) }
        note("--- \(ISO8601DateFormatter().string(from: Date())) mount at login: \(settings.mountpoint), \(settings.profile) profile")
        guard let tools = ToolPaths.toolsDirectory else { note("can't find the repo's tools/ folder"); return 1 }
        guard let uv = ToolPaths.uv else { note("can't find uv"); return 1 }
        let p = Process()
        p.executableURL = URL(fileURLWithPath: uv)
        p.arguments = settings.mountArguments(ifNeeded: true, wait: wait)
        p.currentDirectoryURL = tools.appendingPathComponent("dailies/cloud")
        p.environment = ToolPaths.environment
        p.standardOutput = out
        p.standardError = out
        do { try p.run() } catch { note("\(error)"); return 1 }
        p.waitUntilExit()
        note("exit \(p.terminationStatus)")
        return p.terminationStatus
    }
}
