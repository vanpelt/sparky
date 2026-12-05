import AVFoundation
import DailiesKit
import Foundation

let usage = """
dailies-cli: catalogue camera footage on the Google Drive mount, make proxies, hand a shoot to Resolve.

  dailies-cli scan [--day YYYY-MM-DD]          probe new files in the camera folders (headers only)
  dailies-cli shoot YYYY-MM-DD [--gap MIN]     the day's clips by scene, with proxy and cache state
  dailies-cli proxy YYYY-MM-DD [--camera dji|iphone] [--force]
                                               make missing proxies; iPhone originals are downloaded
                                               one at a time and evicted again
  dailies-cli manifest YYYY-MM-DD [--gap MIN]  write ~/Movies/Dailies/<day>/manifest.json for
                                               `resolve.py import-shoot`
  dailies-cli selects YYYY-MM-DD [--length SEC] [--preset blend|people|action|scenery]
                     [--query TEXT] [--reanalyze] [--verbose]
                                               cut the shoot down to its best moments (analysed
                                               from the proxies) and write selects.json for
                                               `resolve.py selects`; default length 15% of footage
  dailies-cli evict YYYY-MM-DD                 drop the day's originals from Drive's local cache
  dailies-cli still YYYY-MM-DD NAME SEC OUT.jpg  a frame of a clip's proxy with the app's preview grade
  dailies-cli mount-r2 [--wait SEC] [--mountpoint DIR]
                                               mount the R2 drive with Dailies' saved settings unless it's
                                               up (what "Mount at login" runs); log: ~/.config/dailies-cloud/logs
  dailies-cli login-item on|off|status         the app's "Mount at login" switch (run the copy inside Dailies.app)

Drive mount: ~/Library/CloudStorage/GoogleDrive-*/My Drive (override with DAILIES_DRIVE).
"""

var args = Array(CommandLine.arguments.dropFirst())

func option(_ name: String) -> String? {
    guard let i = args.firstIndex(of: name), i + 1 < args.count else { return nil }
    let v = args[i + 1]
    args.removeSubrange(i...(i + 1))
    return v
}

func flag(_ name: String) -> Bool {
    guard let i = args.firstIndex(of: name) else { return false }
    args.remove(at: i)
    return true
}

func fail(_ msg: String) -> Never {
    FileHandle.standardError.write((msg + "\n").data(using: .utf8)!)
    exit(1)
}

func dayArg() -> String {
    guard let d = args.first, d.range(of: #"^\d{4}-\d{2}-\d{2}$"#, options: .regularExpression) != nil else {
        fail("give the shoot day as YYYY-MM-DD\n\n" + usage)
    }
    return d
}

/// Scan just enough to know the day's clips, then group them.
func loadShoot(_ day: String, gap: Double) async throws -> (Catalog, Shoot) {
    var catalog = Catalog.load()
    let r = try await catalog.scan(day: day) { print("  " + $0) }
    if r.probed > 0 { print("probed \(r.probed) new file(s), read \(r.probeBytes.human) from Drive") }
    for f in r.failed { print("  could not read \(f)") }
    let clips = catalog.clips(on: day)
    guard !clips.isEmpty else { fail("no clips found for \(day)") }
    return (catalog, Shoot(day: day, clips: clips, gap: gap * 60))
}

func printShoot(_ shoot: Shoot) {
    let all = shoot.clips
    let total = all.reduce(0.0) { $0 + $1.duration }
    let originals = all.reduce(Int64(0)) { $0 + $1.size }
    let proxies = all.filter(Shoot.hasProxy)
    let proxyBytes = proxies.reduce(Int64(0)) { $0 + DriveFile.size(Shoot.proxyPath($1)) }
    let cached = all.reduce(Int64(0)) { $0 + DriveFile.cached($1.path) }
    print("\(shoot.day) · \(all.count) clips · \(formatDuration(total)) · originals \(originals.human) · "
          + "proxies \(proxies.count)/\(all.count) (\(proxyBytes.human)) · originals cached locally \(cached.human)")
    print()
    for cam in Camera.allCases {
        let c = all.filter { $0.camera == cam }
        guard !c.isEmpty else { continue }
        let fmt = Set(c.map { "\($0.codec) \(String(format: "%.2f", $0.frameRate))p \($0.log ?? "no log")" }).sorted().joined(separator: ", ")
        print("  " + pad(cam.label, 7) + pad("\(c.count) clips", 10) + pad(formatDuration(c.reduce(0) { $0 + $1.duration }), 10)
              + pad(c.reduce(Int64(0)) { $0 + $1.size }.human, 10, right: true) + "   " + fmt)
    }
    for s in shoot.scenes {
        let off = Double(s.clips[0].utcOffset)
        let end = Clip.timeFormatter.string(from: s.end.addingTimeInterval(off))
        print("\nScene \(s.index)  \(s.clips[0].localTime)–\(end)  (\(formatDuration(s.end.timeIntervalSince(s.start))), \(s.clips.count) clips)")
        for c in s.clips {
            let proxy = Shoot.hasProxy(c) ? "proxy ✓" : (c.cameraProxyPath != nil ? "proxy – (LRF)" : "proxy –")
            let cache = DriveFile.cached(c.path)
            let rot = abs(c.rotation) == 90 ? "  portrait" : ""
            print("  \(c.localTime)  " + pad(c.camera.label, 7) + pad(c.name, 31) + pad(String(format: "%.1fs", c.duration), 7, right: true)
                  + pad(String(format: "%.2fp", c.frameRate), 8, right: true) + pad(c.size.human, 10, right: true) + "  "
                  + pad(proxy, 14) + (cache > 0 ? "  cached \(cache.human)" : "") + rot)
        }
    }
}

let stdout = Reporter(log: { print($0) })

func makeSelects(_ shoot: Shoot, preset: InterestWeights.Preset, query: String?, length: Double?,
                 reanalyze: Bool, verbose: Bool) async throws {
    let sel = try await Workflow.makeSelects(shoot, preset: preset, query: query, length: length,
                                             reanalyze: reanalyze, reporter: stdout)
    if verbose {
        // Every clip's own suggestions, before the shoot-wide pick.
        let weights = InterestWeights.preset(preset)
        for c in shoot.clips {
            guard Shoot.hasProxy(c), let a = Analyzer.cached(proxy: URL(fileURLWithPath: Shoot.proxyPath(c))) else { continue }
            print("\(c.name):")
            for s in ShotSuggester().suggest(a.signals(), weights: weights, duration: c.duration) {
                print(String(format: "    %6.1f–%6.1f s  %.3f  ", s.inTime, s.outTime, s.score) + s.summary
                      + "  " + s.contributions.sorted { abs($0.value) > abs($1.value) }.prefix(5)
                        .map { "\($0.key.rawValue) \(String(format: "%+.2f", $0.value))" }.joined(separator: " "))
            }
        }
    }
    var scene = 0
    for p in sel.picks {
        if p.scene != scene { scene = p.scene; print("Scene \(scene)") }
        let cam = Camera(rawValue: p.camera)?.label ?? p.camera
        print("  \(p.localTime)  \(pad(cam, 6)) \(pad(p.name, 30)) \(pad(String(format: "%.1f–%.1f s", p.inTime, p.outTime), 14)) "
              + "\(String(format: "%.2f", p.score))  \(p.summary)" + (p.alternates.isEmpty ? "" : "  (also: \(p.alternates.joined(separator: ", ")))"))
    }
    print(Selects.url(shoot.day).path)
}

let command = args.isEmpty ? "help" : args.removeFirst()
do {
    switch command {
    case "scan":
        var catalog = Catalog.load()
        let day = option("--day")
        let r = try await catalog.scan(day: day) { print("  " + $0) }
        print("probed \(r.probed), already known \(r.reused), read \(r.probeBytes.human) from Drive; catalog: \(Catalog.url.path)")
        for f in r.failed { print("  could not read \(f)") }
    case "shoot":
        let gap = Double(option("--gap") ?? "5") ?? 5
        let (_, shoot) = try await loadShoot(dayArg(), gap: gap)
        printShoot(shoot)
    case "proxy":
        let force = flag("--force")
        let cam = option("--camera")
        let only = cam.flatMap(Camera.init(rawValue:))
        if cam != nil && only == nil { fail("--camera dji|iphone") }
        let gap = Double(option("--gap") ?? "5") ?? 5
        let (_, shoot) = try await loadShoot(dayArg(), gap: gap)
        _ = try await Workflow.makeProxies(shoot, only: only, force: force, reporter: stdout)
    case "manifest":
        let gap = Double(option("--gap") ?? "5") ?? 5
        let fps = option("--fps")
        let (_, shoot) = try await loadShoot(dayArg(), gap: gap)
        let m = Manifest(shoot: shoot, frameRate: fps)
        let url = Shoot.folder(shoot.day).appendingPathComponent("manifest.json")
        try m.write(to: url)
        let missing = m.clips.filter { $0.proxy == nil }.map(\.name)
        print("\(url.path): \(m.clips.count) clips in \(m.scenes.count) scenes, timeline \(m.frameRate) fps")
        if !missing.isEmpty { print("no proxy yet for: \(missing.joined(separator: ", ")) (run `dailies-cli proxy \(shoot.day)`)") }
    case "selects":
        guard let preset = InterestWeights.Preset(rawValue: option("--preset") ?? "blend") else { fail("--preset blend|people|action|scenery") }
        let query = option("--query")
        let lengthArg = option("--length")
        let length = lengthArg.flatMap(Double.init)
        if lengthArg != nil && length == nil { fail("--length SECONDS") }
        let reanalyze = flag("--reanalyze"), verbose = flag("--verbose")
        let (_, shoot) = try await loadShoot(dayArg(), gap: Double(option("--gap") ?? "5") ?? 5)
        try await makeSelects(shoot, preset: preset, query: query, length: length, reanalyze: reanalyze, verbose: verbose)
    case "evict":
        let (_, shoot) = try await loadShoot(dayArg(), gap: 5)
        _ = Workflow.evict(shoot, reporter: stdout)
    case "still":
        let (_, shoot) = try await loadShoot(dayArg(), gap: 5)
        guard args.count == 4, let t = Double(args[2]) else { fail("still YYYY-MM-DD NAME SEC OUT.jpg") }
        guard let c = shoot.clips.first(where: { $0.name.hasPrefix(args[1]) }), Shoot.hasProxy(c) else { fail("no clip \(args[1]) with a proxy") }
        let img = try await FrameGrab.graded(URL(fileURLWithPath: Shoot.proxyPath(c)), at: t, log: c.log, rotation: c.rotation, width: 960)
        try FrameGrab.writeJPEG(img, to: URL(fileURLWithPath: args[3]))
        print("\(c.name) at \(t) s (\(c.log ?? "not log")) → \(args[3])")
    case "mount-r2":
        let wait = Int(option("--wait") ?? "180") ?? 180
        exit(LoginMount.run(wait: wait, mountpoint: option("--mountpoint")))
    case "login-item":
        switch args.first {
        case "on": try LoginMount.enable()
        case "off": try LoginMount.disable()
        case "status", nil: break
        default: fail("login-item on|off|status")
        }
        print("\(LoginMount.label): \(LoginMount.state)" + (LoginMount.usesFallback ? " (~/Library/LaunchAgents)" : " (SMAppService)"))
    default:
        print(usage)
    }
} catch {
    fail("error: \(error)")
}
