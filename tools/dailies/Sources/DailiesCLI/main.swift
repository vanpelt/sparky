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

func duration(_ s: Double) -> String {
    s >= 60 ? String(format: "%.1f min", s / 60) : String(format: "%.0f s", s)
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

func pad(_ s: String, _ n: Int, right: Bool = false) -> String {
    let fill = String(repeating: " ", count: max(0, n - s.count))
    return right ? fill + s : s + fill
}

func printShoot(_ shoot: Shoot) {
    let all = shoot.clips
    let total = all.reduce(0.0) { $0 + $1.duration }
    let originals = all.reduce(Int64(0)) { $0 + $1.size }
    let proxies = all.filter(Shoot.hasProxy)
    let proxyBytes = proxies.reduce(Int64(0)) { $0 + DriveFile.size(Shoot.proxyPath($1)) }
    let cached = all.reduce(Int64(0)) { $0 + DriveFile.cached($1.path) }
    print("\(shoot.day) · \(all.count) clips · \(duration(total)) · originals \(originals.human) · "
          + "proxies \(proxies.count)/\(all.count) (\(proxyBytes.human)) · originals cached locally \(cached.human)")
    print()
    for cam in Camera.allCases {
        let c = all.filter { $0.camera == cam }
        guard !c.isEmpty else { continue }
        let fmt = Set(c.map { "\($0.codec) \(String(format: "%.2f", $0.frameRate))p \($0.log ?? "no log")" }).sorted().joined(separator: ", ")
        print("  " + pad(cam.label, 7) + pad("\(c.count) clips", 10) + pad(duration(c.reduce(0) { $0 + $1.duration }), 10)
              + pad(c.reduce(Int64(0)) { $0 + $1.size }.human, 10, right: true) + "   " + fmt)
    }
    for s in shoot.scenes {
        let off = Double(s.clips[0].utcOffset)
        let end = Clip.timeFormatter.string(from: s.end.addingTimeInterval(off))
        print("\nScene \(s.index)  \(s.clips[0].localTime)–\(end)  (\(duration(s.end.timeIntervalSince(s.start))), \(s.clips.count) clips)")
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

/// Make each missing proxy. iPhone: download the original, transcode, evict it. DJI: download the
/// LRF, re-time it to the original's frame rate with the original's timecode, evict it. The next
/// clip's download is requested while the current one is transcoded.
func makeProxies(_ shoot: Shoot, only: Camera?, force: Bool) async throws {
    func source(_ c: Clip) -> String? { c.camera == .iphone ? c.path : c.cameraProxyPath }
    let todo = shoot.clips.filter { (only == nil || $0.camera == only) && (force || !Shoot.hasProxy($0)) }
    if todo.isEmpty { print("all proxies already made"); return }
    var downloaded: Int64 = 0, failures = 0
    let t0 = Date()
    for (k, c) in todo.enumerated() {
        guard let src = source(c) else { print("  \(c.name): no camera proxy to work from, skipped"); continue }
        let dst = URL(fileURLWithPath: Shoot.proxyPath(c))
        let wasCached = DriveFile.isFullyCached(src)
        let tDown = Date()
        let before = DriveFile.cached(src)
        try DriveFile.download(src)
        let got = max(0, DriveFile.size(src) - before)
        downloaded += got
        let down = Date().timeIntervalSince(tDown)
        if k + 1 < todo.count, let next = source(todo[k + 1]) { try? DriveFile.requestDownload(next) }
        let tMake = Date()
        do {
            switch c.camera {
            case .iphone:
                try await Proxy.transcodeAppleLog(source: URL(fileURLWithPath: src), to: dst)
            case .dji, .sony:
                let tc = try await Timecode.read(AVURLAsset(url: URL(fileURLWithPath: c.path))) ?? Timecode.readMP4(c.path)
                if tc == nil { print("    no timecode in \(c.name); Resolve may refuse the proxy") }
                try await Proxy.retime(source: URL(fileURLWithPath: src), to: dst, frameRate: c.frameRate,
                                       frames: c.frames, timecode: tc)
            }
            let p = try await Probe.media(dst)
            let ok = p.frames == c.frames && abs(p.frameRate - c.frameRate) < 0.01
            if !ok { failures += 1 }
            print("  \(pad(c.name, 31)) \(pad(got > 0 ? "\(got.human) in \(String(format: "%.0f", down)) s" : "cached", 18))"
                  + " proxy \(DriveFile.size(dst.path).human) in \(String(format: "%.1f", Date().timeIntervalSince(tMake))) s"
                  + (ok ? "" : "  ✗ frames \(p.frames)/\(c.frames) at \(String(format: "%.2f", p.frameRate))"))
        } catch {
            failures += 1
            print("  \(c.name): \(error)")
        }
        if !wasCached {
            do { try DriveFile.evict(src) } catch { print("    \(error)") }
        }
    }
    let secs = Date().timeIntervalSince(t0)
    print("\(todo.count) proxies in \(String(format: "%.0f", secs)) s, downloaded \(downloaded.human)"
          + (failures > 0 ? ", \(failures) failed" : ""))
}

func makeSelects(_ shoot: Shoot, preset: InterestWeights.Preset, query: String?, length: Double?,
                 reanalyze: Bool, verbose: Bool) async throws {
    var encoder: CLIPEncoder?
    do { encoder = try CLIPEncoder.shared() } catch { print("MobileCLIP not available, picking without it: \(error)") }
    if query != nil && encoder == nil { fail("--query needs the MobileCLIP models") }
    var analyses: [String: ClipAnalysis] = [:]
    let t0 = Date()
    for c in shoot.clips {
        guard Shoot.hasProxy(c) else { print("  \(c.name): no proxy, skipped (run `dailies-cli proxy \(shoot.day)`)"); continue }
        let proxy = URL(fileURLWithPath: Shoot.proxyPath(c))
        let fresh = reanalyze || Analyzer.cached(proxy: proxy) == nil || (encoder != nil && !(Analyzer.cached(proxy: proxy)?.hasEmbeddings ?? false))
        let a = try await Analyzer.analyze(c, proxy: proxy, encoder: encoder, useCache: !reanalyze)
        if fresh { print("  analysed \(pad(c.name, 30)) \(pad(duration(c.duration), 8, right: true)) in \(String(format: "%.1f", a.timings.values.reduce(0, +))) s") }
        analyses[c.id] = a
    }
    let footage = shoot.clips.filter { analyses[$0.id] != nil }.map(\.duration).reduce(0, +)
    let target = length ?? min(300, max(30, (footage * 0.15).rounded()))
    var selector = Selector(target: target, preset: preset, query: query)
    if verbose {
        // Every clip's own suggestions, before the shoot-wide pick.
        for c in shoot.clips {
            guard let a = analyses[c.id] else { continue }
            let g = a.signals()
            print("\(c.name):")
            for s in selector.suggester.suggest(g, weights: selector.weights, duration: c.duration) {
                print(String(format: "    %6.1f–%6.1f s  %.3f  ", s.inTime, s.outTime, s.score) + s.summary
                      + "  " + s.contributions.sorted { abs($0.value) > abs($1.value) }.prefix(5)
                        .map { "\($0.key.rawValue) \(String(format: "%+.2f", $0.value))" }.joined(separator: " "))
            }
        }
    }
    selector.suggester = ShotSuggester()
    let sel = try selector.pick(shoot, analyses: analyses, encoder: encoder)
    let url = Selects.url(shoot.day)
    try sel.write(to: url)
    print("\(sel.picks.count) picks, \(duration(sel.total)) of \(duration(sel.footage)) (asked for \(duration(target)))"
          + (query.map { ", searching \"\($0)\"" } ?? "") + ", preset \(preset.rawValue), in \(String(format: "%.0f", Date().timeIntervalSince(t0))) s")
    var scene = 0
    for p in sel.picks {
        if p.scene != scene { scene = p.scene; print("Scene \(scene)") }
        let cam = Camera(rawValue: p.camera)?.label ?? p.camera
        print("  \(p.localTime)  \(pad(cam, 6)) \(pad(p.name, 30)) \(pad(String(format: "%.1f–%.1f s", p.inTime, p.outTime), 14)) "
              + "\(String(format: "%.2f", p.score))  \(p.summary)" + (p.alternates.isEmpty ? "" : "  (also: \(p.alternates.joined(separator: ", ")))"))
    }
    print(url.path)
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
        try await makeProxies(shoot, only: only, force: force)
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
        var freed: Int64 = 0
        for c in shoot.clips {
            for path in [c.path, c.cameraProxyPath].compactMap({ $0 }) {
                let before = DriveFile.cached(path)
                do { try DriveFile.evict(path); freed += before - DriveFile.cached(path) } catch { print("  \(error)") }
            }
        }
        print("freed \(freed.human)")
    default:
        print(usage)
    }
} catch {
    fail("error: \(error)")
}
