import AVFoundation
import Foundation

/// The long-running steps the CLI and the app share, reporting as they go.
public struct Reporter: Sendable {
    /// One line of human-readable progress.
    public var log: @Sendable (String) -> Void
    /// Fraction done (0...1) and what is happening now.
    public var progress: @Sendable (Double, String) -> Void

    public init(log: @escaping @Sendable (String) -> Void = { _ in },
                progress: @escaping @Sendable (Double, String) -> Void = { _, _ in }) {
        self.log = log
        self.progress = progress
    }
}

public func formatDuration(_ s: Double) -> String {
    s >= 60 ? String(format: "%.1f min", s / 60) : String(format: "%.0f s", s)
}

public func pad(_ s: String, _ n: Int, right: Bool = false) -> String {
    let fill = String(repeating: " ", count: max(0, n - s.count))
    return right ? fill + s : s + fill
}

public enum Workflow {
    /// Clips that need a proxy made (all of `only`'s with `force`).
    public static func proxyTodo(_ shoot: Shoot, only: Camera? = nil, force: Bool = false) -> [Clip] {
        shoot.clips.filter { (only == nil || $0.camera == only) && (force || !Shoot.hasProxy($0)) }
    }

    public struct ProxyReport: Sendable { public var made = 0, failed = 0, downloaded: Int64 = 0, seconds = 0.0 }

    /// Make each missing proxy. iPhone: download the original, transcode, evict it. DJI: download
    /// the LRF, re-time it to the original's frame rate with the original's timecode, evict it.
    /// The next clip's download is requested while the current one is transcoded. Stops between
    /// clips when the task is cancelled.
    public static func makeProxies(_ shoot: Shoot, only: Camera? = nil, force: Bool = false,
                                   reporter r: Reporter = Reporter()) async throws -> ProxyReport {
        // Read through Drive for desktop when Drive has the file (fast whole-file download, evicted afterwards);
        // otherwise through the R2 drive, whose cache keeps what it read within its cap.
        func source(_ c: Clip) -> String? { (c.camera == .iphone ? c.path : c.cameraProxyPath).map(Footage.fastPath) }
        let todo = proxyTodo(shoot, only: only, force: force)
        var report = ProxyReport()
        if todo.isEmpty { r.log("all proxies already made"); return report }
        let t0 = Date()
        for (k, c) in todo.enumerated() {
            try Task.checkCancellation()
            r.progress(Double(k) / Double(todo.count), "\(c.name) (\(k + 1) of \(todo.count))")
            guard let src = source(c) else { r.log("  \(c.name): no camera proxy to work from, skipped"); continue }
            let dst = URL(fileURLWithPath: Shoot.proxyPath(c))
            let viaDrive = DriveFile.isOnDrive(src)
            let wasCached = !viaDrive || DriveFile.isFullyCached(src)
            let tDown = Date()
            let before = viaDrive ? DriveFile.cached(src) : DriveFile.size(src)
            if viaDrive { try DriveFile.download(src) }
            let got = max(0, DriveFile.size(src) - before)
            report.downloaded += got
            let down = Date().timeIntervalSince(tDown)
            if k + 1 < todo.count, let next = source(todo[k + 1]), DriveFile.isOnDrive(next) { try? DriveFile.requestDownload(next) }
            let tMake = Date()
            do {
                switch c.camera {
                case .iphone:
                    try await Proxy.transcodeAppleLog(source: URL(fileURLWithPath: src), to: dst)
                case .dji, .sony:
                    let orig = Footage.fastPath(c.path)
                    let tc = try await Timecode.read(AVURLAsset(url: URL(fileURLWithPath: orig))) ?? Timecode.readMP4(orig)
                    if tc == nil { r.log("    no timecode in \(c.name); Resolve may refuse the proxy") }
                    try await Proxy.retime(source: URL(fileURLWithPath: src), to: dst, frameRate: c.frameRate,
                                           frames: c.frames, timecode: tc)
                }
                let p = try await Probe.media(dst)
                let ok = p.frames == c.frames && abs(p.frameRate - c.frameRate) < 0.01
                if ok { report.made += 1 } else { report.failed += 1 }
                r.log("  \(pad(c.name, 31)) \(pad(got > 0 ? "\(got.human) in \(String(format: "%.0f", down)) s" : "cached", 18))"
                      + " proxy \(DriveFile.size(dst.path).human) in \(String(format: "%.1f", Date().timeIntervalSince(tMake))) s"
                      + (ok ? "" : "  ✗ frames \(p.frames)/\(c.frames) at \(String(format: "%.2f", p.frameRate))"))
            } catch {
                report.failed += 1
                r.log("  \(c.name): \(error)")
            }
            if !wasCached {
                do { try DriveFile.evict(src) } catch { r.log("    \(error)") }
            }
        }
        report.seconds = Date().timeIntervalSince(t0)
        r.progress(1, "done")
        r.log("\(todo.count) proxies in \(String(format: "%.0f", report.seconds)) s, downloaded \(report.downloaded.human)"
              + (report.failed > 0 ? ", \(report.failed) failed" : ""))
        return report
    }

    /// MobileCLIP, if its models are installed.
    public static func encoder(_ r: Reporter = Reporter()) -> CLIPEncoder? {
        do { return try CLIPEncoder.shared() } catch {
            r.log("MobileCLIP not available, picking without it: \(error)")
            return nil
        }
    }

    /// Analyse every clip that has a proxy (cached analyses are reused).
    public static func analyse(_ shoot: Shoot, encoder: CLIPEncoder?, reanalyze: Bool = false,
                               reporter r: Reporter = Reporter()) async throws -> [String: ClipAnalysis] {
        var analyses: [String: ClipAnalysis] = [:]
        for (k, c) in shoot.clips.enumerated() {
            try Task.checkCancellation()
            r.progress(Double(k) / Double(shoot.clips.count), "analysing \(c.name)")
            guard Shoot.hasProxy(c) else { r.log("  \(c.name): no proxy, skipped (make proxies first)"); continue }
            let proxy = URL(fileURLWithPath: Shoot.proxyPath(c))
            let cached = Analyzer.cached(proxy: proxy)
            let fresh = reanalyze || cached == nil || (encoder != nil && !(cached?.hasEmbeddings ?? false))
            let a = try await Analyzer.analyze(c, proxy: proxy, encoder: encoder, useCache: !reanalyze)
            if fresh {
                r.log("  analysed \(pad(c.name, 30)) \(pad(formatDuration(c.duration), 8, right: true)) in "
                      + String(format: "%.1f s", a.timings.values.reduce(0, +)))
            }
            analyses[c.id] = a
        }
        r.progress(1, "analysed")
        return analyses
    }

    /// Default length of the selects: 15% of the footage, between 30 s and 5 min.
    public static func defaultTarget(footage: Double) -> Double { min(300, max(30, (footage * 0.15).rounded())) }

    /// Analyse, pick and write `selects.json`.
    public static func makeSelects(_ shoot: Shoot, preset: InterestWeights.Preset = .blend, query: String? = nil,
                                   length: Double? = nil, reanalyze: Bool = false,
                                   reporter r: Reporter = Reporter()) async throws -> Selects {
        let t0 = Date()
        let encoder = encoder(r)
        if query != nil && encoder == nil { throw DailiesError("searching needs the MobileCLIP models (reframe-cli models install)") }
        let analyses = try await analyse(shoot, encoder: encoder, reanalyze: reanalyze, reporter: r)
        guard !analyses.isEmpty else { throw DailiesError("no clip of \(shoot.day) has a proxy yet") }
        let footage = shoot.clips.filter { analyses[$0.id] != nil }.map(\.duration).reduce(0, +)
        // A search takes every good match (up to 5 min) unless a length is asked for.
        let target = length ?? (query != nil ? 300 : defaultTarget(footage: footage))
        let selector = Selector(target: target, preset: preset, query: query)
        let sel = try selector.pick(shoot, analyses: analyses, encoder: encoder)
        try sel.write(to: Selects.url(shoot.day))
        r.log("\(sel.picks.count) picks, \(formatDuration(sel.total)) of \(formatDuration(sel.footage)) (asked for \(formatDuration(target)))"
              + (query.map { ", searching \"\($0)\"" } ?? "") + ", preset \(preset.rawValue), in "
              + String(format: "%.0f s", Date().timeIntervalSince(t0)))
        return sel
    }

    /// Drop the day's originals (and camera proxies) from Drive's local cache; bytes freed.
    public static func evict(_ shoot: Shoot, reporter r: Reporter = Reporter()) -> Int64 {
        var freed: Int64 = 0
        for c in shoot.clips {
            for path in [c.path, c.cameraProxyPath].compactMap({ $0.flatMap(Footage.onDrive) }) {
                let before = DriveFile.cached(path)
                do { try DriveFile.evict(path); freed += before - DriveFile.cached(path) } catch { r.log("  \(error)") }
            }
        }
        r.log("freed \(freed.human)")
        return freed
    }
}
