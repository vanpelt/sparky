import Foundation

/// What Dailies measured in one clip, from its local proxy. Stored raw (audio channels, picture
/// samples, embeddings): signals are derived from it on demand, so thresholds, weights and
/// shoot-wide normalization can change without decoding anything again.
public struct ClipAnalysis: Codable, Sendable {
    /// Bump when what's measured changes: cached analyses re-run.
    public static let currentVersion = 1

    public var version = ClipAnalysis.currentVersion
    public var clipID: String
    public var name: String
    public var duration: Double
    public var hasAudio: Bool
    /// Audio channels on the 4 Hz grid (AudioAnalysis).
    public var audio: TimeSignals
    var picture: PictureScan.Result
    public var timings: [String: Double]

    public var hasEmbeddings: Bool { !picture.embeddingTimes.isEmpty }
}

public enum Analyzer {
    public static let rate = 4.0

    /// `~/Library/Application Support/Dailies/analysis/<proxy name>-<size>-<mtime>.json`
    static func cacheURL(proxy: URL) -> URL {
        let a = try? FileManager.default.attributesOfItem(atPath: proxy.path)
        let size = (a?[.size] as? NSNumber)?.int64Value ?? 0
        let mtime = Int((a?[.modificationDate] as? Date)?.timeIntervalSince1970 ?? 0)
        let base = (proxy.deletingPathExtension().lastPathComponent)
        return Catalog.supportDirectory.appendingPathComponent("analysis/\(base)-\(size)-\(mtime).json")
    }

    public static func cached(proxy: URL) -> ClipAnalysis? {
        guard let d = try? Data(contentsOf: cacheURL(proxy: proxy)),
              let a = try? JSONDecoder().decode(ClipAnalysis.self, from: d), a.version == ClipAnalysis.currentVersion
        else { return nil }
        return a
    }

    /// Analyze a clip from its proxy (audio and picture decode in parallel), cached on disk.
    /// With an encoder the picture scan also embeds a frame a second with MobileCLIP; a cached
    /// analysis made without one is redone when one is given.
    public static func analyze(_ clip: Clip, proxy: URL, encoder: CLIPEncoder?, useCache: Bool = true) async throws -> ClipAnalysis {
        if useCache, let a = cached(proxy: proxy), encoder == nil || a.hasEmbeddings { return a }
        var timings: [String: Double] = [:]
        async let audioTask: ([Float]?, Double) = {
            let t0 = Date()
            let s = try await AudioAnalysis.decodeMono(url: proxy)
            return (s, Date().timeIntervalSince(t0))
        }()
        async let pictureTask = PictureScan(encoder: encoder).run(proxy: proxy, rotation: clip.rotation)

        var grid = TimeSignals(rate: rate, duration: clip.duration)
        let (samples, decode) = try await audioTask
        timings["audio decode"] = decode
        if let samples, !samples.isEmpty {
            let t0 = Date()
            try AudioAnalysis.analyze(samples: samples, into: &grid)
            timings["audio analysis"] = Date().timeIntervalSince(t0)
        }
        let picture = try await pictureTask
        timings["picture scan"] = picture.seconds
        let a = ClipAnalysis(clipID: clip.id, name: clip.name, duration: clip.duration, hasAudio: !(samples ?? []).isEmpty,
                             audio: grid, picture: picture, timings: timings)
        let url = cacheURL(proxy: proxy)
        try? FileManager.default.createDirectory(at: url.deletingLastPathComponent(), withIntermediateDirectories: true)
        try? JSONEncoder().encode(a).write(to: url, options: .atomic)
        return a
    }
}

// MARK: - Signals from the raw measurements

extension ClipAnalysis {
    /// Thresholds for turning picture measurements into 0...1 signals (velocities in frame
    /// widths per second).
    public struct Scales: Sendable {
        /// Jitter (RMS of velocity minus its 0.5 s smoothing) where shake starts, and its full scale.
        public var shakeFloor: Float = 0.06
        public var shakeSpread: Float = 0.25
        /// A deliberate move: smoothed speed at which `pan` is full, and where a whip pan starts
        /// counting as shake.
        public var panFull: Float = 0.12
        public var whip: Float = 0.8
        /// Residual luma change where movement starts and is full.
        public var motionFloor: Float = 0.006
        public var motionSpread: Float = 0.03
        /// Mean (log-encoded) luma below which a frame is dark.
        public var dark: Float = 0.16
        public init() {}
    }

    /// Every signal on the 4 Hz grid. `appeal` is the clip's MobileCLIP good-minus-junk margin per
    /// embedding, already centred on the shoot (so clips compete on one scale); `query`, a search
    /// relevance per embedding.
    public func signals(scales k: Scales = Scales(), appeal: [Float]? = nil, query: [Float]? = nil) -> TimeSignals {
        var g = audio
        let s = picture.samples
        if s.count > 4 {
            let times = s.map(\.time)
            let r = 10.0  // samples per second (PictureScan.motionRate)
            let vx = s.map(\.vx), vy = s.map(\.vy)
            let sx = gaussianSmooth(vx, sigma: 0.5 * r), sy = gaussianSmooth(vy, sigma: 0.5 * r)
            let speed = zip(sx, sy).map { hypot($0, $1) }
            let jitter2 = s.indices.map { i in pow(vx[i] - sx[i], 2) + pow(vy[i] - sy[i], 2) }
            let jitter = gaussianSmooth(jitter2, sigma: 0.25 * r).map { $0.squareRoot() }
            let whip = speed.map { clamp01(($0 - k.whip) / k.whip) }
            let shake = jitter.indices.map { max(clamp01((jitter[$0] - k.shakeFloor) / k.shakeSpread), whip[$0]) }
            let pan = speed.indices.map { clamp01(speed[$0] / k.panFull) * (1 - whip[$0]) * (1 - shake[$0]) }
            let calm = speed.indices.map { clamp01(1 - jitter[$0] / k.shakeFloor) * clamp01(1 - speed[$0] / (k.panFull / 2)) }
            let motion = gaussianSmooth(s.map { clamp01(($0.change - k.motionFloor) / k.motionSpread) }, sigma: 0.2 * r)
            g[.shake] = g.resample(times, shake)
            g[.pan] = g.resample(times, pan)
            g[.calm] = g.resample(times, calm)
            g[.motion] = g.resample(times, motion)
            g[.dark] = g.resample(times, s.map { clamp01((k.dark - $0.mean) / 0.06) })
            // Focus relative to the clip's own sharpest stretches (texture varies by scene).
            let sharp = max(percentile(s.map(\.detail), 0.8), 1e-4)
            g[.soft] = g.resample(times, gaussianSmooth(s.map { clamp01((0.55 - $0.detail / sharp) / 0.3) }, sigma: 0.3 * r))
        }
        let f = picture.faces
        if !f.isEmpty {
            let times = f.map(\.time)
            let faces = f.map { x -> Float in
                guard let big = x.faces.first else { return 0 }
                return min(1, 0.4 + 2.5 * big + 0.15 * Float(x.faces.count - 1))
            }
            g[.faces] = dilate(g.resample(times, faces), radius: 1)
            g[.people] = dilate(g.resample(times, f.map { clamp01(Float($0.people) * 0.5) }), radius: 1)
        }
        if let appeal {
            let t = picture.embeddingTimes
            g[.appeal] = gaussianSmooth(g.resample(t, appeal.map { clamp01($0 / 0.04) }, reach: 1), sigma: 2)
            g[.dull] = gaussianSmooth(g.resample(t, appeal.map { clamp01(-$0 / 0.04 - 0.5) }, reach: 1), sigma: 2)
        }
        if let query {
            g[.query] = gaussianSmooth(g.resample(picture.embeddingTimes, query, reach: 1), sigma: 2)
        }
        // Pressing record and reaching for stop.
        g[.handling] = (0..<g.count).map { i in
            let t = g.time(i)
            return max(clamp01(Float((1.5 - t) / 1.0)), clamp01(Float((2.5 - (duration - t)) / 1.5)))
        }
        return g
    }

    /// Mean unit embedding over [a, b] (seconds), for telling near-duplicate shots apart.
    func meanEmbedding(_ a: Double, _ b: Double, _ all: [Float]) -> [Float]? {
        let d = CLIPEncoder.dimension
        var m = [Float](repeating: 0, count: d), n = 0
        for (k, t) in picture.embeddingTimes.enumerated() where t >= a - 0.5 && t <= b + 0.5 {
            for i in 0..<d { m[i] += all[k * d + i] }
            n += 1
        }
        guard n > 0 else { return nil }
        let len = max(sqrt(m.reduce(0) { $0 + $1 * $1 }), 1e-6)
        return m.map { $0 / len }
    }
}

// MARK: - Suggestions (ported from tools/reframe ShotSuggester, time-only)

/// A moment worth keeping in one clip.
public struct Suggestion: Codable, Sendable {
    public var inTime: Double
    public var outTime: Double
    public var peakTime: Double
    /// Peak and mean interest over the range, blended. Comparable across clips.
    public var score: Double
    /// Positive contributors, strongest first.
    public var reasons: [Signal]
    /// Mean weighted contribution of each signal over the range (negatives are penalties).
    public var contributions: [Signal: Double]

    public var duration: Double { outTime - inTime }

    /// "Laughter, faces"
    public var summary: String {
        let s = reasons.prefix(2).map(\.phrase).joined(separator: ", ")
        return s.isEmpty ? "Suggested" : s.prefix(1).uppercased() + s.dropFirst()
    }
}

/// Turns interest into suggested shots: peaks with hysteresis grow into segments, cuts snap to
/// steady moments, neighbours merge.
public struct ShotSuggester: Sendable {
    public var minLength = 2.5
    public var maxLength = 10.0
    /// Below this interest nothing is suggested.
    public var floor: Float = 0.1
    /// A segment extends while interest stays above this fraction of its peak (above the clip's
    /// typical level).
    public var hysteresis: Float = 0.35
    /// Reactions (laughter, cheering) lag what caused them: start this much earlier.
    public var audioLead = 1.5

    public init() {}

    public func suggest(_ g: TimeSignals, weights: InterestWeights, duration: Double) -> [Suggestion] {
        let c = g.fused(weights)
        let n = c.count, rate = g.rate
        guard n > Int(minLength * rate) else { return [] }
        let shake = g[.shake]
        let contributions = g.contributions(weights)
        let maxCount = min(8, max(1, Int(duration / 10)))
        let cells = { (s: Double) in Int((s * rate).rounded()) }
        var avail = c
        var picked: [(a: Int, b: Int, peak: Int)] = []
        let base = percentile(c, 0.3)

        for _ in 0..<(maxCount * 3) where picked.count < maxCount {
            guard let p = avail.indices.max(by: { avail[$0] < avail[$1] }), avail[p] >= floor else { break }
            let v = c[p], low = base + (v - base) * hysteresis
            var a = p, b = p
            while a > 0, c[a - 1] > low, b - a < cells(maxLength) { a -= 1 }
            while b < n - 1, c[b + 1] > low, b - a < cells(maxLength) { b += 1 }

            if let (s, _) = dominant(contributions, a, b), s.isAudio { a = max(0, a - cells(audioLead)) }
            while b - a < cells(minLength) {
                if a > 0, (p - a) <= 2 * (b - p) || b == n - 1 { a -= 1 } else if b < n - 1 { b += 1 } else { break }
            }
            while b - a > cells(maxLength) { if p - a > b - p { a += 1 } else { b -= 1 } }
            // Snap each cut to the steadiest cell within a second.
            a = steadiest(shake, around: a, radius: cells(1), limit: 0..<max(p - cells(1), 1))
            let lo = min(p + cells(1), n - 1)
            b = steadiest(shake, around: b, radius: cells(1), limit: lo..<max(lo + 1, min(n, a + cells(maxLength) + 1)))
            while b - a + 1 > cells(maxLength) { if p - a > b - p { a += 1 } else { b -= 1 } }
            while b - a + 1 < cells(minLength) {
                if a > 0 { a -= 1 } else if b < n - 1 { b += 1 } else { break }
            }
            for i in max(0, a - cells(1))...min(n - 1, b + cells(1)) { avail[i] = -.infinity }

            if let j = picked.firstIndex(where: { a <= $0.b + cells(1) && b >= $0.a - cells(1) }) {
                let ma = min(a, picked[j].a), mb = max(b, picked[j].b)
                if mb - ma <= cells(maxLength) { picked[j] = (ma, mb, c[p] > c[picked[j].peak] ? p : picked[j].peak) }
                continue
            }
            picked.append((a, b, p))
        }

        let made = picked.map { seg -> Suggestion in
            let range = seg.a...seg.b
            var contrib: [Signal: Double] = [:]
            for (s, v) in contributions {
                let m = range.reduce(Float(0)) { $0 + v[$1] } / Float(range.count)
                if abs(m) > 0.005 { contrib[s] = Double(m) }
            }
            let positive = contrib.filter { $0.value > 0 }.sorted { $0.value > $1.value }
            let top = positive.first?.value ?? 0
            var reasons = positive.filter { $0.value >= max(0.25 * top, 0.02) && $0.key != .calm }.prefix(3).map(\.key)
            if reasons.isEmpty, let first = positive.first { reasons = [first.key] }
            let along = range.map { c[$0] }
            let mean = along.reduce(0, +) / Float(along.count)
            return Suggestion(inTime: Double(seg.a) / rate, outTime: min(Double(seg.b + 1) / rate, duration),
                              peakTime: g.time(seg.peak), score: Double(0.6 * (along.max() ?? 0) + 0.4 * mean),
                              reasons: reasons, contributions: contrib)
        }
        .sorted { $0.score > $1.score }
        var kept: [Suggestion] = []
        for s in made where !kept.contains(where: { min($0.outTime, s.outTime) - max($0.inTime, s.inTime) > 0 }) {
            kept.append(s)
        }
        return kept
    }

    private func dominant(_ contributions: [Signal: [Float]], _ a: Int, _ b: Int) -> (Signal, Float)? {
        let sums = contributions.map { ($0.key, $0.value[a...b].reduce(0, +)) }
        guard let best = sums.max(by: { $0.1 < $1.1 }), best.1 > 0 else { return nil }
        return best
    }

    private func steadiest(_ shake: [Float], around i: Int, radius: Int, limit: Range<Int>) -> Int {
        let lo = max(i - radius, limit.lowerBound, 0), hi = min(i + radius, limit.upperBound - 1, shake.count - 1)
        guard lo <= hi else { return min(max(i, 0), shake.count - 1) }
        var best = min(max(i, lo), hi)
        for j in lo...hi where shake[j] + 0.02 < shake[best] * 0.8 { best = j }
        return best
    }
}
