import Foundation

/// A shoot cut down to its best moments: what `resolve.py selects` builds a timeline from.
public struct Selects: Codable, Sendable {
    public var version = 1
    public var shoot: String
    public var project: String
    public var timeline: String
    public var preset: String
    public var query: String?
    /// Seconds asked for, seconds picked, seconds of footage analysed.
    public var target: Double
    public var total: Double
    public var footage: Double
    /// In shooting order.
    public var picks: [Pick]

    public struct Pick: Codable, Sendable, Identifiable {
        public var id: String
        public var camera: String
        public var name: String
        public var original: String
        public var proxy: String
        public var scene: Int
        /// Wall-clock start of the pick in the camera's time zone, "HH:mm:ss".
        public var localTime: String
        public var inTime: Double
        public var outTime: Double
        /// Source frames [inFrame, outFrame) at the clip's own rate.
        public var inFrame: Int
        public var outFrame: Int
        public var frameRate: Double
        public var score: Double
        public var reasons: [String]
        public var summary: String
        /// Other cameras' candidates covering the same moment that lost to this one.
        public var alternates: [String]
        /// Set in the app: kept in the file, left off the Resolve timeline.
        public var dropped: Bool?

        /// Unique within a shoot (a clip can give several picks).
        public var key: String { "\(id)@\(inFrame)" }
        public var duration: Double { outTime - inTime }
        public var isDropped: Bool { dropped ?? false }

        /// Move the in and out points (seconds into the clip), keeping the frames in step.
        public mutating func trim(in t0: Double, out t1: Double, frames: Int) {
            inTime = max(0, min(t0, t1 - 0.5))
            outTime = min(Double(frames) / frameRate, max(t1, inTime + 0.5))
            inFrame = Int((inTime * frameRate).rounded(.down))
            outFrame = min(Int((outTime * frameRate).rounded(.up)), frames)
        }
    }

    /// Seconds of the picks not dropped.
    public var keptTotal: Double { picks.filter { !$0.isDropped }.map(\.duration).reduce(0, +) }

    public static func load(_ day: String) -> Selects? {
        guard let data = try? Data(contentsOf: url(day)) else { return nil }
        return try? JSONDecoder().decode(Selects.self, from: data)
    }

    public func write(to url: URL) throws {
        let enc = JSONEncoder()
        enc.outputFormatting = [.prettyPrinted, .sortedKeys, .withoutEscapingSlashes]
        try FileManager.default.createDirectory(at: url.deletingLastPathComponent(), withIntermediateDirectories: true)
        try enc.encode(self).write(to: url, options: .atomic)
    }

    public static func url(_ day: String) -> URL { Shoot.folder(day).appendingPathComponent("selects.json") }
}

/// Picks a shoot's best moments: every clip's suggestions pooled and ranked on one scale, then
/// taken best first until `target` seconds, with near-duplicates (MobileCLIP similarity) and a
/// clip's later picks discounted, and a moment two cameras both caught kept once.
public struct Selector {
    public var weights = InterestWeights.default
    public var preset = InterestWeights.Preset.blend
    public var target: Double
    public var query: String?
    public var suggester = ShotSuggester()
    /// Similarity above which two picks look like the same shot.
    public var duplicate: Float = 0.88
    /// Each earlier pick from the same clip multiplies a candidate's score by this.
    public var sameClip = 0.8
    /// While searching, candidates scoring below this fraction of the best match are left out.
    static let searchCutoff = 0.4

    /// Zero-shot prompts for "worth keeping" vs. "junk" in everyday flat footage.
    static let positive = [
        "a beautiful landscape", "a city skyline", "a dramatic sunset", "golden hour light",
        "friends smiling at the camera", "people laughing together", "a close-up portrait of a person",
        "a scenic view", "an interesting street scene", "a beautiful photograph",
    ]
    static let negative = [
        "the ground", "a blurry photo", "a dark underexposed photo", "a hand covering the lens",
        "the inside of a pocket", "a blank wall", "a car interior", "the floor", "a close-up of clothing",
        "a random out-of-focus image",
    ]

    public init(target: Double, preset: InterestWeights.Preset = .blend, query: String? = nil) {
        self.target = target
        self.preset = preset
        self.weights = .preset(preset)
        self.query = query
    }

    struct Candidate {
        var clip: Clip
        var s: Suggestion
        var embedding: [Float]?
        var start: Date { clip.start.addingTimeInterval(s.inTime) }
        var end: Date { clip.start.addingTimeInterval(s.outTime) }
    }

    public func pick(_ shoot: Shoot, analyses: [String: ClipAnalysis], encoder: CLIPEncoder?) throws -> Selects {
        // MobileCLIP margins per clip, centred on the shoot's median so clips compete on one scale.
        var margins: [String: [Float]] = [:], relevance: [String: [Float]] = [:], vectors: [String: [Float]] = [:]
        if let encoder {
            func mean(_ list: [String]) throws -> [Float] {
                var m = [Float](repeating: 0, count: CLIPEncoder.dimension)
                for p in list { for (i, x) in try encoder.embed(text: p).enumerated() { m[i] += x } }
                let n = max(sqrt(m.reduce(0) { $0 + $1 * $1 }), 1e-6)
                return m.map { $0 / n }
            }
            let pos = try mean(Self.positive), neg = try mean(Self.negative)
            let q = try query.map { try encoder.embed(text: $0) }
            for (id, a) in analyses where a.hasEmbeddings {
                let v = a.picture.embeddings
                vectors[id] = v
                let d = CLIPEncoder.dimension, n = v.count / d
                func cos(_ k: Int, _ w: [Float]) -> Float { (0..<d).reduce(0) { $0 + v[k * d + $1] * w[$1] } }
                margins[id] = (0..<n).map { cos($0, pos) - cos($0, neg) }
                if let q { relevance[id] = (0..<n).map { clamp01((cos($0, q) - 0.17) / 0.08) } }
            }
            let median = percentile(margins.values.flatMap { $0 }, 0.5)
            margins = margins.mapValues { $0.map { $0 - median } }
        }
        var w = weights
        if query != nil {
            // A search leads; everything else keeps a quarter of its say, so cuts still land well.
            w = InterestWeights(w.values.mapValues { $0 * 0.25 })
            w.values[.query] = 2.5
        }

        var candidates: [Candidate] = []
        var footage = 0.0
        for c in shoot.clips {
            guard let a = analyses[c.id] else { continue }
            footage += c.duration
            let g = a.signals(appeal: margins[c.id], query: relevance[c.id])
            for s in suggester.suggest(g, weights: w, duration: c.duration) {
                if query != nil, (s.contributions[.query] ?? 0) < 0.05 { continue }
                candidates.append(Candidate(clip: c, s: s, embedding: vectors[c.id].flatMap { a.meanEmbedding(s.inTime, s.outTime, $0) }))
            }
        }

        // A search keeps only real matches: within reach of the best one, however much time is left.
        if query != nil, let best = candidates.map(\.s.score).max() {
            candidates = candidates.filter { $0.s.score >= Self.searchCutoff * best }
        }

        // Best first, re-scoring the rest against what's been taken.
        var picked: [Candidate] = [], alternates: [Int: [String]] = [:], total = 0.0
        var remaining = candidates
        while !remaining.isEmpty, total < target {
            let scored = remaining.indices.map { i -> (Int, Double) in (i, effective(remaining[i], picked)) }
            guard let (i, score) = scored.max(by: { $0.1 < $1.1 }), score >= Double(suggester.floor) else { break }
            let c = remaining.remove(at: i)
            // Another camera already has this moment: note it as the alternate angle.
            if let j = picked.firstIndex(where: { $0.clip.camera != c.clip.camera && overlap($0, c) > 0.5 * min($0.s.duration, c.s.duration) }) {
                alternates[j, default: []].append("\(c.clip.name) \(clock(c.s.inTime))–\(clock(c.s.outTime))")
                continue
            }
            if total + c.s.duration > target + 2 { continue }  // too long for what's left; a shorter one may fit
            picked.append(c)
            total += c.s.duration
        }

        let sceneOf = shoot.sceneOf
        let order = picked.indices.sorted { picked[$0].start < picked[$1].start }
        let picks = order.map { k -> Selects.Pick in
            let c = picked[k], fps = c.clip.frameRate
            return Selects.Pick(
                id: c.clip.id, camera: c.clip.camera.rawValue, name: c.clip.name, original: c.clip.path,
                proxy: Shoot.proxyPath(c.clip), scene: sceneOf[c.clip.id] ?? 0,
                localTime: Clip.timeFormatter.string(from: c.start.addingTimeInterval(Double(c.clip.utcOffset))),
                inTime: c.s.inTime, outTime: c.s.outTime,
                inFrame: Int((c.s.inTime * fps).rounded(.down)), outFrame: min(Int((c.s.outTime * fps).rounded(.up)), c.clip.frames),
                frameRate: fps, score: (c.s.score * 1000).rounded() / 1000, reasons: c.s.reasons.map(\.rawValue),
                summary: c.s.summary, alternates: alternates[k] ?? [])
        }
        return Selects(shoot: shoot.day, project: "Dailies \(shoot.day)", timeline: "Selects \(shoot.day)",
                       preset: preset.rawValue, query: query, target: target, total: total, footage: footage, picks: picks)
    }

    private func effective(_ c: Candidate, _ picked: [Candidate]) -> Double {
        var s = c.s.score
        for p in picked {
            if p.clip.id == c.clip.id { s *= sameClip }
            if let a = c.embedding, let b = p.embedding {
                let sim = zip(a, b).reduce(Float(0)) { $0 + $1.0 * $1.1 }
                if sim > duplicate { s *= Double(max(0.2, 1 - (sim - duplicate) / (1 - duplicate))) }
            }
        }
        return s
    }

    private func overlap(_ a: Candidate, _ b: Candidate) -> Double {
        max(0, min(a.end, b.end).timeIntervalSince(max(a.start, b.start)))
    }

    private func clock(_ t: Double) -> String { String(format: "%d:%04.1f", Int(t) / 60, t.truncatingRemainder(dividingBy: 60)) }
}
