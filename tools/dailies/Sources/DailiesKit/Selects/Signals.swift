import Foundation

// Ported from tools/reframe (ReframeKit/Analysis/Signals.swift) for flat footage: no heading
// grid, no IMU. Every signal says *when*; camera motion comes from the picture, not a gyro.

/// One input to a clip's interest curve.
public enum Signal: String, CaseIterable, Codable, Sendable, CodingKeyRepresentable {
    // Picture
    case faces, people, motion
    /// MobileCLIP zero-shot: a frame worth keeping vs. one that's junk.
    case appeal, dull
    /// Matches a typed search (MobileCLIP); only set while searching.
    case query
    // Audio
    case loudness, onset, laughter, cheering, shouting, speech, music, wind
    // Camera motion, estimated from the picture
    case pan, calm, shake
    // Junk
    case dark, soft, handling

    /// How a reason reads ("laughter, faces").
    public var phrase: String {
        switch self {
        case .faces: "faces"
        case .people: "people"
        case .motion: "movement"
        case .appeal: "looks good"
        case .dull: "dull frame"
        case .query: "matches search"
        case .loudness: "loud"
        case .onset: "sudden sounds"
        case .laughter: "laughter"
        case .cheering: "cheering"
        case .shouting: "shouting"
        case .speech: "voices"
        case .music: "music"
        case .wind: "wind noise"
        case .pan: "camera move"
        case .calm: "steady"
        case .shake: "shaky"
        case .dark: "dark"
        case .soft: "out of focus"
        case .handling: "start/stop"
        }
    }

    public var isAudio: Bool {
        switch self {
        case .loudness, .onset, .laughter, .cheering, .shouting, .speech, .music, .wind: true
        default: false
        }
    }
}

/// Signal weights: the one place to tune how signals combine. Negative weights are penalties.
public struct InterestWeights: Codable, Sendable, Hashable {
    public var values: [Signal: Double]

    public init(_ values: [Signal: Double]) { self.values = values }

    public subscript(_ s: Signal) -> Double { values[s] ?? 0 }

    public enum Preset: String, CaseIterable, Codable, Sendable {
        case blend, people, action, scenery
    }

    public static func preset(_ p: Preset) -> InterestWeights {
        var w: [Signal: Double] = [
            .faces: 0.7, .people: 0.3, .motion: 0.35, .appeal: 0.6, .dull: -0.5,
            .laughter: 1.0, .cheering: 0.9, .shouting: 0.6, .speech: 0.25, .music: 0.1,
            .loudness: 0.25, .onset: 0.2,
            .pan: 0.15, .calm: 0.2,
            .shake: -0.6, .dark: -1.0, .soft: -0.6, .handling: -0.8, .wind: -0.2,
        ]
        switch p {
        case .blend: break
        case .people:
            w[.faces] = 1.0; w[.people] = 0.45; w[.laughter] = 1.2; w[.speech] = 0.5; w[.appeal] = 0.4
        case .action:
            w[.motion] = 0.8; w[.pan] = 0.3; w[.onset] = 0.45; w[.loudness] = 0.45; w[.shake] = -0.3
            w[.calm] = 0.05
        case .scenery:
            w[.faces] = 0.25; w[.people] = 0.1; w[.appeal] = 1.0; w[.dull] = -0.7; w[.calm] = 0.45
            w[.pan] = 0.3; w[.speech] = 0; w[.loudness] = 0.05; w[.onset] = 0; w[.shake] = -0.9
        }
        return InterestWeights(w)
    }

    public static let `default` = preset(.blend)
}

/// Time-only signals on a fixed grid, each normalized to 0...1.
public struct TimeSignals: Codable, Sendable {
    /// Samples per second.
    public var rate: Double
    public var count: Int
    public var channels: [Signal: [Float]] = [:]

    public init(rate: Double, duration: Double) {
        self.rate = rate
        count = max(Int((duration * rate).rounded(.up)), 1)
    }

    public func time(_ i: Int) -> Double { (Double(i) + 0.5) / rate }
    public func index(_ t: Double) -> Int { min(max(Int(t * rate), 0), count - 1) }

    public subscript(_ s: Signal) -> [Float] {
        get { channels[s] ?? [Float](repeating: 0, count: count) }
        set { channels[s] = newValue }
    }

    /// Weighted contributions of each signal at every sample.
    public func contributions(_ w: InterestWeights) -> [Signal: [Float]] {
        var out: [Signal: [Float]] = [:]
        for (s, v) in channels where w[s] != 0 { out[s] = v.map { $0 * Float(w[s]) } }
        return out
    }

    /// Fused interest: the weighted sum, smoothed over `sigma` seconds.
    public func fused(_ w: InterestWeights, sigma: Double = 0.5) -> [Float] {
        var sum = [Float](repeating: 0, count: count)
        for (s, v) in channels where w[s] != 0 {
            let k = Float(w[s])
            for i in 0..<min(v.count, count) { sum[i] += k * v[i] }
        }
        return gaussianSmooth(sum, sigma: sigma * rate)
    }

    /// A channel from irregular samples: each cell takes the nearest sample (or 0 with none
    /// within `reach` seconds).
    func resample(_ times: [Double], _ values: [Float], reach: Double = 1) -> [Float] {
        guard !times.isEmpty else { return [Float](repeating: 0, count: count) }
        var j = 0
        return (0..<count).map { i in
            let t = time(i)
            while j + 1 < times.count, abs(times[j + 1] - t) <= abs(times[j] - t) { j += 1 }
            return abs(times[j] - t) <= reach ? values[j] : 0
        }
    }
}

// MARK: - Small numeric helpers

func percentile(_ x: [Float], _ p: Double) -> Float {
    guard !x.isEmpty else { return 0 }
    let s = x.sorted()
    return s[min(max(Int(Double(s.count - 1) * p), 0), s.count - 1)]
}

@inline(__always) func clamp01(_ x: Float) -> Float { min(max(x, 0), 1) }

/// Running max over ±r samples (spreads short events so they register on the grid).
func dilate(_ x: [Float], radius r: Int) -> [Float] {
    guard r > 0 else { return x }
    return x.indices.map { i in x[max(0, i - r)...min(x.count - 1, i + r)].max() ?? 0 }
}

func gaussianSmooth(_ x: [Float], sigma: Double) -> [Float] {
    guard sigma > 0.5, x.count > 1 else { return x }
    let r = Int(ceil(sigma * 3))
    let kernel = (-r...r).map { Float(exp(-Double($0 * $0) / (2 * sigma * sigma))) }
    return x.indices.map { i in
        var s: Float = 0, w: Float = 0
        for (k, kv) in kernel.enumerated() {
            let j = min(max(i + k - r, 0), x.count - 1)
            s += x[j] * kv; w += kv
        }
        return s / w
    }
}
