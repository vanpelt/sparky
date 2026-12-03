import CoreImage
import Metal
import Foundation
import simd

/// A preview grade for log footage: decode the camera's log curve, convert its gamut to Rec.709,
/// tone-map (highlights roll off instead of clipping, as with the Dailies project's DaVinci tone
/// mapping) and encode for an sRGB display. Baked into a 3D LUT that maps the decoded pixel
/// values as they are (no colour management) to display values. An approximation of Resolve's
/// look for choosing shots, not a match of it.
public enum LogCurve: String, Sendable, CaseIterable {
    case appleLog, dLog

    /// From `Clip.log` ("Apple Log", "D-Log", …).
    public init?(_ log: String?) {
        guard let l = log?.lowercased() else { return nil }
        if l.contains("apple") { self = .appleLog } else if l.contains("d-log") || l.contains("dlog") { self = .dLog } else { return nil }
    }

    /// Normalized code value → scene-linear.
    public func linear(_ p: Float) -> Float {
        switch self {
        case .appleLog:
            // Apple Log Profile (2023): β·log2(R + γ) + δ above Rt, c·(R − R0)² below.
            let r0: Float = -0.05641088, c: Float = 47.28711236
            let beta: Float = 0.08550479, gamma: Float = 0.00964052, delta: Float = 0.69336945
            let pt: Float = c * (0.01 - r0) * (0.01 - r0)
            return p >= pt ? exp2((p - delta) / beta) - gamma : (p > 0 ? sqrt(p / c) + r0 : r0)
        case .dLog:
            // DJI D-Log white paper.
            return p <= 0.14 ? (p - 0.0929) / 6.025 : (pow(10, 3.89616 * p - 2.27752) - 0.0108) / 0.9892
        }
    }

    /// Camera gamut → linear Rec.709.
    public var toRec709: simd_float3x3 {
        switch self {
        case .appleLog: Gamut.rec2020.to(.rec709)
        case .dLog: Gamut.dGamut.to(.rec709)
        }
    }
}

struct Gamut {
    var r: SIMD2<Float>, g: SIMD2<Float>, b: SIMD2<Float>
    static let white = SIMD2<Float>(0.3127, 0.3290)  // D65

    static let rec709 = Gamut(r: [0.64, 0.33], g: [0.30, 0.60], b: [0.15, 0.06])
    static let rec2020 = Gamut(r: [0.708, 0.292], g: [0.170, 0.797], b: [0.131, 0.046])
    static let dGamut = Gamut(r: [0.71, 0.31], g: [0.21, 0.88], b: [0.09, -0.08])

    var toXYZ: simd_float3x3 {
        func xyz(_ p: SIMD2<Float>) -> SIMD3<Float> { [p.x / p.y, 1, (1 - p.x - p.y) / p.y] }
        let m = simd_float3x3(columns: (xyz(r), xyz(g), xyz(b)))
        let s = m.inverse * xyz(Gamut.white)
        return simd_float3x3(columns: (m.columns.0 * s.x, m.columns.1 * s.y, m.columns.2 * s.z))
    }

    func to(_ other: Gamut) -> simd_float3x3 { other.toXYZ.inverse * toXYZ }
}

public enum Grade {
    public static let cubeSize = 33

    /// Scene-linear Rec.709 → display (sRGB-encoded) with a filmic shoulder.
    static func display(_ rgb: SIMD3<Float>, exposure: Float) -> SIMD3<Float> {
        var c = rgb * exposure
        // Out-of-gamut colours: pull toward their luminance until no channel is negative.
        let l = simd_dot(c, SIMD3<Float>(0.2126, 0.7152, 0.0722))
        let lo = c.min()
        if lo < 0 { c = l > 0 ? l + (c - l) * (l / (l - lo)) : .zero }
        // Narkowicz's ACES fit (per channel, so bright colours run to white as film does).
        func tone(_ x: Float) -> Float {
            let x = x * 0.6
            return min(max((x * (2.51 * x + 0.03)) / (x * (2.43 * x + 0.59) + 0.14), 0), 1)
        }
        func srgb(_ x: Float) -> Float { x <= 0.0031308 ? 12.92 * x : 1.055 * pow(x, 1 / 2.4) - 0.055 }
        return SIMD3(srgb(tone(c.x)), srgb(tone(c.y)), srgb(tone(c.z)))
    }

    /// RGBA Float32 cube data for `CIColorCube` (red fastest).
    public static func cube(_ curve: LogCurve, size n: Int = cubeSize, exposure: Float = 1) -> Data {
        let m = curve.toRec709
        var out = [Float](repeating: 1, count: n * n * n * 4)
        let lin = (0..<n).map { curve.linear(Float($0) / Float(n - 1)) }
        for b in 0..<n {
            for g in 0..<n {
                for r in 0..<n {
                    let d = display(m * SIMD3(lin[r], lin[g], lin[b]), exposure: exposure)
                    let i = ((b * n + g) * n + r) * 4
                    out[i] = d.x; out[i + 1] = d.y; out[i + 2] = d.z
                }
            }
        }
        return out.withUnsafeBufferPointer { Data(buffer: $0) }
    }

    private static let lock = NSLock()
    nonisolated(unsafe) private static var cubes: [LogCurve: Data] = [:]

    /// The preview grade applied to an image of raw decoded pixel values; untouched when the
    /// footage isn't log.
    public static func apply(_ image: CIImage, log: String?) -> CIImage {
        guard let curve = LogCurve(log) else { return image }
        let data = lock.withLock {
            if let d = cubes[curve] { return d }
            let d = cube(curve)
            cubes[curve] = d
            return d
        }
        let f = CIFilter(name: "CIColorCube")!
        f.setValue(cubeSize, forKey: "inputCubeDimension")
        f.setValue(data, forKey: "inputCubeData")
        f.setValue(image, forKey: kCIInputImageKey)
        return f.outputImage ?? image
    }

    /// A Core Image context that leaves pixel values alone: the cube does all the colour work.
    public static func makeContext(device: MTLDevice? = nil) -> CIContext {
        let opts: [CIContextOption: Any] = [.workingColorSpace: NSNull(), .outputColorSpace: NSNull(), .cacheIntermediates: false]
        if let device { return CIContext(mtlDevice: device, options: opts) }
        return CIContext(options: opts)
    }

    /// `CGImagePropertyOrientation` that turns a clip's stored frames upright.
    public static func orientation(rotation: Int) -> CGImagePropertyOrientation {
        switch (rotation % 360 + 360) % 360 {
        case 90: .right
        case 180: .down
        case 270: .left
        default: .up
        }
    }
}
