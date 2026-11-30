import Accelerate
import CoreML
import CoreVideo
import Foundation

// Ported from tools/reframe (ReframeKit/Semantic/SemanticIndex.swift). The models are shared with
// Reframe: ~/Library/Application Support/Reframe/models, installed by `reframe-cli models install`
// or Reframe's Settings › Search (see tools/reframe/SEMANTIC.md).

/// MobileCLIP-S2's image and text encoders (Core ML, Neural Engine), with the CLIP tokenizer.
public final class CLIPEncoder: @unchecked Sendable {
    public static let modelName = "mobileclip_s2"
    public static let imageSize = 256
    public static let dimension = 512

    public static var modelsDirectory: URL {
        FileManager.default.urls(for: .applicationSupportDirectory, in: .userDomainMask)[0]
            .appendingPathComponent("Reframe/models", isDirectory: true)
    }

    public enum Failure: Error, CustomStringConvertible {
        case missing(URL)
        public var description: String {
            switch self {
            case .missing(let u): return "The search models aren't installed (missing \(u.lastPathComponent)). Install them with `reframe-cli models install` (tools/reframe)."
            }
        }
    }

    private let image: MLModel
    private let text: MLModel
    public let tokenizer: CLIPTokenizer
    private var textCache: [String: [Float]] = [:]
    private let lock = NSLock()

    nonisolated(unsafe) private static var sharedEncoder: CLIPEncoder?
    private static let sharedLock = NSLock()

    /// Loaded once per process (compiling the packages the first time, cached next to them).
    /// `reload` drops a loaded encoder first (after the models were reinstalled).
    public static func shared(reload: Bool = false) throws -> CLIPEncoder {
        try sharedLock.withLock {
            if !reload, let e = sharedEncoder { return e }
            let e = try CLIPEncoder()
            sharedEncoder = e
            return e
        }
    }

    /// Forget the loaded encoder (its models are about to be deleted).
    public static func unload() { sharedLock.withLock { sharedEncoder = nil } }

    public init(directory: URL = CLIPEncoder.modelsDirectory) throws {
        let config = MLModelConfiguration()
        config.computeUnits = .all
        image = try MLModel(contentsOf: try CLIPEncoder.compiled("\(CLIPEncoder.modelName)_image", in: directory), configuration: config)
        text = try MLModel(contentsOf: try CLIPEncoder.compiled("\(CLIPEncoder.modelName)_text", in: directory), configuration: config)
        let vocab = directory.appendingPathComponent("clip-vocab.json"), merges = directory.appendingPathComponent("clip-merges.txt")
        for u in [vocab, merges] where !FileManager.default.fileExists(atPath: u.path) { throw Failure.missing(u) }
        tokenizer = try CLIPTokenizer(vocab: vocab, merges: merges)
    }

    /// `compiled/<name>.mlmodelc`, compiled from the downloaded `<name>.mlpackage` on first use
    /// (no Xcode needed). Only the compiled model is kept: the package would double the space.
    static func compiled(_ name: String, in dir: URL) throws -> URL {
        let out = dir.appendingPathComponent("compiled/\(name).mlmodelc")
        let pkg = dir.appendingPathComponent("\(name).mlpackage")
        if FileManager.default.fileExists(atPath: out.path) {
            try? FileManager.default.removeItem(at: pkg)
            return out
        }
        guard FileManager.default.fileExists(atPath: pkg.path) else { throw Failure.missing(pkg) }
        let tmp = try MLModel.compileModel(at: pkg)
        try FileManager.default.createDirectory(at: out.deletingLastPathComponent(), withIntermediateDirectories: true)
        try? FileManager.default.removeItem(at: out)
        try FileManager.default.moveItem(at: tmp, to: out)
        try? FileManager.default.removeItem(at: pkg)
        return out
    }

    /// Unit-length text embedding.
    public func embed(text query: String) throws -> [Float] {
        if let v = lock.withLock({ textCache[query] }) { return v }
        let ids = tokenizer.encode(query)
        let arr = try MLMultiArray(shape: [1, 77], dataType: .int32)
        for (i, id) in ids.enumerated() { arr[i] = NSNumber(value: id) }
        let out = try text.prediction(from: MLDictionaryFeatureProvider(dictionary: ["text": arr]))
        let v = CLIPEncoder.normalized(out.featureValue(for: "final_emb_1")!.multiArrayValue!)
        lock.withLock { textCache[query] = v }
        return v
    }

    /// Unit-length image embeddings for 256×256 BGRA buffers, one batch on the Neural Engine.
    public func embed(images: [CVPixelBuffer]) throws -> [[Float]] {
        let batch = MLArrayBatchProvider(array: try images.map {
            try MLDictionaryFeatureProvider(dictionary: ["image": MLFeatureValue(pixelBuffer: $0)])
        })
        let out = try image.predictions(fromBatch: batch)
        return (0..<out.count).map { CLIPEncoder.normalized(out.features(at: $0).featureValue(for: "final_emb_1")!.multiArrayValue!) }
    }

    static func normalized(_ a: MLMultiArray) -> [Float] {
        let n = a.count
        var v = [Float](repeating: 0, count: n)
        for i in 0..<n { v[i] = a[i].floatValue }
        let len = max(sqrt(v.reduce(0) { $0 + $1 * $1 }), 1e-8)
        return v.map { $0 / len }
    }

    /// A 256×256 BGRA buffer from tightly packed RGBA8, auto-levelled: the proxy is often I-Log
    /// (flat and grey), which CLIP never saw in training, so stretch luma's 1st–99th percentile
    /// to full range and restore some saturation.
    static func pixelBuffer(rgba: [UInt8], size: Int, autoLevel: Bool) -> CVPixelBuffer? {
        var pb: CVPixelBuffer?
        let attrs = [kCVPixelBufferIOSurfacePropertiesKey: [:]] as CFDictionary
        guard CVPixelBufferCreate(nil, size, size, kCVPixelFormatType_32BGRA, attrs, &pb) == kCVReturnSuccess, let pb else { return nil }
        var lo: Float = 0, hi: Float = 255, sat: Float = 1
        if autoLevel {
            var hist = [Int](repeating: 0, count: 256)
            for p in Swift.stride(from: 0, to: rgba.count, by: 16) {
                hist[(54 * Int(rgba[p]) + 183 * Int(rgba[p + 1]) + 19 * Int(rgba[p + 2])) >> 8] += 1
            }
            let total = hist.reduce(0, +)
            var acc = 0
            for (i, h) in hist.enumerated() {
                acc += h
                if acc < total / 100 { lo = Float(i) }
                if acc < total * 99 / 100 { hi = Float(i + 1) }
            }
            if hi - lo < 32 { lo = 0; hi = 255 }  // a dark or uniform view: leave it
            sat = 1.25
        }
        let scale = 255 / max(hi - lo, 1)
        CVPixelBufferLockBaseAddress(pb, [])
        let base = CVPixelBufferGetBaseAddress(pb)!.assumingMemoryBound(to: UInt8.self)
        let stride = CVPixelBufferGetBytesPerRow(pb)
        for y in 0..<size {
            for x in 0..<size {
                let s = (y * size + x) * 4, d = y * stride + x * 4
                var r = (Float(rgba[s]) - lo) * scale, g = (Float(rgba[s + 1]) - lo) * scale, b = (Float(rgba[s + 2]) - lo) * scale
                if sat != 1 {
                    let l = 0.2126 * r + 0.7152 * g + 0.0722 * b
                    r = l + (r - l) * sat; g = l + (g - l) * sat; b = l + (b - l) * sat
                }
                base[d] = UInt8(min(max(b, 0), 255)); base[d + 1] = UInt8(min(max(g, 0), 255))
                base[d + 2] = UInt8(min(max(r, 0), 255)); base[d + 3] = 255
            }
        }
        CVPixelBufferUnlockBaseAddress(pb, [])
        return pb
    }
}

