import AVFoundation
import CoreVideo
import Foundation
import Vision

/// One sequential decode of a clip's local proxy (never the original) at 512 px wide, feeding
/// every picture signal. Flat footage has no gyro, so camera motion comes from the picture:
/// - `motionRate`: Vision's translational registration between samples gives the camera's
///   velocity (smoothed = a pan, the jitter around it = shake), the luma difference left after
///   undoing it is movement in the scene, and luma statistics give darkness and focus;
/// - `detectorRate`: Vision's face and human detectors;
/// - `semanticRate`: a centre square embedded by MobileCLIP (when the models are installed),
///   kept per second for appeal, search and telling near-duplicate shots apart.
struct PictureScan {
    var motionRate = 10.0
    var detectorRate = 2.0
    var semanticRate = 1.0
    var width = 512
    var encoder: CLIPEncoder?

    struct Sample: Codable, Sendable {
        var time: Double
        /// Camera velocity in frame widths per second (display orientation), x and y.
        var vx: Float
        var vy: Float
        /// Mean |Δluma| (0...1) between this sample and the previous after undoing the camera move.
        var change: Float
        /// Mean luma (0...1, as encoded: log footage sits high) and mean |gradient| (focus/texture).
        var mean: Float
        var detail: Float
    }

    struct Faces: Codable, Sendable {
        var time: Double
        /// Face heights as a fraction of the frame height, largest first.
        var faces: [Float]
        var people: Int
    }

    struct Result: Codable, Sendable {
        var samples: [Sample] = []
        var faces: [Faces] = []
        var embeddingTimes: [Double] = []
        /// Unit MobileCLIP vectors as little-endian Float32, `CLIPEncoder.dimension` per entry of
        /// `embeddingTimes` (Data, so the cache stays small and quick to parse).
        var embeddingData = Data()
        var seconds = 0.0

        var embeddings: [Float] {
            embeddingData.withUnsafeBytes { Array($0.bindMemory(to: Float.self)) }
        }
    }

    func run(proxy: URL, rotation: Int) async throws -> Result {
        let asset = AVURLAsset(url: proxy)
        guard let track = try await asset.loadTracks(withMediaType: .video).first else {
            throw DailiesError("no video track in \(proxy.lastPathComponent)")
        }
        let size = try await track.load(.naturalSize)
        let start = try await track.load(.timeRange).start.seconds
        let h = Int((Double(width) * Double(size.height) / Double(size.width) / 2).rounded()) * 2
        return try await withCheckedThrowingContinuation { cont in
            DispatchQueue.global(qos: .utility).async {
                do { cont.resume(returning: try scan(asset: asset, track: track, height: h, start: start, rotation: rotation)) }
                catch { cont.resume(throwing: error) }
            }
        }
    }

    private func scan(asset: AVAsset, track: AVAssetTrack, height H: Int, start: Double, rotation: Int) throws -> Result {
        let t0 = Date()
        let reader = try AVAssetReader(asset: asset)
        let out = AVAssetReaderTrackOutput(track: track, outputSettings: [
            kCVPixelBufferPixelFormatTypeKey as String: kCVPixelFormatType_32BGRA,
            kCVPixelBufferWidthKey as String: width,
            kCVPixelBufferHeightKey as String: H,
            kCVPixelBufferIOSurfacePropertiesKey as String: [:] as [String: Any],
        ])
        reader.add(out)
        guard reader.startReading() else { throw reader.error ?? DailiesError("couldn't read \(asset)") }
        defer { reader.cancelReading() }

        let orientation: CGImagePropertyOrientation = switch (rotation % 360 + 360) % 360 {
        case 90: .right
        case 180: .down
        case 270: .left
        default: .up
        }
        // Display axes: a quarter-turned clip's buffer x is the display's y.
        let swapAxes = orientation == .right || orientation == .left
        let displayWidth = Float(swapAxes ? H : width)

        var result = Result()
        var prev: (pb: CVPixelBuffer, luma: [Float], time: Double)?
        var nextMotion = 0.0, nextDetect = 0.0, nextSemantic = 0.0
        var pending: [(Double, CVPixelBuffer)] = []
        func flush() {
            guard let encoder, !pending.isEmpty else { pending = []; return }
            if let v = try? encoder.embed(images: pending.map(\.1)) {
                for (k, e) in v.enumerated() { result.embeddingTimes.append(pending[k].0); e.withUnsafeBufferPointer { result.embeddingData.append($0) } }
            }
            pending = []
        }

        while let sb = out.copyNextSampleBuffer() {
            guard let pb = CMSampleBufferGetImageBuffer(sb) else { continue }
            let t = CMSampleBufferGetPresentationTimeStamp(sb).seconds - start
            if t >= nextMotion {
                let (luma, mean, detail) = Self.luma(pb, width: width, height: H)
                var vx: Float = 0, vy: Float = 0, change: Float = 0
                if let p = prev {
                    let dt = Float(max(t - p.time, 1e-3))
                    var (tx, ty) = Self.translation(from: p.pb, to: pb)
                    change = Self.change(p.luma, luma, width: width, height: H, tx: tx, ty: ty)
                    if swapAxes { swap(&tx, &ty) }
                    vx = tx / displayWidth / dt
                    vy = ty / displayWidth / dt
                }
                result.samples.append(Sample(time: t, vx: vx, vy: vy, change: change, mean: mean, detail: detail))
                prev = (pb, luma, t)
                nextMotion = max(nextMotion + 1 / motionRate, t + 0.5 / motionRate)
            }
            if detectorRate > 0, t >= nextDetect {
                result.faces.append(Self.detect(pb, orientation: orientation, time: t))
                nextDetect = max(nextDetect + 1 / detectorRate, t + 0.5 / detectorRate)
            }
            if encoder != nil, t >= nextSemantic {
                if let crop = Self.square(pb, size: CLIPEncoder.imageSize, quarterTurns: Self.quarterTurns(orientation)),
                   let input = CLIPEncoder.pixelBuffer(rgba: crop, size: CLIPEncoder.imageSize, autoLevel: true) {
                    pending.append((t, input))
                    if pending.count == 16 { flush() }
                }
                nextSemantic = max(nextSemantic + 1 / semanticRate, t + 0.5 / semanticRate)
            }
        }
        flush()
        if reader.status == .failed { throw reader.error ?? DailiesError("decode failed") }
        result.seconds = Date().timeIntervalSince(t0)
        return result
    }

    // MARK: Pixels

    /// Luma at a quarter of the buffer's size (box filtered), its mean, and the mean absolute
    /// gradient of the full-size luma over the central 80% (texture: drops when focus or motion
    /// blur softens the frame).
    static func luma(_ pb: CVPixelBuffer, width W: Int, height H: Int) -> ([Float], Float, Float) {
        CVPixelBufferLockBaseAddress(pb, .readOnly)
        defer { CVPixelBufferUnlockBaseAddress(pb, .readOnly) }
        let base = CVPixelBufferGetBaseAddress(pb)!.assumingMemoryBound(to: UInt8.self)
        let stride = CVPixelBufferGetBytesPerRow(pb)
        func y(_ x: Int, _ yy: Int) -> Int {
            let p = yy * stride + x * 4
            return 19 * Int(base[p]) + 183 * Int(base[p + 1]) + 54 * Int(base[p + 2])  // BGRA, ×256
        }
        let w = W / 4, h = H / 4
        var small = [Float](repeating: 0, count: w * h)
        var sum = 0.0
        for j in 0..<h {
            for i in 0..<w {
                var s = 0
                for dy in 0..<4 { for dx in 0..<4 { s += y(i * 4 + dx, j * 4 + dy) } }
                let v = Float(s) / (16 * 256 * 255)
                small[j * w + i] = v
                sum += Double(v)
            }
        }
        var grad = 0.0, n = 0
        for yy in Swift.stride(from: H / 10, to: H * 9 / 10 - 1, by: 2) {
            for x in Swift.stride(from: W / 10, to: W * 9 / 10 - 1, by: 2) {
                let c = y(x, yy)
                grad += Double(abs(c - y(x + 1, yy)) + abs(c - y(x, yy + 1)))
                n += 1
            }
        }
        return (small, Float(sum / Double(w * h)), Float(grad / Double(max(n, 1)) / (256 * 255)))
    }

    /// Camera translation between two frames in buffer pixels (Vision's registration).
    static func translation(from a: CVPixelBuffer, to b: CVPixelBuffer) -> (Float, Float) {
        let req = VNTranslationalImageRegistrationRequest(targetedCVPixelBuffer: b, options: [:])
        do { try VNImageRequestHandler(cvPixelBuffer: a, options: [:]).perform([req]) } catch { return (0, 0) }
        guard let o = req.results?.first as? VNImageTranslationAlignmentObservation else { return (0, 0) }
        return (Float(o.alignmentTransform.tx), Float(o.alignmentTransform.ty))
    }

    /// Mean |Δluma| over the overlap once the camera's move is undone (both signs tried, since
    /// Vision's convention is easy to get backwards and the right one is the smaller difference).
    static func change(_ a: [Float], _ b: [Float], width W: Int, height H: Int, tx: Float, ty: Float) -> Float {
        let w = W / 4, h = H / 4
        func diff(_ sx: Int, _ sy: Int) -> Float {
            var s: Float = 0, n = 0
            for j in max(0, -sy)..<min(h, h - sy) {
                for i in max(0, -sx)..<min(w, w - sx) {
                    s += abs(a[(j + sy) * w + i + sx] - b[j * w + i]); n += 1
                }
            }
            return n > w * h / 4 ? s / Float(n) : 0
        }
        let sx = Int((tx / 4).rounded()), sy = Int((ty / 4).rounded())
        return min(diff(sx, sy), diff(-sx, -sy), diff(sx, -sy), diff(-sx, sy))
    }

    static func detect(_ pb: CVPixelBuffer, orientation: CGImagePropertyOrientation, time: Double) -> Faces {
        let faces = VNDetectFaceRectanglesRequest()
        let people = VNDetectHumanRectanglesRequest()
        people.upperBodyOnly = false
        do { try VNImageRequestHandler(cvPixelBuffer: pb, orientation: orientation, options: [:]).perform([faces, people]) }
        catch { return Faces(time: time, faces: [], people: 0) }
        let f = (faces.results ?? []).filter { $0.confidence > 0.5 }.map { Float($0.boundingBox.height) }.sorted(by: >)
        let p = (people.results ?? []).filter { $0.confidence > 0.5 }.count
        return Faces(time: time, faces: f, people: p)
    }

    static func quarterTurns(_ o: CGImagePropertyOrientation) -> Int {
        switch o { case .right: 1; case .down: 2; case .left: 3; default: 0 }
    }

    /// The centre square as tightly packed RGBA8 at `size`², turned clockwise `quarterTurns`
    /// times into display orientation.
    static func square(_ pb: CVPixelBuffer, size N: Int, quarterTurns: Int) -> [UInt8]? {
        CVPixelBufferLockBaseAddress(pb, .readOnly)
        defer { CVPixelBufferUnlockBaseAddress(pb, .readOnly) }
        guard let raw = CVPixelBufferGetBaseAddress(pb) else { return nil }
        let base = raw.assumingMemoryBound(to: UInt8.self)
        let W = CVPixelBufferGetWidth(pb), H = CVPixelBufferGetHeight(pb), stride = CVPixelBufferGetBytesPerRow(pb)
        let side = min(W, H), x0 = (W - side) / 2, y0 = (H - side) / 2
        var out = [UInt8](repeating: 0, count: N * N * 4)
        for y in 0..<N {
            for x in 0..<N {
                // Destination (x, y) in display orientation -> source square coordinates.
                var u = x, v = y
                for _ in 0..<(quarterTurns % 4) { (u, v) = (v, N - 1 - u) }
                let sx = x0 + u * side / N, sy = y0 + v * side / N
                let s = sy * stride + sx * 4, d = (y * N + x) * 4
                out[d] = base[s + 2]; out[d + 1] = base[s + 1]; out[d + 2] = base[s]; out[d + 3] = 255
            }
        }
        return out
    }
}
