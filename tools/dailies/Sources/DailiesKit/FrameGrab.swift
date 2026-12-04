import AVFoundation
import CoreImage
import Foundation

/// Single frames from a local proxy, graded for display: thumbnails and stills.
public enum FrameGrab {
    /// The frame at `t` seconds as raw decoded pixel values (no colour management), scaled to
    /// `width` (stored orientation).
    public static func raw(_ url: URL, at t: Double, width: Int = 480) async throws -> CIImage {
        let asset = AVURLAsset(url: url)
        guard let track = try await asset.loadTracks(withMediaType: .video).first else {
            throw DailiesError("no video in \(url.lastPathComponent)")
        }
        let (size, range) = try await track.load(.naturalSize, .timeRange)
        let h = max(2, Int((Double(width) * size.height / size.width / 2).rounded()) * 2)
        let start = CMTime(seconds: max(0, min(t, range.duration.seconds - 0.05)), preferredTimescale: 600) + range.start
        let reader = try AVAssetReader(asset: asset)
        reader.timeRange = CMTimeRange(start: start, duration: CMTime(seconds: 0.5, preferredTimescale: 600))
        let out = AVAssetReaderTrackOutput(track: track, outputSettings: [
            kCVPixelBufferPixelFormatTypeKey as String: kCVPixelFormatType_32BGRA,
            kCVPixelBufferWidthKey as String: width,
            kCVPixelBufferHeightKey as String: h,
            kCVPixelBufferIOSurfacePropertiesKey as String: [:] as [String: Any],
        ])
        out.alwaysCopiesSampleData = false
        reader.add(out)
        guard reader.startReading() else { throw reader.error ?? DailiesError("couldn't read \(url.lastPathComponent)") }
        defer { reader.cancelReading() }
        while let sb = out.copyNextSampleBuffer() {
            if let pb = CMSampleBufferGetImageBuffer(sb) {
                return CIImage(cvPixelBuffer: pb, options: [.colorSpace: NSNull()])
            }
        }
        throw reader.error ?? DailiesError("no frame at \(t) s in \(url.lastPathComponent)")
    }

    private static let context = Grade.makeContext()

    /// The frame at `t`, upright and graded, as an sRGB image.
    public static func graded(_ url: URL, at t: Double, log: String?, rotation: Int, width: Int = 480) async throws -> CGImage {
        let img = Grade.apply(try await raw(url, at: t, width: width), log: log).oriented(Grade.orientation(rotation: rotation))
        guard let cg = context.createCGImage(img, from: img.extent, format: .RGBA8, colorSpace: CGColorSpace(name: CGColorSpace.sRGB)) else {
            throw DailiesError("couldn't render a frame of \(url.lastPathComponent)")
        }
        return cg
    }

    public static func writeJPEG(_ image: CGImage, to url: URL) throws {
        let ci = CIImage(cgImage: image)
        try CIContext().writeJPEGRepresentation(of: ci, to: url, colorSpace: CGColorSpace(name: CGColorSpace.sRGB)!)
    }
}
