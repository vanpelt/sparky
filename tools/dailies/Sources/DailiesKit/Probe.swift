import AVFoundation
import CoreMedia

/// Reads a recording's facts through AVFoundation. On the Drive mount this touches only the
/// file's header/`moov` (a few MB), never the media.
public enum Probe {
    public struct Media {
        public var duration: Double
        public var frameRate: Double
        public var frames: Int
        public var width: Int
        public var height: Int
        public var rotation: Int
        public var codec: String
        public var log: String?
        public var audioTracks: Int
        public var creationDate: Date?
        /// Metadata as key → string, keys like "com.apple.quicktime.creationdate".
        public var metadata: [String: String]
        public var timecode: Timecode?
    }

    public static func media(_ url: URL) async throws -> Media {
        let asset = AVURLAsset(url: url)
        guard let v = try await asset.loadTracks(withMediaType: .video).first else {
            throw DailiesError("no video track in \(url.lastPathComponent)")
        }
        let range = try await v.load(.timeRange)
        let minFrame = try await v.load(.minFrameDuration)
        let nominal = Double(try await v.load(.nominalFrameRate))
        // nominalFrameRate is right for these cameras; minFrameDuration isn't for iPhone ProRes
        // (it reads 30.00 or 31.58 for 29.97 footage). Snap to the standard rate it is.
        let fps = standardRate(nominal > 0 ? nominal : (minFrame.isValid ? 1 / minFrame.seconds : 0))
        let size = try await v.load(.naturalSize)
        let t = try await v.load(.preferredTransform)
        let rotation = Int((atan2(Double(t.b), Double(t.a)) * 180 / .pi).rounded())
        let fd = try await v.load(.formatDescriptions).first
        var codec = "?"
        var log: String?
        if let fd {
            codec = fourCC(CMFormatDescriptionGetMediaSubType(fd))
            if let ext = CMFormatDescriptionGetExtensions(fd) as? [String: Any],
               let l = ext[kCMFormatDescriptionExtension_LogTransferFunction as String] as? String {
                log = l == (kCMFormatDescriptionLogTransferFunction_AppleLog as String) ? "Apple Log" : l
            }
        }
        var md: [String: String] = [:]
        for item in try await asset.load(.metadata) {
            guard let key = item.identifier?.rawValue ?? (item.key as? String) else { continue }
            if let s = try? await item.load(.stringValue) { md[key.replacingOccurrences(of: "mdta/", with: "")] = s }
        }
        let audio = try await asset.loadTracks(withMediaType: .audio).count
        let created = try await asset.load(.creationDate)?.load(.dateValue)
        let duration = range.duration.seconds
        return Media(duration: duration, frameRate: fps, frames: Int((duration * fps).rounded()),
                     width: Int(size.width), height: Int(size.height), rotation: rotation, codec: codec, log: log,
                     audioTracks: audio, creationDate: created, metadata: md,
                     timecode: try await Timecode.read(asset))
    }

    static func standardRate(_ r: Double) -> Double {
        let rates = [23.976, 24, 25, 29.97, 30, 47.952, 48, 50, 59.94, 60, 100, 119.88, 120, 239.76, 240]
        let exact: [Double: Double] = [23.976: 24000 / 1001, 29.97: 30000 / 1001, 47.952: 48000 / 1001,
                                       59.94: 60000 / 1001, 119.88: 120000 / 1001, 239.76: 240000 / 1001]
        guard let best = rates.min(by: { abs($0 - r) < abs($1 - r) }), abs(best - r) / best < 0.004 else { return r }
        return exact[best] ?? best
    }

    static func fourCC(_ c: FourCharCode) -> String {
        String(bytes: [24, 16, 8, 0].map { UInt8((c >> $0) & 0xff) }, encoding: .ascii) ?? "?"
    }
}

/// A QuickTime timecode track's first sample: its format plus the frame number it starts at.
public struct Timecode: @unchecked Sendable {
    public let format: CMTimeCodeFormatDescription
    public let frameNumber: Int32

    public static func read(_ asset: AVAsset) async throws -> Timecode? {
        guard let track = try await asset.loadTracks(withMediaType: .timecode).first else { return nil }
        let reader = try AVAssetReader(asset: asset)
        let out = AVAssetReaderTrackOutput(track: track, outputSettings: nil)
        reader.add(out)
        guard reader.startReading(), let sb = out.copyNextSampleBuffer(),
              let bb = CMSampleBufferGetDataBuffer(sb), let fd = CMSampleBufferGetFormatDescription(sb),
              CMFormatDescriptionGetMediaSubType(fd) == kCMTimeCodeFormatType_TimeCode32 else { return nil }
        reader.cancelReading()
        var be: Int32 = 0
        CMBlockBufferCopyDataBytes(bb, atOffset: 0, dataLength: 4, destination: &be)
        return Timecode(format: fd, frameNumber: Int32(bigEndian: be))
    }

    /// "HH:MM:SS:FF", or with ";" before the frames when drop-frame.
    public var string: String {
        let quanta = Int(CMTimeCodeFormatDescriptionGetFrameQuanta(format))
        let drop = CMTimeCodeFormatDescriptionGetTimeCodeFlags(format) & kCMTimeCodeFlag_DropFrame != 0
        var n = Int(frameNumber)
        if drop && quanta > 0 {
            // SMPTE drop-frame: skip `d` frame numbers at the start of each minute except every tenth.
            let d = quanta / 15  // 2 at 30, 4 at 60
            let perMin = quanta * 60 - d, per10 = perMin * 10 + d
            let tens = n / per10, rem = n % per10
            n += 9 * d * tens + (rem > d ? d * ((rem - d) / perMin) : 0)
        }
        let ff = n % quanta, s = n / quanta
        return String(format: "%02d:%02d:%02d%@%02d", s / 3600, s / 60 % 60, s % 60, drop ? ";" : ":", ff)
    }
}
