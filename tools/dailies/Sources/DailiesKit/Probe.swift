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
                     timecode: try await Timecode.read(asset) ?? Timecode.readMP4(url.path))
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

    /// The timecode track of an MP4 straight from its boxes. AVFoundation doesn't expose the
    /// `tmcd` track in DJI's MP4s, but Resolve won't link a proxy without the original's timecode.
    /// Reads box headers, the `moov` and 4 bytes of sample data: cheap on the Drive mount.
    public static func readMP4(_ path: String) -> Timecode? {
        guard let fh = FileHandle(forReadingAtPath: path) else { return nil }
        defer { try? fh.close() }
        let fileSize = (try? fh.seekToEnd()) ?? 0
        func read(_ off: UInt64, _ n: Int) -> Data? {
            guard (try? fh.seek(toOffset: off)) != nil, let d = try? fh.read(upToCount: n), d.count == n else { return nil }
            return d
        }
        // Top level: find moov.
        var off: UInt64 = 0
        var moov: Data?
        while off + 8 <= fileSize, let h = read(off, 16) {
            var size = UInt64(h.be32(0))
            let type = h.fourCC(4)
            if size == 1 { size = h.be64(8) } else if size == 0 { size = fileSize - off }
            guard size >= 8 else { return nil }
            if type == "moov" { moov = read(off, Int(size)); break }
            off += size
        }
        guard let moov else { return nil }
        for trak in moov.children(in: 8..<moov.count, named: "trak") {
            guard let mdia = moov.children(in: trak, named: "mdia").first,
                  let hdlr = moov.children(in: mdia, named: "hdlr").first,
                  moov.fourCC(hdlr.lowerBound + 8) == "tmcd",
                  let minf = moov.children(in: mdia, named: "minf").first,
                  let stbl = moov.children(in: minf, named: "stbl").first,
                  let stsd = moov.children(in: stbl, named: "stsd").first else { continue }
            // stsd: version/flags(4) count(4), then the entry: size(4) 'tmcd'(4) reserved(6)
            // dataRefIndex(2) reserved(4) flags(4) timescale(4) frameDuration(4) frames(1).
            let e = stsd.lowerBound + 8
            guard moov.fourCC(e + 4) == "tmcd" else { continue }
            let flags = moov.be32(e + 20), timescale = moov.be32(e + 24), frameDuration = moov.be32(e + 28)
            let quanta = UInt32(moov[e + 32])
            var chunk: UInt64?
            if let stco = moov.children(in: stbl, named: "stco").first { chunk = UInt64(moov.be32(stco.lowerBound + 8)) }
            if let co64 = moov.children(in: stbl, named: "co64").first { chunk = moov.be64(co64.lowerBound + 8) }
            guard let chunk, let sample = read(chunk, 4) else { continue }
            var fd: CMTimeCodeFormatDescription?
            CMTimeCodeFormatDescriptionCreate(allocator: nil, timeCodeFormatType: kCMTimeCodeFormatType_TimeCode32,
                                              frameDuration: CMTime(value: CMTimeValue(frameDuration), timescale: CMTimeScale(timescale)),
                                              frameQuanta: quanta, flags: flags, extensions: nil, formatDescriptionOut: &fd)
            guard let fd else { continue }
            return Timecode(format: fd, frameNumber: Int32(bitPattern: sample.be32(0)))
        }
        return nil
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

extension Data {
    func be32(_ i: Int) -> UInt32 { self[i..<i + 4].reduce(0) { $0 << 8 | UInt32($1) } }
    func be64(_ i: Int) -> UInt64 { self[i..<i + 8].reduce(0) { $0 << 8 | UInt64($1) } }
    func fourCC(_ i: Int) -> String { String(decoding: self[i..<i + 4], as: UTF8.self) }

    /// Payload ranges of the child boxes called `type` inside `range` (a container's payload).
    func children(in range: Range<Int>, named type: String) -> [Range<Int>] {
        var out: [Range<Int>] = []
        var i = range.lowerBound
        while i + 8 <= range.upperBound {
            let size = Int(be32(i))
            guard size >= 8, i + size <= range.upperBound else { break }
            if fourCC(i + 4) == type { out.append((i + 8)..<(i + size)) }
            i += size
        }
        return out
    }
}
