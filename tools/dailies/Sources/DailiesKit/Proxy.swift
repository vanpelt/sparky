import AVFoundation
import CoreMedia
import VideoToolbox

/// Proxies Resolve will link to the originals (`LinkProxyMedia` needs the same frame rate and
/// frame count). Both kinds stay in the camera's log encoding.
public enum Proxy {
    /// iPhone Apple Log ProRes → 1920×1080 HEVC Main10, still tagged Apple Log, rotation and the
    /// stereo audio track kept. Read from a local copy: decoding through the Drive mount is ~10×
    /// slower than downloading the file first (M0).
    public static func transcodeAppleLog(source: URL, to dst: URL, bitrate: Int = 15_000_000) async throws {
        let asset = AVURLAsset(url: source)
        guard let vTrack = try await asset.loadTracks(withMediaType: .video).first else { throw DailiesError("no video") }
        let aTrack = try await asset.loadTracks(withMediaType: .audio).first
        let fps = try await vTrack.load(.nominalFrameRate)
        let natural = try await vTrack.load(.naturalSize)
        let (w, h) = fit(natural, into: 1920)

        let reader = try AVAssetReader(asset: asset)
        let vOut = AVAssetReaderTrackOutput(track: vTrack, outputSettings: [
            kCVPixelBufferPixelFormatTypeKey as String: kCVPixelFormatType_420YpCbCr10BiPlanarVideoRange,
            kCVPixelBufferWidthKey as String: w, kCVPixelBufferHeightKey as String: h,
        ])
        vOut.alwaysCopiesSampleData = false
        reader.add(vOut)
        let aOut = aTrack.map { AVAssetReaderTrackOutput(track: $0, outputSettings: nil) }
        if let aOut { reader.add(aOut) }

        let tmp = partial(dst)
        let writer = try AVAssetWriter(outputURL: tmp, fileType: .mov)
        writer.metadata = try await asset.load(.metadata)
        let vIn = AVAssetWriterInput(mediaType: .video, outputSettings: [
            AVVideoCodecKey: AVVideoCodecType.hevc,
            AVVideoWidthKey: w, AVVideoHeightKey: h,
            AVVideoColorPropertiesKey: [
                AVVideoColorPrimariesKey: AVVideoColorPrimaries_ITU_R_2020,
                AVVideoLogTransferFunctionKey: AVVideoLogTransferFunction_AppleLog,
                AVVideoYCbCrMatrixKey: AVVideoYCbCrMatrix_ITU_R_2020,
            ],
            AVVideoCompressionPropertiesKey: [
                AVVideoAverageBitRateKey: bitrate,
                AVVideoProfileLevelKey: kVTProfileLevel_HEVC_Main10_AutoLevel as String,
                AVVideoExpectedSourceFrameRateKey: fps,
            ],
        ])
        vIn.expectsMediaDataInRealTime = false
        vIn.transform = try await vTrack.load(.preferredTransform)
        vIn.mediaTimeScale = try await vTrack.load(.naturalTimeScale)
        writer.add(vIn)
        var aIn: AVAssetWriterInput?
        if let aTrack {
            let i = AVAssetWriterInput(mediaType: .audio, outputSettings: nil,
                                       sourceFormatHint: try await aTrack.load(.formatDescriptions).first)
            writer.add(i)
            aIn = i
        }
        let tc = try await Timecode.read(asset)
        let tcIn = tc.map { addTimecodeInput(writer, video: vIn, $0) }

        guard reader.startReading() else { throw reader.error ?? DailiesError("reader failed") }
        guard writer.startWriting() else { throw writer.error ?? DailiesError("writer failed") }
        writer.startSession(atSourceTime: .zero)

        var jobs: [(AVAssetWriterInput, () -> CMSampleBuffer?)] = [(vIn, {
            guard let sb = vOut.copyNextSampleBuffer() else { return nil }
            if let pb = CMSampleBufferGetImageBuffer(sb) { tagAppleLog(pb) }
            return sb
        })]
        if let aIn, let aOut { jobs.append((aIn, { aOut.copyNextSampleBuffer() })) }
        if let tcIn, let tc {
            let total = try await vTrack.load(.timeRange).duration
            jobs.append(timecodeJob(tcIn, tc, duration: total))
        }
        try await finish(writer, reader: reader, jobs: jobs, tmp: tmp, dst: dst)
    }

    /// A camera proxy at half the original's frame rate (DJI LRF: 29.97 for 59.94 originals),
    /// re-timed to `frames` frames at `frameRate` by repeating frames, with the original's
    /// timecode. Cutting on repeated frames is fine; renders use the original.
    public static func retime(source: URL, to dst: URL, frameRate: Double, frames: Int,
                              timecode: Timecode?, bitrate: Int = 6_000_000) async throws {
        let asset = Proxy.asset(source)
        guard let vTrack = try await asset.loadTracks(withMediaType: .video).first else { throw DailiesError("no video") }
        let aTrack = try await asset.loadTracks(withMediaType: .audio).first
        let natural = try await vTrack.load(.naturalSize)

        let reader = try AVAssetReader(asset: asset)
        let vOut = AVAssetReaderTrackOutput(track: vTrack, outputSettings: [
            kCVPixelBufferPixelFormatTypeKey as String: kCVPixelFormatType_420YpCbCr8BiPlanarVideoRange,
        ])
        vOut.alwaysCopiesSampleData = false
        reader.add(vOut)
        let aOut = aTrack.map { AVAssetReaderTrackOutput(track: $0, outputSettings: nil) }
        if let aOut { reader.add(aOut) }

        let tmp = partial(dst)
        let step = frameDuration(frameRate)
        let writer = try AVAssetWriter(outputURL: tmp, fileType: .mov)
        // The default timescale (600) can't hold 1001/60000 s frames: times get rounded, Resolve
        // sees an uneven rate and refuses the proxy. Write in the frame rate's own timescale.
        writer.movieTimeScale = step.timescale
        let vIn = AVAssetWriterInput(mediaType: .video, outputSettings: [
            AVVideoCodecKey: AVVideoCodecType.hevc,
            AVVideoWidthKey: Int(natural.width), AVVideoHeightKey: Int(natural.height),
            AVVideoCompressionPropertiesKey: [
                AVVideoAverageBitRateKey: bitrate,
                AVVideoExpectedSourceFrameRateKey: frameRate,
            ],
        ])
        vIn.expectsMediaDataInRealTime = false
        vIn.transform = try await vTrack.load(.preferredTransform)
        vIn.mediaTimeScale = step.timescale
        writer.add(vIn)
        var aIn: AVAssetWriterInput?
        if let aTrack {
            let i = AVAssetWriterInput(mediaType: .audio, outputSettings: nil,
                                       sourceFormatHint: try await aTrack.load(.formatDescriptions).first)
            writer.add(i)
            aIn = i
        }
        let tcIn = timecode.map { addTimecodeInput(writer, video: vIn, $0) }

        guard reader.startReading() else { throw reader.error ?? DailiesError("reader failed") }
        guard writer.startWriting() else { throw writer.error ?? DailiesError("writer failed") }
        writer.startSession(atSourceTime: .zero)

        var i = 0
        var current: CMSampleBuffer?
        var upcoming = vOut.copyNextSampleBuffer()
        let origin = upcoming.map(CMSampleBufferGetPresentationTimeStamp) ?? .zero
        let half = CMTimeMultiplyByRatio(step, multiplier: 1, divisor: 2)
        var jobs: [(AVAssetWriterInput, () -> CMSampleBuffer?)] = [(vIn, {
            guard i < frames else { return nil }
            let t = CMTimeMultiply(step, multiplier: Int32(i))
            // Latest source frame that starts by this output frame's midpoint.
            while let u = upcoming, CMTimeSubtract(CMSampleBufferGetPresentationTimeStamp(u), origin) <= CMTimeAdd(t, half) {
                current = u
                upcoming = vOut.copyNextSampleBuffer()
            }
            guard let src = current ?? upcoming else { return nil }
            var timing = CMSampleTimingInfo(duration: step, presentationTimeStamp: t, decodeTimeStamp: .invalid)
            var out: CMSampleBuffer?
            CMSampleBufferCreateCopyWithNewTiming(allocator: nil, sampleBuffer: src, sampleTimingEntryCount: 1,
                                                  sampleTimingArray: &timing, sampleBufferOut: &out)
            i += 1
            return out
        })]
        if let aIn, let aOut { jobs.append((aIn, { aOut.copyNextSampleBuffer() })) }
        if let tcIn, let timecode {
            jobs.append(timecodeJob(tcIn, timecode, duration: CMTimeMultiply(step, multiplier: Int32(frames))))
        }
        try await finish(writer, reader: reader, jobs: jobs, tmp: tmp, dst: dst)
    }

    // MARK: - plumbing

    /// AVFoundation goes by the extension and refuses DJI's `.LRF` (an MP4); name the type instead.
    public static func asset(_ url: URL) -> AVURLAsset {
        let ext = url.pathExtension.lowercased()
        let known = ["mp4", "mov", "m4v", "mxf"].contains(ext)
        return AVURLAsset(url: url, options: known ? nil : [AVURLAssetOverrideMIMETypeKey: "video/mp4"])
    }

    static func fit(_ size: CGSize, into maxWidth: Int) -> (Int, Int) {
        let w = Int(size.width), h = Int(size.height)
        guard w > maxWidth else { return (w, h) }
        return (maxWidth, (h * maxWidth / w + 1) / 2 * 2)
    }

    static func partial(_ dst: URL) -> URL {
        try? FileManager.default.createDirectory(at: dst.deletingLastPathComponent(), withIntermediateDirectories: true)
        let tmp = dst.deletingPathExtension().appendingPathExtension("partial.mov")
        try? FileManager.default.removeItem(at: tmp)
        return tmp
    }

    /// Exact duration of one frame: 1001/60000 for 59.94, 1/30 for 30, …
    public static func frameDuration(_ fps: Double) -> CMTime {
        let ntsc = fps * 1.001
        if abs(ntsc - ntsc.rounded()) < 0.01 && abs(fps - fps.rounded()) > 0.01 {
            return CMTime(value: 1001, timescale: CMTimeScale(ntsc.rounded() * 1000))
        }
        return CMTime(value: 1, timescale: CMTimeScale(fps.rounded()))
    }

    static func tagAppleLog(_ pb: CVPixelBuffer) {
        CVBufferSetAttachment(pb, kCVImageBufferColorPrimariesKey, kCVImageBufferColorPrimaries_ITU_R_2020, .shouldPropagate)
        CVBufferSetAttachment(pb, kCVImageBufferYCbCrMatrixKey, kCVImageBufferYCbCrMatrix_ITU_R_2020, .shouldPropagate)
        CVBufferSetAttachment(pb, kCVImageBufferLogTransferFunctionKey, kCVImageBufferLogTransferFunction_AppleLog, .shouldPropagate)
        CVBufferRemoveAttachment(pb, kCVImageBufferTransferFunctionKey)
    }

    static func addTimecodeInput(_ writer: AVAssetWriter, video: AVAssetWriterInput, _ tc: Timecode) -> AVAssetWriterInput {
        let input = AVAssetWriterInput(mediaType: .timecode, outputSettings: nil, sourceFormatHint: tc.format)
        writer.add(input)
        video.addTrackAssociation(withTrackOf: input, type: AVAssetTrack.AssociationType.timecode.rawValue)
        return input
    }

    /// One timecode sample spanning the whole clip: the start frame number, big-endian.
    static func timecodeJob(_ input: AVAssetWriterInput, _ tc: Timecode, duration: CMTime)
        -> (AVAssetWriterInput, () -> CMSampleBuffer?) {
        var sent = false
        return (input, {
            if sent { return nil }
            sent = true
            var be = tc.frameNumber.bigEndian
            var block: CMBlockBuffer?
            CMBlockBufferCreateWithMemoryBlock(allocator: nil, memoryBlock: nil, blockLength: 4, blockAllocator: nil,
                                               customBlockSource: nil, offsetToData: 0, dataLength: 4,
                                               flags: kCMBlockBufferAssureMemoryNowFlag, blockBufferOut: &block)
            CMBlockBufferReplaceDataBytes(with: &be, blockBuffer: block!, offsetIntoDestination: 0, dataLength: 4)
            var timing = CMSampleTimingInfo(duration: duration, presentationTimeStamp: .zero, decodeTimeStamp: .invalid)
            var size = 4
            var sb: CMSampleBuffer?
            CMSampleBufferCreate(allocator: nil, dataBuffer: block, dataReady: true, makeDataReadyCallback: nil, refcon: nil,
                                 formatDescription: tc.format, sampleCount: 1, sampleTimingEntryCount: 1,
                                 sampleTimingArray: &timing, sampleSizeEntryCount: 1, sampleSizeArray: &size, sampleBufferOut: &sb)
            return sb
        })
    }

    /// Feed every input from its source until each runs dry, then move the file into place.
    static func finish(_ writer: AVAssetWriter, reader: AVAssetReader,
                       jobs: [(AVAssetWriterInput, () -> CMSampleBuffer?)], tmp: URL, dst: URL) async throws {
        await withTaskGroup(of: Void.self) { group in
            for (n, (input, next)) in jobs.enumerated() {
                group.addTask {
                    await withCheckedContinuation { (done: CheckedContinuation<Void, Never>) in
                        input.requestMediaDataWhenReady(on: DispatchQueue(label: "dailies.proxy.\(n)")) {
                            while input.isReadyForMoreMediaData {
                                guard let sb = next(), input.append(sb) else {
                                    input.markAsFinished()
                                    done.resume()
                                    return
                                }
                            }
                        }
                    }
                }
            }
        }
        await writer.finishWriting()
        if reader.status == .failed { throw reader.error ?? DailiesError("reading failed") }
        guard writer.status == .completed else { throw writer.error ?? DailiesError("writing failed") }
        try? FileManager.default.removeItem(at: dst)
        try FileManager.default.moveItem(at: tmp, to: dst)
    }
}
