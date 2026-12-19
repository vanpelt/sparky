// From tools/nod (NodKit/VideoDecoder.swift), unchanged but for names: the Pocket 4's Wi-Fi video.
import CoreMedia
import Foundation
import VideoToolbox

/// Groups NAL units into access units and wraps each as a `CMSampleBuffer`.
///
/// The Pocket 3 streams H.264; the Pocket 4 streams HEVC, with each frame led
/// by a private NAL (type 63) carrying its length. The codec is recognised
/// from the first parameter set that goes by.
public final class VideoFrameAssembler {
    public enum Codec: String { case h264 = "H.264", hevc = "HEVC" }

    public private(set) var codec: Codec?
    public private(set) var dimensions: CMVideoDimensions?
    public private(set) var frames = 0
    /// Whether the frame most recently returned by `push` was a keyframe.
    public private(set) var lastWasKey = false

    private var vps: [UInt8]?
    private var sps: [UInt8]?
    private var pps: [UInt8]?
    private var format: CMVideoFormatDescription?
    private var pending: [ArraySlice<UInt8>] = []
    private var pendingIsKey = false
    private var synced = false   // have we shown a keyframe since the last reset?

    public init() {}

    /// Drop the frame in progress and wait for the next keyframe.
    public func reset() {
        pending = []
        pendingIsKey = false
        synced = false
    }

    /// Feed one NAL; returns a finished frame when this NAL shows the previous one is complete.
    public func push(_ nal: ArraySlice<UInt8>) -> CMSampleBuffer? {
        guard nal.count >= 2 else { return nil }
        let b0 = nal[nal.startIndex], b1 = nal[nal.startIndex + 1]
        if codec == nil {
            if b0 == 0x40, b1 == 0x01 { codec = .hevc }          // HEVC video parameter set
            else if b0 & 0x9F == 0x07 { codec = .h264 }          // H.264 sequence parameter set
            else { return nil }
        }
        return codec == .hevc ? pushHEVC(nal, type: (b0 >> 1) & 0x3F) : pushH264(nal, type: b0 & 0x1F, second: b1)
    }

    private func pushH264(_ nal: ArraySlice<UInt8>, type: UInt8, second: UInt8) -> CMSampleBuffer? {
        switch type {
        case 7: return store(nal, in: &sps)
        case 8: return store(nal, in: &pps)
        case 6, 9: return flush()
        case 1, 5:
            // first_mb_in_slice == 0 (a leading 1 bit in Exp-Golomb) begins a new picture.
            let finished = second & 0x80 != 0 ? flush() : nil
            pending.append(nal)
            if type == 5 { pendingIsKey = true }
            return finished
        default: return nil
        }
    }

    private func pushHEVC(_ nal: ArraySlice<UInt8>, type: UInt8) -> CMSampleBuffer? {
        switch type {
        case 32: return store(nal, in: &vps)
        case 33: return store(nal, in: &sps)
        case 34: return store(nal, in: &pps)
        case 0..<32:
            // first_slice_segment_in_pic_flag leads the slice header, after the 2-byte NAL header.
            let startsPicture = nal.count > 2 && nal[nal.startIndex + 2] & 0x80 != 0
            let finished = startsPicture ? flush() : nil
            pending.append(nal)
            if (16...23).contains(type) { pendingIsKey = true }
            return finished
        default:
            // Delimiters, SEI (a suffix SEI closes the picture, so no waiting for
            // the next frame), and the Pocket's private per-frame header.
            return flush()
        }
    }

    private func store(_ nal: ArraySlice<UInt8>, in slot: inout [UInt8]?) -> CMSampleBuffer? {
        let finished = flush()
        let bytes = Array(nal)
        if bytes != slot { slot = bytes; format = nil }
        return finished
    }

    private func flush() -> CMSampleBuffer? {
        guard !pending.isEmpty else { return nil }
        defer { pending = []; pendingIsKey = false }
        if format == nil {
            guard pendingIsKey, let made = makeFormat() else { return nil }  // a new format needs a keyframe
            format = made
            dimensions = CMVideoFormatDescriptionGetDimensions(made)
            synced = false
        }
        if pendingIsKey { synced = true }
        guard synced, let format else { return nil }
        lastWasKey = pendingIsKey

        var avcc: [UInt8] = []
        avcc.reserveCapacity(pending.reduce(0) { $0 + $1.count + 4 })
        for nal in pending {
            let n = UInt32(nal.count)
            avcc.append(contentsOf: [UInt8(n >> 24), UInt8((n >> 16) & 0xFF), UInt8((n >> 8) & 0xFF), UInt8(n & 0xFF)])
            avcc.append(contentsOf: nal)
        }

        var block: CMBlockBuffer?
        guard CMBlockBufferCreateWithMemoryBlock(
            allocator: kCFAllocatorDefault, memoryBlock: nil, blockLength: avcc.count,
            blockAllocator: kCFAllocatorDefault, customBlockSource: nil, offsetToData: 0,
            dataLength: avcc.count, flags: kCMBlockBufferAssureMemoryNowFlag, blockBufferOut: &block
        ) == noErr, let block,
            CMBlockBufferReplaceDataBytes(with: avcc, blockBuffer: block, offsetIntoDestination: 0, dataLength: avcc.count) == noErr
        else { return nil }

        var sample: CMSampleBuffer?
        var size = avcc.count
        guard CMSampleBufferCreateReady(
            allocator: kCFAllocatorDefault, dataBuffer: block, formatDescription: format,
            sampleCount: 1, sampleTimingEntryCount: 0, sampleTimingArray: nil,
            sampleSizeEntryCount: 1, sampleSizeArray: &size, sampleBufferOut: &sample
        ) == noErr, let sample else { return nil }
        frames += 1
        return sample
    }

    private func makeFormat() -> CMVideoFormatDescription? {
        guard let sps, let pps else { return nil }
        let sets: [[UInt8]]
        if codec == .hevc {
            guard let vps else { return nil }
            sets = [vps, sps, pps]
        } else {
            sets = [sps, pps]
        }
        // Copy each set into memory that stays put for the duration of the call.
        let pointers = sets.map { set -> UnsafePointer<UInt8> in
            let p = UnsafeMutablePointer<UInt8>.allocate(capacity: set.count)
            p.initialize(from: set, count: set.count)
            return UnsafePointer(p)
        }
        defer { pointers.forEach { $0.deallocate() } }
        let sizes = sets.map(\.count)

        var made: CMVideoFormatDescription?
        let status = codec == .hevc
            ? CMVideoFormatDescriptionCreateFromHEVCParameterSets(
                allocator: kCFAllocatorDefault, parameterSetCount: sets.count, parameterSetPointers: pointers,
                parameterSetSizes: sizes, nalUnitHeaderLength: 4, extensions: nil, formatDescriptionOut: &made)
            : CMVideoFormatDescriptionCreateFromH264ParameterSets(
                allocator: kCFAllocatorDefault, parameterSetCount: sets.count, parameterSetPointers: pointers,
                parameterSetSizes: sizes, nalUnitHeaderLength: 4, formatDescriptionOut: &made)
        return status == noErr ? made : nil
    }
}

/// Camera bytes in, decoded pictures out. Work happens on a private queue, so
/// feeding it never holds up the caller (the link's ACK loop, in practice).
public final class VideoDecoder: @unchecked Sendable {
    /// Called on the decoder's queue for every decoded frame.
    public var onFrame: ((CVPixelBuffer) -> Void)?
    /// Notable moments in the stream — a new format, a keyframe, a decode failure — for the log.
    public var onEvent: ((String) -> Void)?

    private let queue = DispatchQueue(label: "rig.pocket.video", qos: .userInteractive)
    private var parser = AnnexBParser()
    private let assembler = VideoFrameAssembler()
    private var session: VTDecompressionSession?
    private var sessionFormat: CMVideoFormatDescription?

    private let lock = NSLock()
    private var decoded = 0
    private var failures = 0
    private var codecName: String?

    public init() {}

    public var decodedFrames: Int { lock.lock(); defer { lock.unlock() }; return decoded }
    public var codec: String? { lock.lock(); defer { lock.unlock() }; return codecName }

    public func ingest(_ bytes: [UInt8]) {
        queue.async { [self] in
            parser.push(bytes) { nal in
                if let sample = assembler.push(nal) { decode(sample) }
            }
        }
    }

    public func reset() {
        queue.async { [self] in
            parser.reset()
            assembler.reset()
            tearDownSession()
            lock.lock(); decoded = 0; lock.unlock()
        }
    }

    /// Blocks until everything fed so far has been decoded.
    public func drain() {
        queue.sync {
            if let session { VTDecompressionSessionWaitForAsynchronousFrames(session) }
        }
    }

    private func tearDownSession() {
        if let session { VTDecompressionSessionInvalidate(session) }
        session = nil
        sessionFormat = nil
    }

    private func decode(_ sample: CMSampleBuffer) {
        guard let format = CMSampleBufferGetFormatDescription(sample) else { return }
        if session == nil || !CFEqual(format, sessionFormat) {
            tearDownSession()
            let attributes: [CFString: Any] = [
                kCVPixelBufferPixelFormatTypeKey: kCVPixelFormatType_420YpCbCr8BiPlanarVideoRange,
                kCVPixelBufferIOSurfacePropertiesKey: [:] as CFDictionary,
            ]
            VTDecompressionSessionCreate(
                allocator: kCFAllocatorDefault, formatDescription: format, decoderSpecification: nil,
                imageBufferAttributes: attributes as CFDictionary, outputCallback: nil, decompressionSessionOut: &session)
            sessionFormat = format
            lock.lock(); codecName = assembler.codec?.rawValue; lock.unlock()
            let size = CMVideoFormatDescriptionGetDimensions(format)
            onEvent?("video: new format \(assembler.codec?.rawValue ?? "?") \(size.width)x\(size.height)")
        }
        guard let session else { return }
        if assembler.lastWasKey { onEvent?("video: keyframe") }

        let status = VTDecompressionSessionDecodeFrame(session, sampleBuffer: sample, flags: [], infoFlagsOut: nil) {
            [weak self] status, _, image, _, _ in
            guard let self else { return }
            guard status == noErr, let image else {
                self.failures += 1
                if self.failures == 1 || self.failures % 100 == 0 { self.onEvent?("video: frame failed to decode (\(status)), \(self.failures) so far") }
                return
            }
            self.lock.lock(); self.decoded += 1; self.lock.unlock()
            self.onFrame?(image)
        }
        if status != noErr {
            onEvent?("video: decoder rejected a frame (\(status)); waiting for a keyframe")
            // Lost packets can poison the decoder; start clean at the next keyframe.
            tearDownSession()
            assembler.reset()
        }
    }
}
