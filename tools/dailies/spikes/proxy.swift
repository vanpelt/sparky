// M0 spike: Apple Log ProRes -> 1080p HEVC Main10 proxy, still Apple Log, first audio track kept.
import AVFoundation
import VideoToolbox

let src = URL(fileURLWithPath: CommandLine.arguments[1])
let dst = URL(fileURLWithPath: CommandLine.arguments[2])
let bitrate = CommandLine.arguments.count > 3 ? Int(CommandLine.arguments[3])! : 15_000_000
try? FileManager.default.removeItem(at: dst)

func run() async throws {
    let asset = AVURLAsset(url: src)
    let vTrack = try await asset.loadTracks(withMediaType: .video)[0]
    let aTrack = try await asset.loadTracks(withMediaType: .audio).first
    let fps = try await vTrack.load(.nominalFrameRate)
    let meta = try await asset.load(.metadata)

    let reader = try AVAssetReader(asset: asset)
    let vOut = AVAssetReaderTrackOutput(track: vTrack, outputSettings: [
        kCVPixelBufferPixelFormatTypeKey as String: kCVPixelFormatType_420YpCbCr10BiPlanarVideoRange,
        kCVPixelBufferWidthKey as String: 1920, kCVPixelBufferHeightKey as String: 1080,
    ])
    vOut.alwaysCopiesSampleData = false
    reader.add(vOut)
    var aOut: AVAssetReaderTrackOutput?
    if let aTrack { let o = AVAssetReaderTrackOutput(track: aTrack, outputSettings: nil); reader.add(o); aOut = o }

    let writer = try AVAssetWriter(outputURL: dst, fileType: .mov)
    writer.metadata = meta
    let vIn = AVAssetWriterInput(mediaType: .video, outputSettings: [
        AVVideoCodecKey: AVVideoCodecType.hevc,
        AVVideoWidthKey: 1920, AVVideoHeightKey: 1080,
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
    writer.add(vIn)
    var aIn: AVAssetWriterInput?
    if let aTrack {
        let hint = try await aTrack.load(.formatDescriptions).first
        let i = AVAssetWriterInput(mediaType: .audio, outputSettings: nil, sourceFormatHint: hint)
        writer.add(i); aIn = i
    }
    guard reader.startReading() else { throw reader.error! }
    guard writer.startWriting() else { throw writer.error! }
    writer.startSession(atSourceTime: .zero)

    var frames = 0, firstLogged = false
    await withTaskGroup(of: Void.self) { g in
        g.addTask {
            await withCheckedContinuation { (c: CheckedContinuation<Void, Never>) in
                vIn.requestMediaDataWhenReady(on: DispatchQueue(label: "v")) {
                    while vIn.isReadyForMoreMediaData {
                        guard let sb = vOut.copyNextSampleBuffer() else { vIn.markAsFinished(); c.resume(); return }
                        if let pb = CMSampleBufferGetImageBuffer(sb) {
                            if !firstLogged {
                                firstLogged = true
                                print("decoded buffer \(CVPixelBufferGetWidth(pb))x\(CVPixelBufferGetHeight(pb)) attachments:",
                                      (CVBufferCopyAttachments(pb, .shouldPropagate) as? [String: Any])?.keys.sorted() ?? [])
                            }
                            CVBufferSetAttachment(pb, kCVImageBufferColorPrimariesKey, kCVImageBufferColorPrimaries_ITU_R_2020, .shouldPropagate)
                            CVBufferSetAttachment(pb, kCVImageBufferYCbCrMatrixKey, kCVImageBufferYCbCrMatrix_ITU_R_2020, .shouldPropagate)
                            CVBufferSetAttachment(pb, kCVImageBufferLogTransferFunctionKey, kCVImageBufferLogTransferFunction_AppleLog, .shouldPropagate)
                            CVBufferRemoveAttachment(pb, kCVImageBufferTransferFunctionKey)
                        }
                        frames += 1
                        if !vIn.append(sb) { print("append failed", writer.error as Any); vIn.markAsFinished(); c.resume(); return }
                    }
                }
            }
        }
        if let aIn, let aOut {
            g.addTask {
                await withCheckedContinuation { (c: CheckedContinuation<Void, Never>) in
                    aIn.requestMediaDataWhenReady(on: DispatchQueue(label: "a")) {
                        while aIn.isReadyForMoreMediaData {
                            guard let sb = aOut.copyNextSampleBuffer() else { aIn.markAsFinished(); c.resume(); return }
                            aIn.append(sb)
                        }
                    }
                }
            }
        }
    }
    await writer.finishWriting()
    if writer.status != .completed { throw writer.error ?? NSError(domain: "proxy", code: 1) }
    if reader.status == .failed { throw reader.error! }
    print("frames written:", frames)
}

let t0 = Date()
let sem = DispatchSemaphore(value: 0)
Task { do { try await run() } catch { print("ERROR:", error) }; sem.signal() }
sem.wait()
print(String(format: "elapsed %.1f s", Date().timeIntervalSince(t0)))
