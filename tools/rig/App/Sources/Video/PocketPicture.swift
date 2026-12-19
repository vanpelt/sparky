import AVFoundation
import SwiftUI

/// The Pocket's live view: the HEVC stream from `PocketWiFi.onVideo`, decoded (Nod's
/// `VideoDecoder`) and shown the moment each frame is ready, as Nod's `VideoPipeline` does.
final class PocketPicture: ObservableObject, @unchecked Sendable {
    /// One layer per view showing the picture (portrait and full screen can both be up).
    private var layers: [AVSampleBufferDisplayLayer] = []
    /// The picture's size once the first frame is up; nil until then.
    @Published private(set) var size: CGSize?
    /// When the last frame was shown, for the "stalled" notice.
    @Published private(set) var arrived = Date.distantPast

    var log: (String) -> Void = { _ in }

    private let decoder = VideoDecoder()
    private var lastPublished = Date.distantPast
    private let lock = NSLock()

    init() {
        decoder.onFrame = { [weak self] image in self?.show(image) }
        decoder.onEvent = { [weak self] text in DispatchQueue.main.async { self?.log("Pocket picture: \(text)") } }
    }

    /// A layer for a new view; main thread.
    func makeLayer() -> AVSampleBufferDisplayLayer {
        let layer = AVSampleBufferDisplayLayer()
        layer.videoGravity = .resizeAspect
        layer.backgroundColor = UIColor.black.cgColor
        lock.lock()
        layers.append(layer)
        lock.unlock()
        return layer
    }

    func remove(_ layer: AVSampleBufferDisplayLayer) {
        lock.lock()
        layers.removeAll { $0 === layer }
        lock.unlock()
    }

    /// Frames decoded since the stream last started over.
    var decodedFrames: Int { decoder.decodedFrames }

    /// Stream bytes, on any thread.
    func ingest(_ bytes: [UInt8]) { decoder.ingest(bytes) }

    /// A new session starts a new stream: drop what's half decoded and wait for its keyframe.
    func reset() {
        decoder.reset()
        DispatchQueue.main.async {
            self.lock.lock()
            let layers = self.layers
            self.lock.unlock()
            layers.forEach { $0.sampleBufferRenderer.flush(removingDisplayedImage: true, completionHandler: nil) }
            self.size = nil
        }
    }

    private func show(_ image: CVPixelBuffer) {
        var format: CMVideoFormatDescription?
        CMVideoFormatDescriptionCreateForImageBuffer(allocator: kCFAllocatorDefault, imageBuffer: image, formatDescriptionOut: &format)
        guard let format else { return }
        var timing = CMSampleTimingInfo(duration: .invalid, presentationTimeStamp: CMClockGetTime(CMClockGetHostTimeClock()),
                                        decodeTimeStamp: .invalid)
        var sample: CMSampleBuffer?
        CMSampleBufferCreateReadyWithImageBuffer(allocator: kCFAllocatorDefault, imageBuffer: image, formatDescription: format,
                                                 sampleTiming: &timing, sampleBufferOut: &sample)
        guard let sample else { return }
        if let attachments = CMSampleBufferGetSampleAttachmentsArray(sample, createIfNecessary: true),
           CFArrayGetCount(attachments) > 0 {
            let dict = unsafeBitCast(CFArrayGetValueAtIndex(attachments, 0), to: CFMutableDictionary.self)
            CFDictionarySetValue(dict, Unmanaged.passUnretained(kCMSampleAttachmentKey_DisplayImmediately).toOpaque(),
                                 Unmanaged.passUnretained(kCFBooleanTrue).toOpaque())
        }
        let now = Date()
        lock.lock()
        for layer in layers {
            let renderer = layer.sampleBufferRenderer
            if renderer.status == .failed { renderer.flush() }
            renderer.enqueue(sample)
        }
        // SwiftUI hears about it a few times a second, not every frame.
        let publish = now.timeIntervalSince(lastPublished) > 0.25
        if publish { lastPublished = now }
        lock.unlock()
        guard publish else { return }
        let size = CGSize(width: CVPixelBufferGetWidth(image), height: CVPixelBufferGetHeight(image))
        DispatchQueue.main.async {
            if self.size != size { self.size = size }
            self.arrived = now
        }
    }
}

/// The layer, in SwiftUI.
struct PocketPictureView: UIViewRepresentable {
    let picture: PocketPicture

    func makeUIView(context: Context) -> HostView {
        let view = HostView()
        view.backgroundColor = .black
        view.picture = picture
        view.video = picture.makeLayer()
        view.layer.addSublayer(view.video!)
        return view
    }

    func updateUIView(_ view: HostView, context: Context) {}

    static func dismantleUIView(_ view: HostView, coordinator: ()) {
        if let video = view.video { view.picture?.remove(video) }
    }

    final class HostView: UIView {
        var video: AVSampleBufferDisplayLayer?
        weak var picture: PocketPicture?
        override func layoutSubviews() {
            super.layoutSubviews()
            CATransaction.begin()
            CATransaction.setDisableActions(true)
            layer.sublayers?.forEach { $0.frame = bounds }
            CATransaction.commit()
        }
    }
}
