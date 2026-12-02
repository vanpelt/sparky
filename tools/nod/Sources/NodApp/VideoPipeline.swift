import AVFoundation
import NodKit
import SwiftUI
import VideoToolbox

/// The picture: frames from NodKit's `VideoDecoder` are shown the moment
/// they're ready, and the latest one is kept so a still can be saved any time.
final class VideoPipeline: @unchecked Sendable {
    let layer = AVSampleBufferDisplayLayer()
    var onFirstFrame: ((CGSize) -> Void)?

    /// Preview magnification, applied to the layer (main thread only).
    var zoom = 1.0 { didSet { applyZoom() } }
    var animatesZoom = true

    private let decoder = VideoDecoder()
    private let lock = NSLock()
    private var latest: CVPixelBuffer?
    private var activeRecorder: MovieRecorder?

    /// While set, every displayed frame is also written to this recorder.
    var recorder: MovieRecorder? {
        get { lock.lock(); defer { lock.unlock() }; return activeRecorder }
        set { lock.lock(); activeRecorder = newValue; lock.unlock() }
    }
    private var announced = false
    private var external = false
    private var shown = 0

    init() {
        layer.videoGravity = .resizeAspect
        layer.backgroundColor = .black
        decoder.onFrame = { [weak self] image in
            guard let self, !self.isExternal else { return }
            self.show(image)
        }
    }

    /// Frames put on screen so far, from either source.
    var frameCount: Int { lock.lock(); defer { lock.unlock() }; return shown }
    var codec: String? { decoder.codec }

    private var isExternal: Bool { lock.lock(); defer { lock.unlock() }; return external }

    /// Wi-Fi video, as it arrives. It is decoded even while another source (USB) supplies
    /// the picture: the camera sends keyframes only at the start of a session and won't
    /// send one on request, so a decoder that stops can't simply start again.
    func ingest(_ bytes: [UInt8]) { decoder.ingest(bytes) }

    /// Switches between showing the Wi-Fi stream and showing frames handed to `present`.
    func useExternalSource(_ on: Bool) {
        lock.lock(); external = on; announced = false; lock.unlock()
    }

    /// Shows a frame from an external source.
    func present(_ image: CVPixelBuffer) {
        guard isExternal else { return }
        show(image)
    }

    /// Called (on the decoder's queue) with notable stream events, for the log.
    var onEvent: ((String) -> Void)? {
        get { decoder.onEvent }
        set { decoder.onEvent = newValue }
    }

    /// Starts over. `keepingPicture` leaves the last frame up, for a reconnect mid-session.
    func reset(keepingPicture: Bool = false) {
        decoder.reset()
        guard !keepingPicture else { return }
        lock.lock(); latest = nil; announced = false; lock.unlock()
        layer.sampleBufferRenderer.flush(removingDisplayedImage: true, completionHandler: nil)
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

        let renderer = layer.sampleBufferRenderer
        if renderer.status == .failed { renderer.flush() }
        renderer.enqueue(sample)

        lock.lock()
        latest = image
        shown += 1
        let first = !announced
        announced = true
        let recorder = activeRecorder
        lock.unlock()
        recorder?.append(image, at: timing.presentationTimeStamp)

        if first {
            let size = CGSize(width: CVPixelBufferGetWidth(image), height: CVPixelBufferGetHeight(image))
            DispatchQueue.main.async { self.onFirstFrame?(size) }
        }
    }

    // MARK: Stills

    /// The most recent frame; cropped to the preview zoom when `cropped` is set.
    func currentFrame(cropped: Bool = false) -> CGImage? {
        lock.lock(); let buffer = latest; lock.unlock()
        guard let buffer else { return nil }
        var image: CGImage?
        VTCreateCGImageFromCVPixelBuffer(buffer, options: nil, imageOut: &image)
        guard let image, cropped, zoom > 1 else { return image }
        let w = CGFloat(image.width), h = CGFloat(image.height)
        return image.cropping(to: CGRect(x: w * (1 - 1 / zoom) / 2, y: h * (1 - 1 / zoom) / 2, width: w / zoom, height: h / zoom))
    }

    private func applyZoom() {
        CATransaction.begin()
        if animatesZoom {
            CATransaction.setAnimationDuration(0.28)
            CATransaction.setAnimationTimingFunction(CAMediaTimingFunction(name: .easeOut))
        } else {
            CATransaction.setDisableActions(true)
        }
        layer.setAffineTransform(CGAffineTransform(scaleX: zoom, y: zoom))
        CATransaction.commit()
    }
}

/// Hosts the pipeline's layer in the SwiftUI hierarchy.
struct VideoSurface: NSViewRepresentable {
    let pipeline: VideoPipeline

    func makeNSView(context: Context) -> HostView { HostView(pipeline.layer) }
    func updateNSView(_ view: HostView, context: Context) {}

    final class HostView: NSView {
        private let videoLayer: CALayer
        private var stillView: NSImageView?

        /// A still shown in place of the live layer, which offscreen rendering can't see.
        var still: CGImage? {
            didSet {
                stillView?.removeFromSuperview()
                stillView = nil
                videoLayer.isHidden = still != nil
                guard let still else { return }
                let view = NSImageView(frame: bounds)
                view.image = NSImage(cgImage: still, size: .zero)
                view.imageScaling = .scaleProportionallyUpOrDown
                view.autoresizingMask = [.width, .height]
                addSubview(view)
                stillView = view
            }
        }

        init(_ videoLayer: CALayer) {
            self.videoLayer = videoLayer
            super.init(frame: .zero)
            wantsLayer = true
            layer?.backgroundColor = .black
            layer?.masksToBounds = true
            layer?.addSublayer(videoLayer)
        }

        @available(*, unavailable)
        required init?(coder: NSCoder) { fatalError() }

        override func layout() {
            super.layout()
            // bounds + position (not frame) so the zoom transform is left alone.
            CATransaction.begin()
            CATransaction.setDisableActions(true)
            videoLayer.bounds = CGRect(origin: .zero, size: bounds.size)
            videoLayer.position = CGPoint(x: bounds.midX, y: bounds.midY)
            CATransaction.commit()
        }
    }
}
