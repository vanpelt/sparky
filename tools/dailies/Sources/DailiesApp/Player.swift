import AVFoundation
import CoreImage
import DailiesKit
import MetalKit
import Observation
import SwiftUI

/// Plays a clip's local proxy (never the original) with the preview grade. AVPlayer keeps time
/// and plays the sound; frames come out raw through an AVPlayerItemVideoOutput and are graded
/// and drawn by `GradedVideoView`.
@MainActor @Observable
final class PlayerModel {
    let player = AVPlayer()
    @ObservationIgnored private(set) var output: AVPlayerItemVideoOutput?
    private(set) var clip: Clip?
    /// While set, playback loops over this span (a pick).
    var range: ClosedRange<Double>?
    private(set) var time: Double = 0
    private(set) var duration: Double = 0
    private(set) var isPlaying = false
    var graded = true
    @ObservationIgnored private var observer: Any?
    @ObservationIgnored private var pendingSeek: Double?

    init() {
        player.actionAtItemEnd = .pause
        NotificationCenter.default.addObserver(forName: AVPlayerItem.didPlayToEndTimeNotification, object: nil, queue: .main) { [weak self] n in
            MainActor.assumeIsolated {
                guard let self, (n.object as? AVPlayerItem) === self.player.currentItem else { return }
                if let r = self.range { self.seek(to: r.lowerBound); self.player.play() } else { self.isPlaying = false }
            }
        }
        observer = player.addPeriodicTimeObserver(forInterval: CMTime(value: 1, timescale: 30), queue: .main) { [weak self] t in
            MainActor.assumeIsolated { self?.tick(t.seconds) }
        }
    }

    func load(_ c: Clip, at t: Double, range r: ClosedRange<Double>? = nil, autoplay: Bool) {
        range = r
        guard Shoot.hasProxy(c) else {
            player.replaceCurrentItem(with: nil)
            output = nil
            clip = c
            duration = c.duration
            time = t
            isPlaying = false
            return
        }
        if clip?.id != c.id || player.currentItem == nil {
            let item = AVPlayerItem(url: URL(fileURLWithPath: Shoot.proxyPath(c)))
            let out = AVPlayerItemVideoOutput(pixelBufferAttributes: [
                kCVPixelBufferPixelFormatTypeKey as String: kCVPixelFormatType_32BGRA,
                kCVPixelBufferMetalCompatibilityKey as String: true,
            ])
            item.add(out)
            output = out
            player.replaceCurrentItem(with: item)
            clip = c
            duration = c.duration
        }
        seek(to: t)
        if autoplay { play() } else { pause() }
    }

    func play() {
        guard player.currentItem != nil else { return }
        if let r = range, time >= r.upperBound - 0.05 || time < r.lowerBound { seek(to: r.lowerBound) }
        else if time >= duration - 0.05 { seek(to: 0) }
        player.play()
        isPlaying = true
    }

    func pause() {
        player.pause()
        isPlaying = false
    }

    func togglePlay() { isPlaying ? pause() : play() }

    func seek(to t: Double) {
        let t = min(max(t, 0), max(0, duration - 0.01))
        time = t
        pendingSeek = t
        player.seek(to: CMTime(seconds: t, preferredTimescale: 6000), toleranceBefore: .zero, toleranceAfter: .zero) { [weak self] _ in
            DispatchQueue.main.async { MainActor.assumeIsolated { if self?.pendingSeek == t { self?.pendingSeek = nil } } }
        }
    }

    func step(frames n: Int) {
        guard let c = clip else { return }
        pause()
        seek(to: time + Double(n) / c.frameRate)
    }

    private func tick(_ t: Double) {
        guard pendingSeek == nil, t.isFinite else { return }
        time = t
        if let r = range, isPlaying, t >= r.upperBound { seek(to: r.lowerBound) }
        if isPlaying, player.rate == 0, range == nil { isPlaying = false }
    }

    /// Wall-clock time at the playhead, "HH:mm:ss".
    var clockTime: String {
        guard let c = clip else { return "" }
        return Clip.timeFormatter.string(from: c.start.addingTimeInterval(Double(c.utcOffset) + time))
    }
}

/// An MTKView that draws the player's newest frame through the grade, aspect-fit on black.
struct GradedVideoView: NSViewRepresentable {
    var model: PlayerModel

    func makeCoordinator() -> Coordinator { Coordinator(model: model) }

    func makeNSView(context: Context) -> MTKView {
        let v = MTKView(frame: .zero, device: context.coordinator.device)
        v.framebufferOnly = false
        v.colorPixelFormat = .bgra8Unorm
        v.preferredFramesPerSecond = 60
        v.clearColor = MTLClearColor(red: 0, green: 0, blue: 0, alpha: 1)
        v.colorspace = CGColorSpace(name: CGColorSpace.sRGB)
        v.delegate = context.coordinator
        return v
    }

    func updateNSView(_ v: MTKView, context: Context) {
        context.coordinator.model = model
        context.coordinator.dirty = true
    }

    @MainActor
    final class Coordinator: NSObject, MTKViewDelegate {
        var model: PlayerModel
        let device = MTLCreateSystemDefaultDevice()!
        lazy var queue = device.makeCommandQueue()!
        lazy var ci = Grade.makeContext(device: device)
        /// Newest frame as decoded, and how to show it.
        var raw: CIImage?
        var log: String?
        var rotation = 0
        var graded = true
        var dirty = true

        init(model: PlayerModel) { self.model = model }

        nonisolated func mtkView(_ view: MTKView, drawableSizeWillChange size: CGSize) {
            MainActor.assumeIsolated { dirty = true }
        }

        nonisolated func draw(in view: MTKView) {
            MainActor.assumeIsolated { render(view) }
        }

        private func render(_ view: MTKView) {
            if let out = model.output, let c = model.clip {
                let t = out.itemTime(forHostTime: CACurrentMediaTime())
                if out.hasNewPixelBuffer(forItemTime: t), let pb = out.copyPixelBuffer(forItemTime: t, itemTimeForDisplay: nil) {
                    raw = CIImage(cvPixelBuffer: pb, options: [.colorSpace: NSNull()])
                    log = c.log
                    rotation = c.rotation
                    dirty = true
                }
            } else if raw != nil {
                raw = nil
                dirty = true
            }
            if graded != model.graded { graded = model.graded; dirty = true }
            guard dirty, let drawable = view.currentDrawable, let cb = queue.makeCommandBuffer() else { return }
            dirty = false
            let size = view.drawableSize
            let bounds = CGRect(origin: .zero, size: size)
            var image = CIImage(color: .black).cropped(to: bounds)
            if let r = raw {
                let f = (graded ? Grade.apply(r, log: log) : r).oriented(Grade.orientation(rotation: rotation))
                let e = f.extent
                let s = min(size.width / e.width, size.height / e.height)
                let w = e.width * s, h = e.height * s
                let placed = f.transformed(by: CGAffineTransform(translationX: -e.minX, y: -e.minY)
                    .concatenating(CGAffineTransform(scaleX: s, y: s))
                    .concatenating(CGAffineTransform(translationX: (size.width - w) / 2, y: (size.height - h) / 2)))
                image = placed.composited(over: image)
            }
            ci.render(image, to: drawable.texture, commandBuffer: cb, bounds: bounds, colorSpace: CGColorSpaceCreateDeviceRGB())
            cb.present(drawable)
            cb.commit()
        }
    }
}
