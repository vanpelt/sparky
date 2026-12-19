import ARKit
import AVFoundation
import UIKit

final class Capture: NSObject, ObservableObject, AVCaptureDataOutputSynchronizerDelegate,
  ARSessionDelegate
{
  @Published private(set) var ring = Ring()
  private let sampler = FaceSampler()
  @Published var fastTracking = true
  @Published var status = "Connecting…"
  @Published var heat: UIImage?
  @Published var distance: Float?
  @Published var recording = false
  @Published var ready = false
  @Published var result: URL?
  let session = AVCaptureSession()
  private let queue = DispatchQueue(label: "Mugshot.camera", qos: .userInitiated)
  private let video = AVCaptureVideoDataOutput()
  private let depth = AVCaptureDepthDataOutput()
  private let context = CIContext()
  private var sync: AVCaptureDataOutputSynchronizer?
  private var scan: Scan?
  private var last = -Double.infinity
  private var rateStart = 0.0, liveRate = 0.0
  private var livePairs = 0
  private var nominalFPS = 0

  private func configure() throws {
    guard
      let camera = AVCaptureDevice.default(.builtInTrueDepthCamera, for: .video, position: .front)
    else { throw Failure("Front TrueDepth camera required") }
    device = camera
    let input = try AVCaptureDeviceInput(device: camera)
    session.beginConfiguration()
    defer { session.commitConfiguration() }
    guard session.canAddInput(input) else { throw Failure("Camera unavailable") }
    session.addInput(input)
    session.sessionPreset = .inputPriority
    typealias Format = AVCaptureDevice.Format
    func area(_ f: Format) -> Int32 {
      let s = f.formatDescription.dimensions
      return s.width * s.height
    }
    var pairs = [(Format, Format)]()
    for f in camera.formats where area(f) <= 4096 * 3072 {
      for d in f.supportedDepthDataFormats
      where CMFormatDescriptionGetMediaSubType(d.formatDescription)
        == kCVPixelFormatType_DepthFloat32
      {
        pairs.append((f, d))
      }
    }
    guard
      let (color, map) = pairs.max(by: {
        (area($0.1), area($0.0)) < (area($1.1), area($1.0))
      })
    else { throw Failure("No native Float32 depth format") }
    try camera.lockForConfiguration()
    camera.activeFormat = color
    camera.activeDepthDataFormat = map
    camera.unlockForConfiguration()
    video.alwaysDiscardsLateVideoFrames = true
    video.automaticallyConfiguresOutputBufferDimensions = false
    video.deliversPreviewSizedOutputBuffers = false
    depth.isFilteringEnabled = false
    depth.alwaysDiscardsLateDepthData = true
    for output in [video as AVCaptureOutput, depth] {
      guard session.canAddOutput(output) else { throw Failure("Cannot synchronize camera outputs") }
      session.addOutput(output)
      for connection in output.connections where connection.isVideoMirroringSupported {
        connection.automaticallyAdjustsVideoMirroring = false
        connection.isVideoMirrored = false
      }
    }
    sync = AVCaptureDataOutputSynchronizer(dataOutputs: [depth, video])
    sync?.setDelegate(self, queue: queue)
  }

  @Published var selfie: UIImage?
  @Published var guide = Guide()
  @Published var busy = false
  @Published private(set) var performanceStage: Performance?
  @Published var progress = ""
  let arSession = ARSession()
  private var device: AVCaptureDevice?
  private var tracked = false
  private var wantsLock = false
  private var speak = false
  private let voice = CueVoice()
  private var spoken = "", pending = "", pendingSince = 0.0, speechTime = 0.0
  private var lastSpeedWarning = -Double.infinity
  private var selectedVoice = "af_heart"
  func previewVoice() {
    voice.stop()
    let id = CueVoice.selected()
    voice.play(
      id == "im_nicola" ? "Slow down" : "Basic scan complete. Keep going for detail.", id: id)
  }
  private var lastAttempt = 0
  private func announce(_ guide: Guide, at t: Double) {
    let cue = guide.cue
    let quick = ["Left", "Right", "Up", "Down", "Center", "Hold"].contains(cue)
    let changed = lastAttempt != guide.attempt
    lastAttempt = guide.attempt
    func direction(_ line: String) -> Int {
      let line = line.lowercased()
      if line.contains("left") { return -1 }
      if line.contains("right") { return 1 }
      if line.hasSuffix("center") { return 2 }
      if line.hasPrefix("up") || line.hasPrefix("lift") { return 3 }
      if line.hasPrefix("down") || line.hasPrefix("lower") { return -3 }
      return 0
    }
    let old = direction(spoken)
    let next = direction(cue)
    let conflict = (old != 0 && next != 0 && old != next) || (cue == "Hold" && old != 0)
    let finishClip = spoken == "Hold" || spoken == "Slow down"
    if changed {
      pending = ""
      spoken = ""
      speechTime = -.infinity
    }
    if voice.isSpeaking && (changed || conflict) && !finishClip {
      voice.stop()
      speechTime = -.infinity
    }
    if guide.finished && spoken == cue { return }
    if cue == "Slow down" {
      guard t - lastSpeedWarning >= 7 else { return }
      voice.stop()
      lastSpeedWarning = t
      pending = ""
    } else {
      if pending != cue {
        pending = cue
        pendingSince = t
      }
      let delay = cue == "Hold" ? 0.0 : quick ? 0.12 : 0.23
      guard !cue.isEmpty, cue != spoken || t - speechTime > (quick ? 1.4 : 2.4),
        t - pendingSince >= delay, t - speechTime > (quick ? 0.52 : 0.9), !voice.isSpeaking
      else { return }
    }
    spoken = cue
    speechTime = t
    voice.play(cue, id: selectedVoice)
  }
  private let statsLock = NSLock()
  private var busyFrames = 0, missingDepth = 0
  private let arCallbacks = DispatchQueue(label: "Mugshot.AR", qos: .userInitiated)
  private let gate = DispatchSemaphore(value: 2)
  private var timer: DispatchWorkItem?

  private var generation = 0
  private var showRate = false
  private var activeGeneration = 0
  private var paused = false
  @Published var canRetry = false

  func suspend(_ completion: @escaping () -> Void) {
    generation += 1
    ready = false
    voice.stop()
    queue.async {
      self.paused = true
      self.arSession.pause()
      self.session.stopRunning()
      DispatchQueue.main.async { completion() }
    }
  }

  func start(tracked: Bool) {
    let fast = fastTracking
    generation += 1
    let request = generation
    canRetry = false
    voice.stop()
    ready = false
    heat = nil
    selfie = nil
    distance = nil
    showRate = true
    status = tracked ? "Starting face tracking…" : "Starting raw depth…"
    guide = Guide()
    AVCaptureDevice.requestAccess(for: .video) { allowed in
      DispatchQueue.main.async {
        guard request == self.generation else { return }
        self.queue.async {
          self.activeGeneration = request
          self.paused = false
          do {
            guard allowed else { throw Failure("Enable camera access in Settings") }
            self.tracked = tracked
            self.last = -.infinity
            self.rateStart = 0
            if tracked {
              self.session.stopRunning()
              guard ARFaceTrackingConfiguration.isSupported else {
                throw Failure("Face tracking unavailable. Select Raw.")
              }
              let config = ARFaceTrackingConfiguration()
              config.maximumNumberOfTrackedFaces = 1
              let formats = ARFaceTrackingConfiguration.supportedVideoFormats
              let highRate = formats.filter {
                $0.framesPerSecond >= 60
                  && $0.imageResolution.width * 3 == $0.imageResolution.height * 4
              }
              let candidates = fast && !highRate.isEmpty ? highRate : formats
              if let format = candidates.max(by: {
                $0.imageResolution.width * $0.imageResolution.height < $1.imageResolution.width
                  * $1.imageResolution.height
              }) {
                config.videoFormat = format
              }
              self.nominalFPS = config.videoFormat.framesPerSecond
              self.arSession.delegateQueue = self.arCallbacks
              self.arSession.delegate = self
              self.arSession.run(config, options: [.resetTracking, .removeExistingAnchors])
            } else {
              self.arSession.delegate = nil
              self.arSession.pause()
              if self.sync == nil { try self.configure() }
              self.session.startRunning()
              guard self.session.isRunning else { throw Failure("Raw camera could not start") }
            }
            DispatchQueue.main.asyncAfter(deadline: .now() + 14) {
              guard request == self.generation, !self.ready, !self.canRetry, !self.busy,
                !self.recording
              else {
                return
              }
              self.status = "No depth frames received"
              self.canRetry = true
            }
          } catch {
            self.fail(error)
            DispatchQueue.main.async { self.canRetry = true }
          }
        }
      }
    }
  }

  func begin(filtered: Bool, limit: Int, lock: Bool, spoken: Bool, expressions: Bool) {
    ready = false
    result = nil
    busy = true
    showRate = false
    performanceStage = nil
    ring = Ring()
    guide = Guide()
    progress = ""
    voice.stop()
    pending = ""
    speechTime = -.infinity
    lastSpeedWarning = -.infinity
    lastAttempt = 0
    selectedVoice = spoken ? CueVoice.selected() : "af_heart"
    queue.async {
      do {
        if !self.tracked { self.depth.isFilteringEnabled = filtered }
        self.wantsLock = lock && !self.tracked
        self.speak = spoken
        self.scan = try Scan(limit: limit)
        self.scan?.expressions = expressions
        self.statsLock.withLock {
          self.busyFrames = 0
          self.missingDepth = 0
        }
        self.last = -.infinity
        self.rateStart = 0
        let stop = DispatchWorkItem { self.finish() }
        self.timer = stop
        // Expressions end on RGB elapsed time so camera startup does not shorten freestyle.
        // The wall clock remains a fallback if the session stalls.
        self.queue.asyncAfter(
          deadline: .now() + Double(limit) + (expressions ? 1 : 0), execute: stop)
        DispatchQueue.main.async {
          self.recording = true
          self.busy = false
          self.spoken = ""
        }
      } catch { self.fail(error) }
    }
  }

  private func adjust(_ lock: Bool) {
    guard wantsLock, let d = device else { return }
    if lock && (d.isAdjustingExposure || d.isAdjustingWhiteBalance) { return }
    guard (try? d.lockForConfiguration()) != nil else { return }
    defer { d.unlockForConfiguration() }
    let exp: AVCaptureDevice.ExposureMode = lock ? .locked : .continuousAutoExposure
    let wb: AVCaptureDevice.WhiteBalanceMode = lock ? .locked : .continuousAutoWhiteBalance
    if d.isExposureModeSupported(exp) { d.exposureMode = exp }
    if d.isWhiteBalanceModeSupported(wb) { d.whiteBalanceMode = wb }
  }

  func stop() { queue.async { self.finish() } }
  private func finish() {
    guard let current = scan else { return }
    timer?.cancel()
    timer = nil
    scan = nil
    adjust(false)
    wantsLock = false
    DispatchQueue.main.async {
      self.voice.stop()
      self.recording = false
      self.ready = false
      self.busy = true
      self.status = "Packaging \(current.count) pairs…"
    }
    do {
      if tracked {
        statsLock.withLock {
          current.info["busyCallbacks"] = busyFrames
          current.info["configuredRGBFPS"] = nominalFPS
          current.info["rgbCallbacksWithoutDepth"] = missingDepth
          current.info["depthCallbacksSkippedWhileBusy"] = busyFrames
          current.dropped = missingDepth
        }
      }
      let url = try current.finish()
      DispatchQueue.main.async {
        self.result = url
        self.busy = false
        self.status =
          current.info["storageLimitReached"] != nil
          ? "Low space · saved early"
          : String(
            format: "%d pairs · %.1f fps · %.1f ms mean skew", current.count,
            Double(max(0, current.count - 1)) / max(0.001, current.elapsed),
            current.skewSum * 1000 / Double(current.count))
      }
    } catch { fail(error) }
  }
  private func fail(_ error: Error) {
    timer?.cancel()
    timer = nil
    scan = nil
    adjust(false)
    wantsLock = false
    DispatchQueue.main.async {
      self.busy = false
      self.recording = false
      self.status = error.localizedDescription
    }
  }

  func session(_ session: ARSession, didFailWithError error: Error) {
    queue.async {
      guard self.tracked, !self.paused else { return }
      self.finish()
      DispatchQueue.main.async {
        self.ready = false
        self.status = error.localizedDescription
      }
    }
  }

  func session(_ session: ARSession, didUpdate frame: ARFrame) {
    guard let depth = frame.capturedDepthData else {
      statsLock.withLock { missingDepth += 1 }
      return
    }
    // Never queue a backlog of camera buffers during encoding or ZIP export.
    guard gate.wait(timeout: .now()) == .success else {
      statsLock.withLock { busyFrames += 1 }
      return
    }
    queue.async {
      defer { self.gate.signal() }
      guard self.tracked, !self.paused else { return }

      self.process(
        frame.capturedImage, depth: depth,
        rgb: CMTime(seconds: frame.timestamp, preferredTimescale: 1_000_000_000),
        time: CMTime(seconds: frame.capturedDepthDataTimestamp, preferredTimescale: 1_000_000_000),
        ar: frame)
    }
  }

  func dataOutputSynchronizer(
    _ synchronizer: AVCaptureDataOutputSynchronizer,
    didOutput collection: AVCaptureSynchronizedDataCollection
  ) {
    guard !tracked, !paused else { return }
    guard let d = collection.synchronizedData(for: depth) as? AVCaptureSynchronizedDepthData,
      let v = collection.synchronizedData(for: video) as? AVCaptureSynchronizedSampleBufferData,
      !d.depthDataWasDropped, !v.sampleBufferWasDropped,
      let pixel = CMSampleBufferGetImageBuffer(v.sampleBuffer)
    else {
      scan?.dropped += 1
      return
    }
    process(
      pixel, depth: d.depthData, rgb: CMSampleBufferGetPresentationTimeStamp(v.sampleBuffer),
      time: d.timestamp, ar: nil)
  }

  private func process(
    _ pixel: CVPixelBuffer, depth source: AVDepthData, rgb: CMTime, time: CMTime, ar: ARFrame?
  ) {
    autoreleasepool {
      let t = rgb.seconds
      let request = activeGeneration
      if rateStart == 0 {
        rateStart = t
        livePairs = 0
        liveRate = 0
      } else {
        livePairs += 1
        if t - rateStart >= 1 {
          liveRate = Double(livePairs) / (t - rateStart)
          rateStart = t
          livePairs = 0
        }
      }
      let preview = t - last >= 0.1
      guard preview || scan != nil else { return }
      do {
        let depthData =
          source.depthDataType == kCVPixelFormatType_DepthFloat32
          ? source : source.converting(toDepthDataType: kCVPixelFormatType_DepthFloat32)
        let r = try Reading(depthData.depthDataMap)
        let image = CIImage(cvPixelBuffer: pixel)
        if let scan, tracked || source.isDepthDataFiltered == depth.isFilteringEnabled {
          var settings: JSON = ["sourceDepthFourCC": source.depthDataType]
          if !tracked, let d = device {
            if scan.elapsed >= 1 && d.exposureMode != .locked { adjust(true) }
            settings["exposureSeconds"] = d.exposureDuration.seconds
            settings["iso"] = d.iso
            settings["lensPosition"] = d.lensPosition
            settings["exposureLocked"] = d.exposureMode == .locked
            settings["whiteBalanceLocked"] = d.whiteBalanceMode == .locked
          }
          try scan.add(
            r, depth: depthData, image: image, context: context, rgb: rgb, time: time, pixel: pixel,
            ar: ar, settings: settings)
          if preview && !tracked {
            let valid = r.validFraction >= 0.35 && (0.28...0.52).contains(r.distance ?? 0)
            sampler.sample(pixel) { [weak self] angle in
              DispatchQueue.main.async {
                guard let self, self.generation == request, self.recording else { return }
                self.ring.observe(valid ? angle : nil, time: t)
              }
            }
          }
        }
        if preview {
          last = t
          let heat = r.heat()
          var selfie: UIImage?
          if tracked {
            let small = image.transformed(by: CGAffineTransform(scaleX: 0.5, y: 0.5))
            if let cg = context.createCGImage(small, from: small.extent) {
              selfie = UIImage(cgImage: cg, scale: 1, orientation: .leftMirrored)
            }
          }
          let guide = scan?.guide
          let stage = scan.flatMap { $0.expressions ? Performance($0.elapsed) : nil }
          let hasFace =
            stage == nil
            || ar?.anchors.contains { ($0 as? ARFaceAnchor)?.isTracked == true } == true
          let progress = scan.map {
            "\(Int($0.elapsed))/\($0.limit)s · \($0.count) pairs"
              + ($0.elapsed > 1
                ? String(format: " · %.1f/s", Double($0.count - 1) / $0.elapsed) : "")
          }
          let useGuide = tracked
          let spoken = speak
          let resolution =
            (liveRate > 0 ? String(format: "%.1f pairs/s · ", liveRate) : "")
            + "\(CVPixelBufferGetWidth(pixel))×\(CVPixelBufferGetHeight(pixel)) RGB · \(r.w)×\(r.h) depth"
          DispatchQueue.main.async { [selfie] in
            guard self.generation == request else { return }
            if guide == nil && self.showRate {
              self.status = resolution
            }
            self.canRetry = false
            self.heat = heat
            self.selfie = selfie
            self.distance = r.distance
            self.ready = true
            if let guide, let progress {
              self.guide = guide
              self.progress = progress
              if let stage {
                self.performanceStage = stage
                self.status = (hasFace ? "" : "Face lost · ") + stage.display
                if spoken && self.spoken != stage.request {
                  self.voice.stop()
                  self.voice.play(stage.request, id: self.selectedVoice)
                  self.spoken = stage.request
                }
                return
              }
              if useGuide { self.status = guide.prompt }
              if useGuide && spoken { self.announce(guide, at: t) }
            }
          }
        }
        if let scan {
          if scan.count % 30 == 0,
            let free = try? scan.root.resourceValues(forKeys: [.volumeAvailableCapacityKey])
              .volumeAvailableCapacity,
            free < scan.size + 500_000_000
          {
            scan.info["storageLimitReached"] = true
            finish()
          } else if scan.elapsed >= Double(scan.limit) {
            finish()
          }
        }
      } catch { fail(error) }
    }
  }
}
