import AVFoundation
import SwiftUI

// Directions label the requested pose. No face transforms are inferred.
private let standardPoses = [
  "Look straight ahead", "A little to your left", "Turn slowly to your left", "Turn to center",
  "A little to your right", "Turn slowly to your right", "Turn to center",
  "Lift your chin slightly", "Lower your chin slightly",
]

final class RearPass: NSObject, ObservableObject, AVCapturePhotoCaptureDelegate {
  let session = AVCaptureSession()
  private let output = AVCapturePhotoOutput()
  private let queue = DispatchQueue(label: "Mugshot.rear", qos: .userInitiated)
  private let voice = CueVoice()
  private let pack = CueVoice.selected()
  private var work: Task<Void, Never>?
  private var token: Int64?
  private var records = [JSON]()
  enum Kind: String, CaseIterable {
    case portrait = "Portrait"
    case eyes = "Eye detail"
    case mouth = "Mouth"
    case head = "Head"
  }
  @Published var kind = Kind.portrait
  @Published var lens = ""
  let teleAvailable =
    AVCaptureDevice.default(.builtInTelephotoCamera, for: .video, position: .back) != nil
  @Published var useWide = false
  @MainActor func stream(to link: MonitorLink?) {
    monitor.queue.sync {
      guard let link else {
        self.monitor.stream = nil
        return
      }
      self.monitor.stream = { [weak self, weak link] jpeg, eyes in
        DispatchQueue.main.async {
          guard let self, let link, link.connected, self.ready, !self.packaging, self.result == nil
          else { return }
          link.push(
            ViewfinderFrame(
              jpeg: jpeg, kind: self.kind.rawValue, lens: self.lens, distance: self.closeDistance,
              cue: self.status, alignment: self.alignment, eyes: eyes, count: self.count,
              total: self.poses.count, running: self.running, teleAvailable: self.teleAvailable,
              wide: self.useWide))
        }
      }
    }
  }
  @MainActor func remote(_ action: MonitorAction, source: URL?) {
    guard ready, !packaging, result == nil else { return }
    switch action {
    case .pause: pause()
    case .start: begin()
    case .save: if !running && count > 0 { save(source) }
    default:
      guard !running, count == 0 else { return }
      switch action {
      case .portrait: kind = .portrait
      case .eyes: kind = .eyes
      case .mouth: kind = .mouth
      case .head: kind = .head
      case .wide: useWide = true
      case .tele: if teleAvailable { useWide = false }
      default: break
      }
    }
  }
  @Published var closeDistance = 60
  @Published var alignment = "Center both eyes"
  private var stable = 0, lastCheck = 0.0
  private let monitor = EyeMonitor()
  private let video = AVCaptureVideoDataOutput()
  private var device: AVCaptureDevice?
  private var exposure: JSON = [:]
  var eyes: Bool { kind == .eyes }
  var poses: [String] {
    switch kind {
    case .portrait: return standardPoses
    case .eyes:
      return [
        "Look straight ahead", "Bring your left eye forward", "Bring your right eye forward",
        "Close both eyes",
      ]
    case .mouth: return ["Relax your mouth", "Smile and show your teeth", "Open your jaw wide"]
    case .head:
      return [
        "Show your left ear", "Show your right ear", "Show your hairline",
        "Show the back of your head",
      ]
    }
  }
  private let staging = FileManager.default.temporaryDirectory.appendingPathComponent(
    UUID().uuidString)
  private let folder = "rear/" + UUID().uuidString
  @Published var status = "Connecting to main camera…"
  @Published var ready = false
  @Published var running = false
  @Published var packaging = false
  @Published var count = 0
  @Published var result: URL?

  private var videoCalibration: JSON?
  func setup() {
    ready = false
    switch AVCaptureDevice.authorizationStatus(for: .video) {
    case .notDetermined:
      AVCaptureDevice.requestAccess(for: .video) { [weak self] _ in
        DispatchQueue.main.async { self?.setup() }
      }
      return
    case .authorized: break
    default:
      status = "Enable camera access for Mugshot in Settings."
      return
    }
    alignment = "Center both eyes"
    stable = 0
    status = "Connecting to camera…"
    let detail = eyes || kind == .mouth
    let tele = detail && !useWide
    let checkEyes = eyes
    videoCalibration = nil
    monitor.queue.sync {
      monitor.detectEyes = checkEyes
      monitor.report = { [weak self] cue, time, calibration in
        DispatchQueue.main.async {
          guard let self, self.ready else { return }
          self.videoCalibration = calibration
          guard self.eyes else { return }
          self.alignment = cue
          self.stable = cue.isEmpty ? (time - self.lastCheck < 0.6 ? self.stable + 1 : 1) : 0
          self.lastCheck = time
        }
      }
    }
    queue.async {
      do {
        self.session.stopRunning()
        let long =
          tele
          ? AVCaptureDevice.default(.builtInTelephotoCamera, for: .video, position: .back) : nil
        guard
          let camera = long
            ?? AVCaptureDevice.default(.builtInWideAngleCamera, for: .video, position: .back)
        else { throw Failure("Camera unavailable") }
        let input = try AVCaptureDeviceInput(device: camera)
        self.session.beginConfiguration()
        do {
          defer { self.session.commitConfiguration() }
          for input in self.session.inputs { self.session.removeInput(input) }
          for output in self.session.outputs { self.session.removeOutput(output) }
          self.session.sessionPreset = .photo
          guard self.session.canAddInput(input) else { throw Failure("Cannot open camera") }
          self.session.addInput(input)
          guard self.session.canAddOutput(self.output) else {
            throw Failure("Photo output unavailable")
          }
          self.session.addOutput(self.output)
          if checkEyes || self.session.canAddOutput(self.video) {
            guard self.session.canAddOutput(self.video) else {
              throw Failure("Eye guidance unavailable. Try 2× wide.")
            }
            self.video.alwaysDiscardsLateVideoFrames = true
            self.video.setSampleBufferDelegate(self.monitor, queue: self.monitor.queue)
            self.session.addOutput(self.video)
            if let c = self.video.connection(with: .video),
              c.isCameraIntrinsicMatrixDeliverySupported
            {
              c.isCameraIntrinsicMatrixDeliveryEnabled = true
            }
          }
          self.output.maxPhotoQualityPrioritization = .quality
          if let best = camera.activeFormat.supportedMaxPhotoDimensions.max(by: {
            $0.width * $0.height < $1.width * $1.height
          }) {
            self.output.maxPhotoDimensions = best
          }
          try camera.lockForConfiguration()
          defer { camera.unlockForConfiguration() }
          camera.videoZoomFactor =
            detail && long == nil ? min(2, camera.maxAvailableVideoZoomFactor) : 1
          if camera.isFocusModeSupported(.continuousAutoFocus) {
            camera.focusMode = .continuousAutoFocus
          }
        }
        self.session.startRunning()
        guard self.session.isRunning, self.output.availablePhotoCodecTypes.contains(.jpeg) else {
          throw Failure("Camera unavailable. Close and try again.")
        }
        try FileManager.default.createDirectory(
          at: self.staging.appendingPathComponent(self.folder), withIntermediateDirectories: true)
        let distance = max(
          long == nil ? 45 : 75, Int(ceil(Double(camera.minimumFocusDistance) / 10)) + 12)
        DispatchQueue.main.async {
          self.device = camera
          self.closeDistance = distance
          self.lens = long != nil ? "Telephoto" : camera.videoZoomFactor >= 2 ? "2× wide" : "Wide"
          self.ready = true
          self.status = "Frame your face, then start"
        }
      } catch { DispatchQueue.main.async { self.status = error.localizedDescription } }
    }
  }

  @MainActor private var aligned: Bool {
    stable >= 3 && ProcessInfo.processInfo.systemUptime - lastCheck < 0.6
  }
  @MainActor private func awaitEyes() async throws {
    let start = ProcessInfo.processInfo.systemUptime
    var next = start
    while !aligned {
      try Task.checkCancellation()
      let now = ProcessInfo.processInfo.systemUptime
      if now - start > 22 { throw Failure("Check framing and light. Try 2× wide or resume.") }
      if now >= next {
        try await play(alignment.isEmpty ? "Hold still" : alignment)
        next = now + 3
      }
      try await Task.sleep(for: .milliseconds(160))
    }
  }

  @MainActor func play(_ line: String) async throws {
    status = line
    voice.play(line, id: pack)
    try await Task.sleep(for: .milliseconds(140))
    while voice.isSpeaking { try await Task.sleep(for: .milliseconds(70)) }
  }

  @MainActor func begin() {
    guard ready, !running, !packaging, count < poses.count else { return }
    running = true
    schedule(delay: 4)
  }
  @MainActor private func schedule(delay: Int) {
    work = Task {
      do {
        if delay > 0 {
          status = "Take your position…"
          try await Task.sleep(for: .seconds(delay))
        }
        if eyes {
          try await awaitEyes()
          if count == 0 { try await play("Both eyes in frame") }
        }
        try await play(poses[count])
        try await Task.sleep(for: .milliseconds(kind == .head ? 3500 : 1500))
        repeat {
          if eyes { try await awaitEyes() }
          try await play("Hold")
          try await Task.sleep(for: .milliseconds(750))
        } while eyes && !aligned
        try Task.checkCancellation()
        guard running, session.isRunning, let connection = output.connection(with: .video),
          connection.isActive
        else { throw Failure("Camera interrupted. Resume to retry.") }
        if connection.isVideoRotationAngleSupported(90) { connection.videoRotationAngle = 90 }
        let settings = AVCapturePhotoSettings(format: [AVVideoCodecKey: AVVideoCodecType.jpeg])
        settings.maxPhotoDimensions = output.maxPhotoDimensions
        settings.photoQualityPrioritization = .quality
        if let device {
          let g = device.deviceWhiteBalanceGains
          exposure = [
            "lens": device.deviceType == .builtInTelephotoCamera ? "telephoto" : "wide",
            "zoomFactor": device.videoZoomFactor,
            "whiteBalanceGains": [g.redGain, g.greenGain, g.blueGain],
            "lensPosition": device.lensPosition, "iso": device.iso,
            "exposureDuration": device.exposureDuration.seconds,
          ]
        }
        exposure["previewCalibration"] = videoCalibration
        token = settings.uniqueID
        status = "Hold · capturing"
        output.capturePhoto(with: settings, delegate: self)
        try await Task.sleep(for: .seconds(12))
        if token == settings.uniqueID {
          pause()
          status = "Capture timed out. Resume to retry."
        }
      } catch is CancellationError {} catch {
        pause()
        status = error.localizedDescription
      }
    }
  }

  func photoOutput(
    _ output: AVCapturePhotoOutput, didFinishProcessingPhoto photo: AVCapturePhoto, error: Error?
  ) {
    let id = photo.resolvedSettings.uniqueID
    let data = photo.fileDataRepresentation()
    let stamp = photo.timestamp.seconds
    let size = photo.resolvedSettings.photoDimensions
    let meta = photo.metadata
    let cal = photo.cameraCalibrationData.map(calibration)
    let detection = data.flatMap(PhotoVision.photo)
    let crops =
      monitor.queue.sync(execute: { monitor.detectEyes })
      ? data.flatMap { detection?.crops($0) } ?? [:] : [:]
    DispatchQueue.main.async {
      guard self.token == id, self.running else { return }
      self.work?.cancel()
      self.token = nil
      do {
        if let error { throw error }
        guard let data else { throw Failure("Missing JPEG. Resume to retry.") }
        if self.eyes && detection?.valid != true {
          self.status = "Eyes outside frame · Retrying"
          self.stable = 0
          self.schedule(delay: 1)
          return
        }
        let path = self.folder + String(format: "/%03d.jpg", self.count + 1)
        try data.write(to: self.staging.appendingPathComponent(path), options: .atomic)
        var entry: JSON = [
          "path": path, "requestedPose": self.poses[self.count], "size": [size.width, size.height],
        ]
        entry.merge(self.exposure) { _, new in new }
        if let exif = meta[kCGImagePropertyExifDictionary as String] as? JSON {
          entry["focalLengthMM"] = exif[kCGImagePropertyExifFocalLength as String]
          entry["focalLength35mm"] = exif[kCGImagePropertyExifFocalLenIn35mmFilm as String]
          if let iso = (exif[kCGImagePropertyExifISOSpeedRatings as String] as? [NSNumber])?.first {
            entry["iso"] = iso
          }
          if let duration = exif[kCGImagePropertyExifExposureTime as String] {
            entry["exposureDuration"] = duration
          }
        }
        entry["orientation"] = meta[kCGImagePropertyOrientation as String]
        entry["calibration"] = cal
        entry["faceLandmarks"] = detection?.points
        if self.eyes {
          entry["bothEyesInFrame"] = true
          var paths = [String: String]()
          for (eye, bytes) in crops {
            let cropPath = String(path.dropLast(4)) + "-" + eye + ".png"
            try bytes.write(to: self.staging.appendingPathComponent(cropPath), options: .atomic)
            paths[eye] = cropPath
          }
          entry["eyeCrops"] = paths
        }
        if self.kind == .mouth || self.eyes {
          entry["requestedExpression"] =
            self.eyes ? (self.count == 3 ? "eyesClosed" : "neutral") : self.poses[self.count]
        }
        if stamp.isFinite { entry["cameraSeconds"] = stamp }
        self.records.append(entry)
        self.count += 1
        if self.count == self.poses.count {
          self.running = false
          self.status = "Photo pass complete. Save your bundle."
          self.voice.play("All angles captured. You can save now.", id: self.pack)
        } else {
          self.schedule(delay: 0)
        }
      } catch {
        self.pause()
        self.status = error.localizedDescription
      }
    }
  }

  @MainActor func pause() {
    work?.cancel()
    token = nil
    voice.stop()
    if running { status = "Paused" }
    running = false
  }
  @MainActor func close() {
    pause()
    stopAndCleanUp()
  }
  private func stopAndCleanUp() {
    queue.async {
      self.session.stopRunning()
      try? FileManager.default.removeItem(at: self.staging)
    }
  }
  @MainActor func save(_ source: URL?) {
    guard count > 0, !packaging, result == nil else { return }
    pause()
    packaging = true
    status = "Adding photos to a new ZIP…"
    var manifest: JSON = [
      "camera": "rear",
      "landmarkCoordinates":
        "Upright image after EXIF orientation, normalized XY from top left. Eye labels are anatomical. White balance gains are sampled RGB before shutter.",
      "photos": records, "plannedPhotos": poses.count, "complete": count == poses.count,
      "purpose": eyes ? "eyeDetail" : kind.rawValue.lowercased(),
      "synchronized": false, "poseLabels": "Spoken requests only. No pose measurements.",
    ]
    manifest["source"] = source?.lastPathComponent
    do {
      if source == nil {
        try writePhotoMetadata(in: staging)
      }
      try json(manifest).write(
        to: staging.appendingPathComponent(folder + "/manifest.json"), options: .atomic)
      package(source)
    } catch {
      packaging = false
      status = error.localizedDescription
    }
  }

  private func package(_ source: URL?) {
    queue.async {
      do {

        var url = Scan.documents.appendingPathComponent(
          "Mugshot-Photos-" + UUID().uuidString + ".zip")
        try archive(self.staging, to: url, addingTo: source)
        var values = URLResourceValues()
        values.isExcludedFromBackup = true
        try url.setResourceValues(values)
        self.session.stopRunning()
        DispatchQueue.main.async {
          self.result = url
          self.packaging = false
          self.status = "Saved a new ZIP with \(self.count) photos"
        }
      } catch {
        DispatchQueue.main.async {
          self.packaging = false
          self.status = error.localizedDescription
        }
      }
    }
  }
}

struct RearView: View {
  let source: ScanSource?
  let saved: (URL) -> Void
  @StateObject private var pass = RearPass()
  @StateObject private var link = MonitorLink()
  @State private var pairing = false
  @State private var idleBefore = false
  @Environment(\.dismiss) var dismiss
  @Environment(\.scenePhase) var phase
  @State private var discard = false
  var body: some View {
    NavigationStack {
      VStack(spacing: 14) {
        Text("\(pass.count) / \(pass.poses.count) photos").font(.headline.monospacedDigit())
        Color.black.overlay {
          if pairing {
            if let ticket = link.ticket {
              PairingCode(ticket: ticket)
            } else {
              ProgressView("Preparing local connection…")
            }
          } else if pass.result == nil {
            CameraView(session: pass.session)
          } else {
            Image(systemName: "checkmark.circle.fill").font(.system(size: 64)).foregroundStyle(
              .mint)
          }
        }.clipped().allowsHitTesting(false)
        if !link.problem.isEmpty { Text(link.problem).font(.caption).foregroundStyle(.yellow) }
        Text(pass.status).font(.headline).multilineTextAlignment(.center)
        if let url = pass.result {
          ShareLink(item: url) {
            Label(
              source == nil ? "Share photo ZIP" : "Share combined ZIP",
              systemImage: "square.and.arrow.up")
          }
        } else if !pass.packaging && !pairing {
          if pass.count == 0 && !pass.running {
            Picker("Photo pass", selection: $pass.kind) {
              ForEach(RearPass.Kind.allCases, id: \.self) { Text($0.rawValue).tag($0) }
            }.pickerStyle(.segmented).disabled(!pass.ready).onChange(of: pass.kind) { pass.setup() }
            if pass.teleAvailable && (pass.eyes || pass.kind == .mouth) {
              LensPicker(wide: $pass.useWide).disabled(!pass.ready).onChange(of: pass.useWide) {
                pass.setup()
              }
            }
          }
          if pass.eyes || pass.kind == .mouth {
            Text("\(pass.lens) · Start around \(pass.closeDistance) cm away").font(
              .subheadline.bold())
            if pass.eyes {
              Text(pass.alignment.isEmpty ? "Both eyes in frame" : pass.alignment).foregroundStyle(
                pass.alignment.isEmpty ? Color.mint : .yellow)
            }
          }
          Text(
            pass.eyes
              ? "Use diffuse light. Keep both eyes in view. Angle each eye toward the lens in turn, then close both eyes when prompted."
              : "Mount the phone at eye height in diffuse light. Follow the voice after four seconds and stay still after each Hold."
          )
          .font(.subheadline).foregroundStyle(.secondary)
          if pass.count < pass.poses.count {
            Button(pass.running ? "Pause" : pass.count == 0 ? "Start photo pass" : "Resume") {
              if pass.running { pass.pause() } else { pass.begin() }
            }.buttonStyle(.borderedProminent).disabled(!pass.ready)
          }
          if !pass.running && pass.count > 0 {
            Button(source == nil ? "Save photo bundle" : "Save with scan") {
              pass.save(source?.url)
            }.buttonStyle(.bordered)
          }
        }
      }.padding().navigationTitle(source == nil ? "New photo bundle" : "Rear photos")
        .navigationBarTitleDisplayMode(.inline)
        .toolbar {
          ToolbarItem(placement: .topBarLeading) {
            Button(pass.result == nil ? "Close" : "Done") {
              pass.pause()
              if pass.count > 0 && pass.result == nil { discard = true } else { dismiss() }
            }.disabled(pass.packaging)
          }
          if pass.result == nil && !pass.packaging {
            ToolbarItem(placement: .topBarTrailing) {
              Button(link.connected ? "Disconnect" : pairing ? "Cancel link" : "Link monitor") {
                if link.connected || pairing {
                  pairing = false
                  link.stop()
                } else {
                  pairing = true
                  link.host()
                }
              }.disabled(!pairing && !link.connected && (!pass.ready || pass.running))
            }
          }
        }
        .confirmationDialog(
          "Discard unsaved photos?", isPresented: $discard, titleVisibility: .visible
        ) {
          Button("Discard photos", role: .destructive) { dismiss() }
        }
    }
    .interactiveDismissDisabled()
    .onAppear {
      idleBefore = UIApplication.shared.isIdleTimerDisabled
      UIApplication.shared.isIdleTimerDisabled = true
      let original = source?.url
      let camera = pass
      link.onAction = { [weak camera] action in camera?.remote(action, source: original) }
      link.onClose = { [weak camera] in
        camera?.stream(to: nil)
        camera?.pause()
      }
      pass.setup()
    }
    .onChange(of: link.connected) { _, active in
      if active {
        pairing = false
        pass.stream(to: link)
      }
    }
    .onChange(of: link.problem) { _, message in if !message.isEmpty { pairing = false } }
    .onChange(of: pass.packaging) { _, busy in
      if busy { link.saving() }
    }
    .onChange(of: pass.result) { _, url in
      if let url {
        link.acknowledgeSave()
        saved(url)
      }
    }
    .onChange(of: phase) { _, p in
      if p != .active { pass.pause() }
      if p == .background {
        pairing = false
        link.stop()
      }
    }
    .onDisappear {
      link.stop()
      pass.close()
      UIApplication.shared.isIdleTimerDisabled = idleBefore
    }
  }
}
