import AVFoundation
import CoreImage
import SwiftUI

struct PairingCode: View {
  let ticket: MonitorTicket
  var body: some View {
    VStack(spacing: 8) {
      if let qr = CIFilter(
        name: "CIQRCodeGenerator",
        parameters: ["inputMessage": Data(ticket.code.utf8), "inputCorrectionLevel": "M"])?
        .outputImage,
        let cg = CIContext().createCGImage(qr, from: qr.extent)
      {
        Image(uiImage: UIImage(cgImage: cg)).interpolation(.none).resizable().scaledToFit()
          .padding(14).background(.white, in: RoundedRectangle(cornerRadius: 12))
      }
      Text("On Duo, open Remote monitor and scan this code.").font(.subheadline)
        .multilineTextAlignment(.center)
    }.padding()
  }
}

private struct CodeCamera: UIViewRepresentable {
  let found: (MonitorTicket) -> Void
  let problem: (String) -> Void
  final class Reader: NSObject, AVCaptureMetadataOutputObjectsDelegate {
    let session = AVCaptureSession()
    let queue = DispatchQueue(label: "Mugshot.code")
    let parent: CodeCamera
    var active = true
    init(_ parent: CodeCamera) { self.parent = parent }
    func start() {
      AVCaptureDevice.requestAccess(for: .video) { [weak self] granted in
        guard let self else { return }
        self.queue.async {
          guard self.active else { return }
          guard granted,
            let camera = AVCaptureDevice.default(
              .builtInWideAngleCamera, for: .video, position: .back),
            let input = try? AVCaptureDeviceInput(device: camera), self.session.canAddInput(input)
          else {
            self.fail("Allow camera access in Settings to scan the code.")
            return
          }
          self.session.addInput(input)
          let output = AVCaptureMetadataOutput()
          guard self.session.canAddOutput(output) else {
            self.fail("QR scanning unavailable.")
            return
          }
          self.session.addOutput(output)
          output.setMetadataObjectsDelegate(self, queue: self.queue)
          output.metadataObjectTypes = [.qr]
          self.session.startRunning()
        }
      }
    }
    func fail(_ text: String) { DispatchQueue.main.async { self.parent.problem(text) } }
    func metadataOutput(
      _ output: AVCaptureMetadataOutput, didOutput objects: [AVMetadataObject],
      from connection: AVCaptureConnection
    ) {
      guard active else { return }
      for case let qr as AVMetadataMachineReadableCodeObject in objects {
        guard let code = qr.stringValue, let ticket = MonitorTicket(code) else { continue }
        active = false
        session.stopRunning()
        DispatchQueue.main.async { self.parent.found(ticket) }
        break
      }
    }
  }
  func makeCoordinator() -> Reader { Reader(self) }
  func makeUIView(context: Context) -> Viewfinder {
    let view = Viewfinder()
    let layer = view.layer as! AVCaptureVideoPreviewLayer
    layer.session = context.coordinator.session
    layer.videoGravity = .resizeAspectFill
    context.coordinator.start()
    return view
  }
  func updateUIView(_ view: Viewfinder, context: Context) {}
  static func dismantleUIView(_ view: Viewfinder, coordinator: Reader) {
    coordinator.queue.async {
      coordinator.active = false
      coordinator.session.stopRunning()
    }
  }
}

private struct MonitorGuides: View {
  let frame: ViewfinderFrame
  var body: some View {
    GeometryReader { geo in
      let w = geo.size.width
      let h = geo.size.height
      let eyeMode = frame.kind == "Eye detail"
      let mouth = frame.kind == "Mouth"
      let centered = eyeMode && frame.alignment.isEmpty && frame.eyes.count == 2
      let color: Color = centered ? .mint : .white
      ZStack {
        if eyeMode || mouth {
          RoundedRectangle(cornerRadius: w * 0.10)
            .stroke(color, style: StrokeStyle(lineWidth: 2.5, dash: [8, 5]))
            .frame(width: w * 0.72, height: h * 0.22)
            .position(x: w / 2, y: h * (eyeMode ? 0.43 : 0.58))
          if eyeMode {
            Path { p in
              p.move(to: CGPoint(x: w * 0.14, y: h * 0.43))
              p.addLine(to: CGPoint(x: w * 0.86, y: h * 0.43))
            }
            .stroke(color.opacity(0.8), lineWidth: 1)
            ForEach(frame.eyes.indices, id: \.self) { i in
              let point = frame.eyes[i]
              if point.count == 2 {
                Circle().stroke(centered ? Color.mint : .yellow, lineWidth: 3)
                  .frame(width: 23, height: 23).position(x: w * point[0], y: h * point[1])
              }
            }
          }
        } else {
          Ellipse().stroke(.white, style: StrokeStyle(lineWidth: 2, dash: [8, 5]))
            .frame(width: w * 0.74, height: h * 0.78).position(x: w / 2, y: h * 0.46)
        }
      }.shadow(color: .black.opacity(0.9), radius: 2)
    }.allowsHitTesting(false)
  }
}

struct RemoteMonitor: View {
  @StateObject private var link = MonitorLink()
  @State private var frame: ViewfinderFrame?
  @State private var image: UIImage?
  @State private var scanning = true
  @State private var mirror = true
  @State private var guides = true
  @State private var cameraError = ""
  @State private var saved = false
  @State private var saving = false
  @State private var idleBefore = false
  @State private var lastFrame = Date.distantPast
  @Environment(\.dismiss) private var dismiss
  @Environment(\.scenePhase) private var phase
  var body: some View {
    NavigationStack {
      VStack(spacing: 12) {
        if saved {
          ContentUnavailableView(
            "Saved on camera phone", systemImage: "checkmark.circle",
            description: Text("Open Saved scans on the camera phone to share your ZIP."))
        } else if !link.problem.isEmpty || !cameraError.isEmpty {
          ContentUnavailableView(
            "Monitor offline", systemImage: "wifi.slash",
            description: Text(cameraError.isEmpty ? link.problem : cameraError))
          Button("Pair again") {
            link.stop()
            cameraError = ""
            scanning = true
            saving = false
          }.buttonStyle(.borderedProminent)
        } else if scanning {
          Text("On the camera phone, open a photo pass and tap Link monitor.")
            .multilineTextAlignment(.center)
          Color.black.overlay {
            CodeCamera { ticket in
              scanning = false
              link.join(ticket)
            } problem: {
              cameraError = $0
            }
          }.clipShape(RoundedRectangle(cornerRadius: 22))
          Label("Scan the code on the camera phone", systemImage: "qrcode.viewfinder").font(
            .subheadline)
        } else if saving {
          ProgressView("Saving on camera phone…")
        } else if let frame, let image, link.connected {
          HStack {
            Text(frame.lens).bold()
            if frame.kind == "Eye detail" || frame.kind == "Mouth" { Text("~\(frame.distance) cm") }
            Spacer()
            Text("\(frame.count)/\(frame.total) photos").monospacedDigit()
          }.font(.subheadline)
          Image(uiImage: image).resizable().scaledToFit()
            .overlay { if guides { MonitorGuides(frame: frame) } }
            .scaleEffect(x: mirror ? -1 : 1, y: 1)
            .clipShape(RoundedRectangle(cornerRadius: 18))
            .frame(maxWidth: .infinity, maxHeight: .infinity)
          TimelineView(.periodic(from: .now, by: 0.5)) { clock in
            if clock.date.timeIntervalSince(lastFrame) > 2 {
              Label("Preview delayed", systemImage: "wifi.exclamationmark").foregroundStyle(.yellow)
            } else {
              controls(frame)
            }
          }
        } else {
          ProgressView(link.connected ? "Waiting for preview…" : "Connecting to camera…")
        }
      }.padding().navigationTitle("Remote monitor").navigationBarTitleDisplayMode(.inline)
        .toolbar {
          ToolbarItem(placement: .cancellationAction) { Button("Close") { dismiss() } }
          if link.connected && !saved {
            ToolbarItemGroup(placement: .primaryAction) {
              Button {
                mirror.toggle()
              } label: {
                Image(systemName: "arrow.left.arrow.right").foregroundStyle(
                  mirror ? Color.mint : .secondary)
              }.accessibilityLabel("Mirror preview")
              Button {
                guides.toggle()
              } label: {
                Image(systemName: "viewfinder").foregroundStyle(guides ? Color.mint : .secondary)
              }.accessibilityLabel("Framing guides")
            }
          }
        }
    }
    .preferredColorScheme(.dark).tint(.mint)
    .onAppear {
      idleBefore = UIApplication.shared.isIdleTimerDisabled
      UIApplication.shared.isIdleTimerDisabled = true
      link.onFrame = { packet in
        if packet.jpeg.isEmpty && packet.cue == "Saving" {
          saving = true
          return
        }
        if packet.jpeg.isEmpty && packet.cue == "Saved" {
          saved = true
          link.stop()
          return
        }
        guard let preview = UIImage(data: packet.jpeg) else { return }
        saving = false
        lastFrame = Date()
        frame = packet
        image = preview
      }
      link.onClose = {
        frame = nil
        image = nil
      }
    }
    .onChange(of: phase) { _, value in
      if value == .background { link.stop("Session ended. Scan a new code.") }
    }
    .onDisappear {
      link.onFrame = nil
      link.onClose = nil
      link.stop()
      UIApplication.shared.isIdleTimerDisabled = idleBefore
    }
  }
  @ViewBuilder private func controls(_ f: ViewfinderFrame) -> some View {
    VStack(spacing: 10) {
      if f.kind == "Eye detail" {
        Text(f.alignment.isEmpty ? "Both eyes in frame" : f.alignment)
          .foregroundStyle(f.alignment.isEmpty ? Color.mint : .yellow).bold()
      }
      Text(f.cue).font(.headline).multilineTextAlignment(.center)
      if !f.running && f.count == 0 {
        Picker(
          "Pass",
          selection: Binding(
            get: { f.kind },
            set: { value in
              switch value {
              case "Portrait": link.command(.portrait)
              case "Eye detail": link.command(.eyes)
              case "Mouth": link.command(.mouth)
              case "Head": link.command(.head)
              default: break
              }
            })
        ) {
          ForEach(RearPass.Kind.allCases, id: \.self) { Text($0.rawValue).tag($0.rawValue) }
        }.pickerStyle(.segmented)
        if f.teleAvailable && (f.kind == "Eye detail" || f.kind == "Mouth") {
          LensPicker(wide: Binding(get: { f.wide }, set: { link.command($0 ? .wide : .tele) }))
        }
      }
      HStack {
        if f.count < f.total {
          Button(f.running ? "Pause" : f.count > 0 ? "Resume" : "Start photo pass") {
            link.command(f.running ? .pause : .start)
          }.buttonStyle(.borderedProminent)
        }
        if !f.running && f.count > 0 {
          Button("Save on camera") {
            saving = true
            link.command(.save)
          }.buttonStyle(.bordered)
        }
      }.controlSize(.large)
    }
  }
}

struct LensPicker: View {
  @Binding var wide: Bool
  var body: some View {
    Picker("Lens", selection: $wide) {
      Text("Telephoto").tag(false)
      Text("2× Wide").tag(true)
    }.pickerStyle(.segmented)
  }
}
