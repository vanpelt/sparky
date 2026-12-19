import AVFoundation
import SwiftUI

final class Viewfinder: UIView {
  override class var layerClass: AnyClass { AVCaptureVideoPreviewLayer.self }
}

struct CameraView: UIViewRepresentable {
  let session: AVCaptureSession
  func makeUIView(context: Context) -> Viewfinder {
    let view = Viewfinder()
    let layer = view.layer as! AVCaptureVideoPreviewLayer
    layer.videoGravity = .resizeAspectFill
    layer.session = session
    return view
  }
  func updateUIView(_ view: Viewfinder, context: Context) {}
}

@main struct Mugshot: App {
  @StateObject private var camera = Capture()
  @State private var expressions = false
  @State private var tracked = true
  @State private var limit = 60
  @AppStorage("spoken") private var spoken = true
  @AppStorage("mirror") private var mirror = true
  @State private var lock = true
  @State private var filtered = false
  @Environment(\.scenePhase) var phase

  @State private var showLibrary = false
  @State private var selected: ScanSource?
  private func open(_ url: URL?) {
    selected = url.map { ScanSource(url: $0) }
    camera.suspend { showLibrary = true }
  }
  private func modeButton(_ isTracked: Bool) -> some View {
    Button {
      expressions = false
      tracked = isTracked
      camera.start(tracked: isTracked)
    } label: {
      Label(isTracked ? "Tracked" : "Raw", systemImage: isTracked ? "faceid" : "camera.aperture")
        .font(.subheadline.bold()).frame(maxWidth: .infinity).padding(.vertical, 9)
        .foregroundStyle(!expressions && tracked == isTracked ? Color.black : Color.white)
        .background(
          !expressions && tracked == isTracked ? Color.mint : Color(white: 0.15),
          in: RoundedRectangle(cornerRadius: 12))
    }.buttonStyle(.plain).accessibilityAddTraits(
      !expressions && tracked == isTracked ? .isSelected : [])
  }

  var guidance: String {
    guard let z = camera.distance else { return "Face the camera" }
    let hint = z < 0.28 ? "Move back" : z > 0.52 ? "Move closer" : "In range"
    return "\(Int(min(z,99)*100)) cm  ·  \(hint)"
  }

  var body: some Scene {
    WindowGroup {
      if AVCaptureDevice.default(.builtInTrueDepthCamera, for: .video, position: .front) == nil {
        ScanLibrary(camera: camera, selected: nil, standalone: true).tint(.mint)
          .preferredColorScheme(.dark)
      } else {
        captureScreen
      }
    }
  }

  private var captureScreen: some View {
    VStack(spacing: 8) {
      HStack {
        Image("Mark").resizable().frame(width: 36, height: 36).clipShape(
          RoundedRectangle(cornerRadius: 9))
        Text("MUGSHOT").font(.headline.bold()).tracking(3)
        Spacer()
        Circle().fill(camera.recording ? .red : .mint).frame(width: 8)
        if camera.recording {
          Text(camera.progress).font(.caption.monospaced())
        } else {
          Button("Scans", systemImage: "photo.stack") { open(nil) }.disabled(camera.busy)
        }
      }
      if !camera.recording {
        HStack {
          modeButton(true)
          Button("Expressions") {
            if !tracked { camera.start(tracked: true) }
            tracked = true
            expressions = true
          }.font(.subheadline.bold()).frame(maxWidth: .infinity).padding(.vertical, 9)
            .foregroundStyle(expressions ? Color.black : .white)
            .background(
              expressions ? Color.mint : Color(white: 0.15),
              in: RoundedRectangle(cornerRadius: 12)
            )
            .accessibilityAddTraits(expressions ? .isSelected : [])
          modeButton(false)
        }.disabled(camera.busy)
        Text(
          expressions
            ? "Keep your head centered. Follow each cue immediately and move straight to the next. Say each sound once. Finish with 10 seconds of freestyle."
            : tracked
              ? "ARKit · Guided poses and face mesh. Speed favors more depth pairs. Detail favors larger color frames."
              : "AVFoundation · High-resolution color and depth. Start facing forward, then trace the ring with your nose."
        )
        .font(.caption).foregroundStyle(.secondary).frame(
          maxWidth: .infinity, alignment: .leading)
      }
      Color(white: 0.09).overlay {
        if tracked {
          if let selfie = camera.selfie {
            Image(uiImage: selfie).resizable().scaledToFill().scaleEffect(
              x: mirror ? -1 : 1, y: 1)
          }
        } else {
          CameraView(session: camera.session).scaleEffect(x: mirror ? 1 : -1, y: 1)
        }
      }.clipped().allowsHitTesting(false)
        .overlay {
          if tracked {
            Ellipse().stroke(
              .white.opacity(0.55), style: StrokeStyle(lineWidth: 1, dash: [6, 6])
            )
            .aspectRatio(0.74, contentMode: .fit).padding(36)
          } else {
            RawRing(ring: camera.recording ? camera.ring : Ring())
          }
        }
        .overlay(alignment: .topLeading) {
          Button {
            mirror.toggle()
          } label: {
            Image(systemName: "arrow.left.arrow.right")
              .foregroundStyle(mirror ? Color.mint : .white)
              .padding(12).background(.black.opacity(0.65), in: Circle())
          }.accessibilityLabel("Mirror video only").accessibilityValue(mirror ? "On" : "Off")
            .padding(8)
        }
        .overlay(alignment: .topTrailing) {
          if let image = camera.heat {
            Image(uiImage: image).resizable().scaledToFit().scaleEffect(
              x: tracked == mirror ? -1 : 1, y: 1
            ).frame(width: 90)
              .clipShape(RoundedRectangle(cornerRadius: 14)).padding(12)
          }
        }
        .overlay(alignment: .bottom) {
          if expressions, camera.recording, let stage = camera.performanceStage,
            let remaining = stage.countdown
          {
            VStack(spacing: 8) {
              HStack {
                Text(stage.phase == "ready" ? "Get ready" : "Freestyle").font(.title2.bold())
                Spacer()
                Text("\(Int(ceil(remaining)))s").font(.largeTitle.bold().monospacedDigit())
              }
              ProgressView(value: remaining, total: stage.phase == "ready" ? 2 : 10).tint(.mint)
            }.padding().background(.black.opacity(0.78), in: RoundedRectangle(cornerRadius: 18))
              .padding()
          } else {
            Text(guidance).bold().monospacedDigit().padding(12)
              .background(.black.opacity(0.7), in: Capsule()).padding()
          }
        }
        .clipShape(RoundedRectangle(cornerRadius: 28))
      HStack {
        if !camera.ready && !camera.canRetry && !camera.recording { ProgressView() }
        Text(
          !tracked && camera.recording
            ? "\(camera.ring.count)/\(Ring.sectors) · \(camera.ring.hint)" : camera.status
        ).font(.subheadline.bold()).multilineTextAlignment(.center)
      }
      if camera.canRetry && !camera.recording {
        Button("Retry camera") { camera.start(tracked: tracked) }
      }
      if tracked && !expressions && camera.recording {
        CoverageMap(guide: camera.guide, recording: camera.recording)
      }
      if !camera.recording {
        if tracked && spoken { VoiceOptions(camera: camera) }
        HStack {
          if tracked {
            Toggle("Speak cues", isOn: $spoken)
            Picker("Capture priority", selection: $camera.fastTracking) {
              Text("Speed").tag(true)
              Text("Detail").tag(false)
            }.pickerStyle(.menu).onChange(of: camera.fastTracking) { camera.start(tracked: true) }
          } else {
            Menu("Options") {
              Toggle("Filter recorded depth", isOn: $filtered)
              Toggle("Lock exposure & WB", isOn: $lock)
            }
            Text(filtered ? "Filtered" : "Unfiltered").font(.caption)
          }
          Spacer()
          if expressions {
            Text(Performance.clock).monospacedDigit()
          } else {
            Picker("Max duration", selection: $limit) {
              ForEach([15, 30, 45, 60], id: \.self) { s in Text("\(s)s").tag(s) }
            }.pickerStyle(.menu)
          }
        }.disabled(camera.busy)
      }
      Button {
        if camera.recording {
          camera.stop()
        } else {
          camera.begin(
            filtered: filtered, limit: expressions ? Performance.duration : limit, lock: lock,
            spoken: spoken, expressions: expressions)
        }
      } label: {
        Label(
          camera.recording ? "Stop & save" : "Start scan",
          systemImage: camera.recording ? "stop.fill" : "record.circle"
        )
        .font(.headline).frame(maxWidth: .infinity).padding()
        .background(camera.recording ? Color.red : .mint, in: Capsule()).foregroundStyle(.black)
      }.disabled(camera.busy || (!camera.ready && !camera.recording)).opacity(
        camera.ready || camera.recording ? 1 : 0.45)
      if let url = camera.result {
        HStack {
          Button("Preview scan", systemImage: "cube") { open(url) }
          Spacer()
          ShareLink(item: url) {
            Label("Share ZIP", systemImage: "square.and.arrow.up").bold()
          }
        }.padding(.vertical, 6)
      }
    }
    .padding().background(.black).preferredColorScheme(.dark).tint(.mint)
    .sheet(isPresented: $showLibrary, onDismiss: { camera.start(tracked: tracked) }) {
      ScanLibrary(camera: camera, selected: selected)
    }
    .onAppear { if !showLibrary { camera.start(tracked: tracked) } }
    .onChange(of: phase) { _, value in
      UIApplication.shared.isIdleTimerDisabled = value == .active
      if value == .background { camera.stop() }
    }
  }
}
