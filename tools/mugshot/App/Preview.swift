import SceneKit
import SwiftUI

extension ScanReader {
  func object(_ path: String) throws -> JSON {
    guard let dict = try JSONSerialization.jsonObject(with: data(path)) as? JSON else {
      throw Failure("Invalid scan metadata")
    }
    return dict
  }
}

struct ScanSource: Identifiable, Hashable {
  let url: URL
  var id: URL { url }
}

private struct PreviewData {
  let reader: ScanReader
  let secondsPerFrame: Double
  let count: Int
  let size: [Int]
  let mode: String
  let photos: [String]
  let summary: String
  init(_ url: URL) throws {
    let reader = try ScanReader(url)
    self.reader = reader
    let info = try reader.object("metadata.json")
    photos = reader.rearPhotos
    if info["sessionType"] as? String == "photos" {
      guard !photos.isEmpty else { throw Failure("No photos in this bundle") }
      count = 0
      secondsPerFrame = 0
      size = []
      mode = "Photos"
      summary = "\(reader.photoTitle) · \(photos.count) photos"
      return
    }
    guard let n = info["frames"] as? Int, (1...65000).contains(n),
      let dims = info["depthSize"] as? [Int], dims.count == 2,
      dims.allSatisfy({ (1...4096).contains($0) })
    else { throw Failure("Missing scan dimensions") }
    secondsPerFrame = 1 / min(60, max(1, info["pairsPerSecond"] as? Double ?? 30))
    count = n
    size = dims
    mode = info["mode"] as? String ?? "AVFoundation"
    var line = "\(mode) · \(n) pairs · \(dims[0])×\(dims[1]) depth"
    if let coverage = try? reader.object("coverage.json"),
      let regions = coverage["regions"] as? [JSON]
    {
      line += "\n\(regions.filter{$0["complete"] as? Bool == true}.count)/\(regions.count) angles"
    }
    summary = line
  }

  func load(_ number: Int, mode: Int, filter: DepthFilter) throws -> FramePreview {
    if mode == 2 || count == 0 {
      guard photos.indices.contains(number - 1),
        let image = UIImage(data: try reader.data(photos[number - 1]))
      else { throw Failure("Photo unavailable") }
      return FramePreview(image: image, scene: nil, note: "Rear camera · reference only")
    }
    let base = String(format: "frames/%06d", number)
    let side = try reader.object(base + ".json")
    var note = side["filtered"] as? Bool == true ? "Recorded filtered" : "Recorded unfiltered"
    if let cue = side["expressionCue"] as? String { note = cue }
    if let y = side["yawDegrees"] as? Double, let p = side["pitchDegrees"] as? Double {
      note += String(format: " · Yaw %.0f° · Pitch %.0f°", y, p)
    }
    if mode == 0 {
      guard let cg = UIImage(data: try reader.data(base + ".jpg"))?.cgImage else {
        throw Failure("Missing color frame")
      }
      return FramePreview(
        image: UIImage(cgImage: cg, scale: 1, orientation: .right),
        scene: nil, note: note)
    }
    let cal = try reader.object(side["calibration"] as? String ?? "calibration.json")
    guard let k = cal["K"] as? [[Float]], k.count == 3, k.allSatisfy({ $0.count == 3 }),
      let ref = cal["referenceSize"] as? [Float], ref.count == 2, k[0][0] > 0, k[1][1] > 0
    else { throw Failure("No depth calibration for this frame") }
    let pixels = try reader.data(base + ".depth.f32")
    let w = size[0]
    let h = size[1]
    guard pixels.count == w * h * 4 else { throw Failure("Invalid depth size") }
    var points = [SCNVector3]()
    var colors = [Float]()
    try filter.apply(pixels, width: w, height: h).withUnsafeBytes { raw in
      let z = raw.bindMemory(to: Float.self)
      var center = [Float]()
      for y in h * 4 / 10..<h * 6 / 10 {
        for x in w * 4 / 10..<w * 6 / 10 {
          let v = z[y * w + x]
          if v.isFinite && v > 0 { center.append(v) }
        }
      }
      guard !center.isEmpty else { throw Failure("No central depth. Try another frame.") }
      let mid = center.sorted()[center.count / 2]
      for i in z.indices where z[i] > 0 && abs(z[i] - mid) < 0.16 {
        let u = (Float(i % w) + 0.5) * ref[0] / Float(w)
        let v = (Float(i / w) + 0.5) * ref[1] / Float(h)
        let x = (u - k[0][2]) * z[i] / k[0][0]
        let y = (v - k[1][2]) * z[i] / k[1][1]
        let d = mid - z[i]
        points.append(SCNVector3(-y, -x, d))
        let t = max(0, min(1, 0.68 + d * 5))
        colors.append(contentsOf: [0.04 + t * t * 0.58, 0.18 + t * 0.82, 0.30 + t * 0.60, 1])
      }
    }
    guard !points.isEmpty else { throw Failure("No visible depth") }
    let scene = SCNScene()
    let indices = SCNGeometryElement(
      indices: (0..<points.count).map { Int32($0) }, primitiveType: .point)
    indices.pointSize = 0.0011
    indices.minimumPointScreenSpaceRadius = 1.3
    indices.maximumPointScreenSpaceRadius = 4
    let color = SCNGeometrySource(
      data: colors.withUnsafeBytes { Data($0) }, semantic: .color, vectorCount: points.count,
      usesFloatComponents: true, componentsPerVector: 4, bytesPerComponent: 4, dataOffset: 0,
      dataStride: 16)
    let geom = SCNGeometry(
      sources: [SCNGeometrySource(vertices: points), color], elements: [indices])
    let mat = SCNMaterial()
    mat.lightingModel = .constant
    geom.materials = [mat]
    let cloud = SCNNode(geometry: geom)
    cloud.name = "cloud"
    scene.rootNode.addChildNode(cloud)
    scene.background.contents = UIColor.black
    let camera = SCNNode()
    camera.camera = SCNCamera()
    camera.camera?.zNear = 0.01
    camera.camera?.fieldOfView = 42
    camera.position = SCNVector3(0, 0, 0.46)
    scene.rootNode.addChildNode(camera)
    return FramePreview(image: nil, scene: scene, note: "3D · " + filter.rawValue + " · " + note)
  }
}

private struct FramePreview {
  let image: UIImage?
  let scene: SCNScene?
  let note: String
}

struct ScanPreview: View {
  let source: ScanSource
  let add: () -> Void
  @State private var scan: PreviewData?
  @State private var frame: FramePreview?
  @State private var mode = 0
  @State private var selection = 1.0
  @State private var error = ""
  @Environment(\.scenePhase) private var phase
  @State private var playing = false
  @State private var filter = DepthFilter.off
  var total: Int {
    guard let scan else { return 1 }
    return mode == 2 || scan.count == 0 ? scan.photos.count : scan.count
  }
  var body: some View {
    VStack(spacing: 14) {
      if let scan {
        Text(scan.summary).font(.subheadline.monospacedDigit()).multilineTextAlignment(.center)
        if scan.count > 0 {
          Picker("Display", selection: $mode) {
            Text("Color").tag(0)
            Text("3D depth").tag(1)
            if !scan.photos.isEmpty { Text("Rear photos").tag(2) }
          }.pickerStyle(.segmented).onChange(of: mode) { old, new in
            playing = false
            if old == 2 || new == 2 { selection = 1 }
          }
        }
      }
      ZStack {
        Color.black
        if !error.isEmpty {
          Text(error)
        } else if let image = frame?.image {
          Image(uiImage: image).resizable().scaledToFit()
        } else if let scene = frame?.scene {
          CloudView(scene: scene)
        } else {
          ProgressView()
        }
      }.clipShape(RoundedRectangle(cornerRadius: 18))
      if mode == 1 {
        VStack(spacing: 6) {
          Text("Preview smoothing · Single frame").font(.caption).foregroundStyle(.secondary)
          Picker("Preview smoothing", selection: $filter) {
            ForEach(DepthFilter.allCases, id: \.self) { Text($0.rawValue).tag($0) }
          }.pickerStyle(.segmented)
        }
      }
      Text(frame?.note ?? " ").font(.caption.monospacedDigit())
      HStack {
        Button {
          playing = false
          selection -= 1
        } label: {
          Image(systemName: "chevron.left")
        }.disabled(selection <= 1)
        if mode != 2 && scan?.count != 0 {
          Button {
            if !playing && Int(selection) == total { selection = 1 }
            playing.toggle()
          } label: {
            Image(systemName: playing ? "pause.fill" : "play.fill").frame(width: 32, height: 40)
          }.accessibilityLabel(playing ? "Pause" : "Play").disabled(total < 2)
        }
        Slider(
          value: Binding(
            get: { selection },
            set: {
              playing = false
              selection = $0
            }), in: 1...Double(max(2, total)), step: 1
        ).disabled(total < 2)
        Text("\(Int(selection))/\(total)").font(.caption.monospacedDigit()).accessibilityIdentifier(
          "frameCounter")
        Button {
          playing = false
          selection += 1
        } label: {
          Image(systemName: "chevron.right")
        }.disabled(selection >= Double(total))
      }
      if scan != nil {
        Button("Add rear photos", systemImage: "camera.badge.plus") {
          playing = false
          add()
        }.buttonStyle(
          .borderedProminent)
      }
    }.padding().navigationTitle(scan?.count == 0 ? "Photo bundle" : "Preview scan")
      .navigationBarTitleDisplayMode(.inline)
      .toolbar {
        ToolbarItem(placement: .primaryAction) { ShareLink(item: source.url) }
      }
      .onDisappear { playing = false }
      .onChange(of: phase) { if phase != .active { playing = false } }
      .task(id: "\(mode)-\(playing ? 0 : Int(selection))-\(filter.rawValue)") {
        let smoothing = filter
        let m = mode
        let run = playing
        let existing = scan
        let url = source.url
        do {
          if !run { try await Task.sleep(for: .milliseconds(65)) }
          let index = try await Task.detached { try existing ?? PreviewData(url) }.value
          try Task.checkCancellation()
          scan = index
          var n = Int(selection)
          var next = ContinuousClock.now
          while true {
            let number = n
            let loaded = try await Task.detached(priority: .userInitiated) {
              try autoreleasepool { try index.load(number, mode: m, filter: smoothing) }
            }.value
            try await Task.sleep(until: next, clock: .continuous)
            try Task.checkCancellation()
            error = ""
            frame = loaded
            selection = Double(number)
            guard run, m != 2, number < index.count else {
              playing = false
              break
            }
            next = .now + .seconds(index.secondsPerFrame)
            n += 1
          }
        } catch {
          if !Task.isCancelled {
            self.error = error.localizedDescription
            playing = false
          }
        }
      }
  }
}

private struct CloudView: UIViewRepresentable {
  let scene: SCNScene
  func makeUIView(context: Context) -> SCNView {
    let view = SCNView()
    view.scene = scene
    view.allowsCameraControl = true
    return view
  }
  func updateUIView(_ view: SCNView, context: Context) {
    // Keep the user's orbit and zoom while comparing filters.
    guard view.scene !== scene else { return }
    view.scene?.rootNode.childNode(withName: "cloud", recursively: false)?.geometry =
      scene.rootNode.childNode(withName: "cloud", recursively: false)?.geometry
  }
}
