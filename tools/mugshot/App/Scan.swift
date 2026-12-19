import ARKit
import AVFoundation
import UIKit

typealias JSON = [String: Any]
func json(_ object: JSON) throws -> Data {
  try JSONSerialization.data(withJSONObject: object, options: [.sortedKeys])
}

func calibration(_ c: AVCameraCalibrationData) -> JSON {
  let k = c.intrinsicMatrix
  let e = c.extrinsicMatrix
  func table(_ data: Data?) -> Any {
    guard let data else { return NSNull() }
    return data.withUnsafeBytes { Array($0.bindMemory(to: Float.self)) }
  }
  return [
    "K": (0..<3).map { [k[0][$0], k[1][$0], k[2][$0]] },
    "cameraToReferenceMM": (0..<3).map { [e[0][$0], e[1][$0], e[2][$0], e[3][$0]] },
    "referenceSize": [
      c.intrinsicMatrixReferenceDimensions.width, c.intrinsicMatrixReferenceDimensions.height,
    ],
    "pixelSizeMM": c.pixelSize,
    "distortionCenter": [c.lensDistortionCenter.x, c.lensDistortionCenter.y],
    "lensDistortionLookupTable": table(c.lensDistortionLookupTable),
    "inverseLensDistortionLookupTable": table(c.inverseLensDistortionLookupTable),
  ]
}

extension Reading {
  func heat() -> UIImage? {
    var gray = Data(count: w * h)
    gray.withUnsafeMutableBytes { (out: UnsafeMutableRawBufferPointer) in
      bytes.withUnsafeBytes { raw in
        for (i, z) in raw.bindMemory(to: Float.self).enumerated() {
          out[i] = z.isFinite && z > 0 ? UInt8(min(255, max(0, (0.85 - z) * 400))) : 0
        }
      }
    }
    guard let provider = CGDataProvider(data: gray as CFData),
      let image = CGImage(
        width: w, height: h, bitsPerComponent: 8, bitsPerPixel: 8, bytesPerRow: w,
        space: CGColorSpaceCreateDeviceGray(), bitmapInfo: [], provider: provider, decode: nil,
        shouldInterpolate: false, intent: .defaultIntent)
    else { return nil }
    return UIImage(cgImage: image, scale: 1, orientation: .leftMirrored)
  }
}

final class Scan {
  static let documents = URL.documentsDirectory
  let root = documents.appendingPathComponent("Mugshot-" + UUID().uuidString)
  var count = 0, dropped = 0, size = 0
  var info: JSON = [:]
  var calibrations = [Data: Int]()
  var sample: (Reading, AVCameraCalibrationData, Data, Int)?
  var guide = Guide()
  var topology = false, trackedCount = 0, filteredCount = 0, mismatches = 0
  var first = 0.0, elapsed = 0.0, maxSkew = 0.0, skewSum = 0.0
  var expressions = false
  var performance = PerformanceLog()
  let limit: Int
  init(limit: Int) throws {
    self.limit = limit
    guide.duration = Double(limit)
    try FileManager.default.createDirectory(
      at: root.appendingPathComponent("frames"), withIntermediateDirectories: true)
    var dir = root
    var values = URLResourceValues()
    values.isExcludedFromBackup = true
    try dir.setResourceValues(values)
  }

  func add(
    _ r: Reading, depth: AVDepthData, image: CIImage, context: CIContext, rgb: CMTime, time: CMTime,
    pixel: CVPixelBuffer, ar: ARFrame?, settings: JSON
  ) throws {
    let c = depth.cameraCalibrationData
    guard
      let jpg = context.jpegRepresentation(
        of: image, colorSpace: CGColorSpace(name: CGColorSpace.sRGB)!,
        options: [kCGImageDestinationLossyCompressionQuality as CIImageRepresentationOption: 0.97])
    else { throw Failure("Missing calibration or RGB image") }
    let cal = try json(c.map(calibration) ?? ["available": false])
    let id = calibrations[cal] ?? calibrations.count
    let calName = id == 0 ? "calibration.json" : "calibration-\(id).json"
    if calibrations[cal] == nil {
      try cal.write(to: root.appendingPathComponent(calName))
      calibrations[cal] = id
    }
    let base = root.appendingPathComponent(String(format: "frames/%06d", count + 1))
    func stamp(_ t: CMTime) -> JSON {
      ["value": t.value, "timescale": t.timescale, "epoch": t.epoch]
    }
    let t = ar?.timestamp ?? rgb.seconds
    let dt = (ar?.capturedDepthDataTimestamp ?? time.seconds) - t
    if count == 0 { first = t }
    elapsed = t - first
    if abs(dt) > 0.000001 { mismatches += 1 }
    maxSkew = max(maxSkew, abs(dt))
    skewSum += abs(dt)
    if depth.isDepthDataFiltered { filteredCount += 1 }
    let score = sharpness(pixel)
    var frame: JSON = [
      "timestamp": t, "depthTimestamp": ar?.capturedDepthDataTimestamp ?? time.seconds,
      "depthMinusRGBSeconds": dt,
      "sharpness": score, "centralValidFraction": r.validFraction,
      "rgbPTS": stamp(rgb), "depthPTS": stamp(time), "calibration": calName,
      "filtered": depth.isDepthDataFiltered,
      "accuracy": depth.depthDataAccuracy == .absolute ? "absolute" : "relative",
      "quality": depth.depthDataQuality == .high ? "high" : "low",
    ]
    frame.merge(settings) { _, new in new }
    if let ar {
      frame.merge(try track(ar, reading: r, score: score, delta: dt, base: base)) { _, new in new }
    }
    if count == 0 {
      info.merge([
        "mode": ar == nil ? "AVFoundation" : "ARKit", "format": 2,
        "arCameraToOpticalAxes": [[1, 0, 0, 0], [0, -1, 0, 0], [0, 0, -1, 0], [0, 0, 0, 1]],
        "poseConvention":
          "Right-handed meters, row arrays, column vectors. faceToCamera = inverse(cameraToWorld) * faceToWorld. Eye transforms are eye to face. AR camera to optical axes uses cameraToOBJ (self inverse).",
        "meshLayout":
          "Little endian packed face-local xyz Float32, UV Float32 pairs, zero-based UInt32 index triples",
        "depthSize": [r.w, r.h], "rgbSize": [image.extent.width, image.extent.height],
        "depth":
          "DepthFloat32 meters, little endian, tightly packed row major, invalid values preserved",
        "coordinates":
          "Native unmirrored landscape. Top left origin, x right y down z forward. Distorted pixels. Sizes [width,height].",
        "matrices":
          "Rows, column vectors. K in reference pixels. Extrinsics [R|t] in mm, not tracking poses.",
        "cameraToOBJ": [[1, 0, 0, 0], [0, -1, 0, 0], [0, 0, -1, 0], [0, 0, 0, 1]],
        "timestamps":
          "Seconds = value / timescale. ARKit pose at RGB timestamp, depthTimestamp independent, zero means unavailable.",
        "camera": "front TrueDepth",
      ]) { _, new in new }
      try json(info).write(to: root.appendingPathComponent("metadata.json"))
    }
    try r.bytes.write(to: base.appendingPathExtension("depth.f32"))
    try jpg.write(to: base.appendingPathExtension("jpg"))
    try json(frame).write(to: base.appendingPathExtension("json"))
    count += 1
    size += jpg.count + r.bytes.count + cal.count
    if count == 1 { try jpg.write(to: root.appendingPathComponent("preview.jpg")) }
    if ar == nil, sample == nil, let c, let d = r.distance, (0.18...0.8).contains(d) {
      sample = (r, c, jpg, count)
    }
  }
  func finish() throws -> URL {
    guard count > 0 else { throw Failure("No synchronized frames. Try again.") }
    info["frames"] = count
    info["durationSeconds"] = elapsed
    info["pairsPerSecond"] = elapsed > 0 ? Double(count - 1) / elapsed : 0
    info["timestampMismatches"] = mismatches
    info["maxAbsSkewSeconds"] = maxSkew
    info["meanAbsSkewSeconds"] = skewSum / Double(count)
    info["filteredFrames"] = filteredCount
    if info["mode"] as? String == "ARKit" {
      info["trackedFrames"] = trackedCount
      if expressions {
        info["sessionType"] = "expressions"
        info["expressionManifest"] = "expressions.json"
        try json(performance.manifest(elapsed: elapsed)).write(
          to: root.appendingPathComponent("expressions.json"))
      } else {
        let regions: [JSON] = guide.regions.map {
          [
            "name": $0.name, "yaw": $0.yaw, "pitch": $0.pitch, "accepted": $0.hits,
            "complete": $0.complete,
          ]
        }
        var coverage: JSON = ["regions": regions, "required": Guide.required]
        coverage["route"] = Guide.route
        coverage["yawConvention"] =
          "Positive toward subject left. For n = (inverse(neutralFaceToCamera) * faceToCamera).columns.2, yawDegrees = atan2(-n.x, n.z) in degrees."
        coverage["timedOutRegions"] = guide.timeouts
        coverage["passes"] = guide.pass
        coverage["guidedViews"] = Guide.labels
        coverage["guidedHits"] = guide.hits
        coverage["guidedRequired"] = Guide.required
        coverage["firstSideYawSign"] = guide.firstSide
        coverage["guidedComplete"] = guide.done
        if let neutral = guide.neutral { coverage["neutralFaceToCamera"] = rows(neutral) }
        try json(coverage).write(to: root.appendingPathComponent("coverage.json"))
      }
    }
    info["incompleteCallbacks"] = dropped
    if let (r, c, jpg, index) = sample {
      try jpg.write(to: root.appendingPathComponent("preview.jpg"))
      if try mesh(r, c, jpg) { info["singleFrameOBJ"] = index }
    }
    try json(info).write(to: root.appendingPathComponent("metadata.json"), options: .atomic)
    var zip = root.appendingPathExtension("zip")
    try archive(root, to: zip)
    var values = URLResourceValues()
    values.isExcludedFromBackup = true
    try zip.setResourceValues(values)
    try? FileManager.default.removeItem(at: root)
    return zip
  }

  // Quick pinhole preview only. Leave distortion correction and fusion to the workstation.
  func mesh(_ r: Reading, _ c: AVCameraCalibrationData, _ jpg: Data) throws -> Bool {
    guard let center = r.distance, let png = UIImage(data: jpg)?.pngData() else { return false }
    let k = c.intrinsicMatrix
    let width = Float(c.intrinsicMatrixReferenceDimensions.width)
    let height = Float(c.intrinsicMatrixReferenceDimensions.height)
    var obj = "mtllib face.mtl\nusemtl Skin\n"
    var ids = [Int](repeating: 0, count: r.w * r.h)
    var next = 1
    var faces = 0
    r.bytes.withUnsafeBytes { raw in
      let z = raw.bindMemory(to: Float.self)
      for i in z.indices where abs(z[i] - center) < 0.135 {
        let u = (Float(i % r.w) + 0.5) / Float(r.w)
        let v = (Float(i / r.w) + 0.5) / Float(r.h)
        let x = (u * width - k[2].x) * z[i] / k[0].x
        let y = (v * height - k[2].y) * z[i] / k[1].y
        obj += "v \(x) \(-y) \(-z[i])\nvt \(u) \(1-v)\n"
        ids[i] = next
        next += 1
      }
      func triangle(_ a: Int, _ b: Int, _ d: Int) {
        let i = ids[a]
        let j = ids[b]
        let l = ids[d]
        guard min(i, j, l) > 0, max(z[a], z[b], z[d]) - min(z[a], z[b], z[d]) < 0.012 else {
          return
        }
        obj += "f \(i)/\(i) \(j)/\(j) \(l)/\(l)\n"
        faces += 1
      }
      for y in 1..<r.h {
        for x in 1..<r.w {
          let i = y * r.w + x
          triangle(i - r.w - 1, i - 1, i - r.w)
          triangle(i - r.w, i - 1, i)
        }
      }
    }
    guard faces > 0 else { return false }
    let dir = root.appendingPathComponent("mesh")
    try FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)
    try Data(obj.utf8).write(to: dir.appendingPathComponent("face.obj"))
    try Data("newmtl Skin\nKd 1 1 1\nmap_Kd texture.png\n".utf8).write(
      to: dir.appendingPathComponent("face.mtl"))
    try png.write(to: dir.appendingPathComponent("texture.png"))
    return true
  }
}
