import AVFoundation
import CoreImage
import Vision

// All landmarks use upright image coordinates, normalized from the top left.
struct PhotoVision {
  var points = [String: [[Double]]]()
  var cue = "Center both eyes"
  var valid: Bool { cue.isEmpty }
  init(_ handler: VNImageRequestHandler) {
    let request = VNDetectFaceLandmarksRequest()
    do { try handler.perform([request]) } catch { return }
    guard let faces = request.results, faces.count == 1, let face = faces.first,
      let l = face.landmarks
    else { return }
    let box = face.boundingBox
    func add(_ name: String, _ part: VNFaceLandmarkRegion2D?) {
      guard let part else { return }
      points[name] = part.normalizedPoints.map { p in
        [Double(box.minX + p.x * box.width), Double(1 - box.minY - p.y * box.height)]
      }
    }
    // Vision labels image sides. An unmirrored rear photo shows the subject’s left on the right.
    add("rightEye", l.leftEye)
    add("leftEye", l.rightEye)
    add("rightEyebrow", l.leftEyebrow)
    add("leftEyebrow", l.rightEyebrow)
    add("rightPupil", l.leftPupil)
    add("leftPupil", l.rightPupil)
    add("nose", l.nose)
    add("noseCrest", l.noseCrest)
    add("innerLips", l.innerLips)
    add("outerLips", l.outerLips)
    add("faceContour", l.faceContour)
    add("medianLine", l.medianLine)
    guard let a = points["leftEye"], let b = points["rightEye"], a.count >= 4, b.count >= 4 else {
      return
    }
    let all = a + b
    let x = all.map { $0[0] }
    let y = all.map { $0[1] }
    let left = x.min()!
    let right = x.max()!
    let top = y.min()!
    let bottom = y.max()!
    // The back camera is unmirrored. Moving to the subject's left increases image X.
    if abs(face.yaw?.doubleValue ?? 0) > 0.65 {
      cue = "Look straight ahead"
    } else if right - left > 0.78 {
      cue = "Move back"
    } else if left < 0.09 || left + right < 0.76 {
      cue = "Move a little to your left"
    } else if right > 0.91 || left + right > 1.24 {
      cue = "Move a little to your right"
    } else if top < 0.15 {
      cue = "Lower your head"
    } else if bottom > 0.72 {
      cue = "Raise your head"
    } else if right - left < 0.18 {
      cue = "Move closer"
    } else {
      cue = ""
    }
  }
  func crops(_ data: Data) -> [String: Data] {
    guard valid, let image = CIImage(data: data, options: [.applyOrientationProperty: true]) else {
      return [:]
    }
    let context = CIContext()
    var output = [String: Data]()
    for name in ["leftEye", "rightEye"] {
      guard let eye = points[name] else { continue }
      let xs = eye.map { $0[0] }
      let ys = eye.map { $0[1] }
      let size = image.extent.size
      let x = (xs.min()! + xs.max()!) * 0.5 * size.width
      let y = (1 - (ys.min()! + ys.max()!) * 0.5) * size.height
      let w = (xs.max()! - xs.min()!) * size.width * 1.75
      let rect = CGRect(x: x - w / 2, y: y - w * 0.35, width: w, height: w * 0.7).integral
        .intersection(image.extent)
      if !rect.isEmpty {
        output[name] = context.pngRepresentation(
          of: image.cropped(to: rect), format: .RGBA8,
          colorSpace: CGColorSpace(name: CGColorSpace.sRGB)!)
      }
    }
    return output
  }
  static func photo(_ data: Data) -> PhotoVision? {
    guard let src = CGImageSourceCreateWithData(data as CFData, nil),
      let cg = CGImageSourceCreateThumbnailAtIndex(
        src, 0,
        [
          kCGImageSourceCreateThumbnailFromImageAlways: true,
          kCGImageSourceCreateThumbnailWithTransform: true,
          kCGImageSourceThumbnailMaxPixelSize: 1600,
        ] as CFDictionary)
    else { return nil }
    return PhotoVision(VNImageRequestHandler(cgImage: cg))
  }
}

final class EyeMonitor: NSObject, AVCaptureVideoDataOutputSampleBufferDelegate {
  let queue = DispatchQueue(label: "Mugshot.rear.eyes", qos: .userInitiated)
  private var previous = 0.0
  private let context = CIContext()
  var report: ((String, Double, [String: Any]?) -> Void)?
  var stream: ((Data, [[Double]]) -> Void)?
  var detectEyes = false
  func captureOutput(
    _ output: AVCaptureOutput, didOutput sampleBuffer: CMSampleBuffer,
    from connection: AVCaptureConnection
  ) {
    let now = ProcessInfo.processInfo.systemUptime
    guard now - previous >= 0.14, let buffer = CMSampleBufferGetImageBuffer(sampleBuffer) else {
      return
    }
    previous = now
    autoreleasepool {
      var calibration: [String: Any]?
      if let bytes = CMGetAttachment(
        sampleBuffer, key: kCMSampleBufferAttachmentKey_CameraIntrinsicMatrix,
        attachmentModeOut: nil) as? Data, bytes.count >= MemoryLayout<simd_float3x3>.size
      {
        let k = bytes.withUnsafeBytes { $0.loadUnaligned(as: simd_float3x3.self) }
        let rows = (0..<3).map { [k[0][$0], k[1][$0], k[2][$0]] }
        calibration = [
          "K": rows,
          "referenceSize": [CVPixelBufferGetWidth(buffer), CVPixelBufferGetHeight(buffer)],
          "cameraSeconds": CMSampleBufferGetPresentationTimeStamp(sampleBuffer).seconds,
        ]
      }
      guard detectEyes || stream != nil else {
        report?("", now, calibration)
        return
      }
      let image = CIImage(cvPixelBuffer: buffer)
      let scale = min(1, 900 / image.extent.width)
      let thumb = image.transformed(by: CGAffineTransform(scaleX: scale, y: scale))
      guard let cg = context.createCGImage(thumb, from: thumb.extent) else { return }
      let result =
        detectEyes ? PhotoVision(VNImageRequestHandler(cgImage: cg, orientation: .right)) : nil
      report?(result?.cue ?? "", now, calibration)
      if let stream,
        let data = context.jpegRepresentation(
          of: thumb.oriented(.right), colorSpace: CGColorSpace(name: CGColorSpace.sRGB)!,
          options: [kCGImageDestinationLossyCompressionQuality as CIImageRepresentationOption: 0.60]
        )
      {
        let centers: [[Double]] = ["leftEye", "rightEye"].compactMap { name in
          guard let points = result?.points[name], !points.isEmpty else { return nil }
          return [0, 1].map { axis in points.reduce(0.0) { $0 + $1[axis] } / Double(points.count) }
        }
        stream(data, centers)
      }
    }
  }
}
