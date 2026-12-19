import ARKit

extension Scan {
  func track(_ frame: ARFrame, reading: Reading, score: Double, delta: Double, base: URL) throws
    -> JSON
  {
    let camera = frame.camera
    let face = frame.anchors.compactMap { $0 as? ARFaceAnchor }.first
    let k = camera.intrinsics
    var result: JSON = [
      "cameraToWorld": rows(camera.transform), "faceTracked": face?.isTracked ?? false,
      "rgbK": (0..<3).map { [k[0][$0], k[1][$0], k[2][$0]] },
      "exposureSeconds": camera.exposureDuration,
    ]
    if let iso = (frame.exifData["ISOSpeedRatings"] as? [NSNumber])?.first { result["iso"] = iso }
    var pose: simd_float4x4?
    var neutral = false
    if let face, face.isTracked {
      trackedCount += 1
      let matrix = simd_inverse(camera.transform) * face.transform
      pose = matrix
      result["faceToWorld"] = rows(face.transform)
      result["faceToCamera"] = rows(matrix)
      result["leftEyeTransform"] = rows(face.leftEyeTransform)
      result["rightEyeTransform"] = rows(face.rightEyeTransform)
      let shapes = Dictionary(
        uniqueKeysWithValues: face.blendShapes.map { ($0.key.rawValue, $0.value.floatValue) })
      result["blendShapes"] = shapes
      let blink =
        max(
          face.blendShapes[.eyeBlinkLeft]?.floatValue ?? 0,
          face.blendShapes[.eyeBlinkRight]?.floatValue ?? 0) > 0.5
      let expressive = shapes.contains { key, value in
        ["mouth", "jaw", "brow", "cheek", "nose"].contains(where: key.hasPrefix) && value > 0.35
      }
      // Cheek puff can spike at oblique angles. Keep the expression flag for offline selection.
      neutral =
        !blink
        && !shapes.contains { key, value in
          (key.hasPrefix("mouth") || key.hasPrefix("jaw")) && value > 0.35
        }
      result["eyesClosed"] = blink
      result["expressive"] = expressive
      let mesh = face.geometry
      if !topology {
        let dir = root.appendingPathComponent("topology")
        try FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)
        try mesh.triangleIndices.map { UInt32($0) }.withUnsafeBytes {
          try Data($0).write(to: dir.appendingPathComponent("triangles.u32"))
        }
        try mesh.textureCoordinates.flatMap { [$0.x, $0.y] }.withUnsafeBytes {
          try Data($0).write(to: dir.appendingPathComponent("uv.f32"))
        }
        info["vertexCount"] = mesh.vertices.count
        info["triangleCount"] = mesh.triangleIndices.count / 3
        topology = true
      }
      let path = base.appendingPathExtension("face.f32")
      try mesh.vertices.flatMap { [$0.x, $0.y, $0.z] }.withUnsafeBytes {
        try Data($0).write(to: path)
      }
      result["faceVertices"] = path.lastPathComponent
    }
    if expressions {
      let labels = performance.record(
        Performance(elapsed), number: count + 1, timestamp: frame.timestamp,
        faceTracked: pose != nil)
      result.merge(labels) { _, new in new }
      return result
    }
    let usable =
      reading.validFraction >= 0.35 && abs(delta) <= 0.020 && frame.capturedDepthDataTimestamp > 0
    let hit = guide.update(
      pose, at: frame.timestamp, distance: reading.distance, usable: usable, sharp: score >= 8,
      neutralFace: neutral)
    result["guidePass"] = guide.pass
    result["guideDestination"] = guide.destination
    result["guideCue"] = guide.cue
    if let view = guide.current { result["guidedView"] = view }
    if let hit { result["coverageRegion"] = hit }
    if pose != nil && guide.neutral != nil && (0.28...0.52).contains(reading.distance ?? 0) {
      result["yawDegrees"] = guide.yaw
      result["pitchDegrees"] = guide.pitch
      result["speedDegreesPerSecond"] = guide.speed
    }
    return result
  }
}
