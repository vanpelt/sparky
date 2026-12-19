import CoreVideo
import Foundation
import simd

let root = URL(fileURLWithPath: CommandLine.arguments[1])
let frames = root.appendingPathComponent("frames")
try FileManager.default.createDirectory(at: frames, withIntermediateDirectories: true)
var buffer: CVPixelBuffer?
let attrs = [kCVPixelBufferBytesPerRowAlignmentKey: 64] as CFDictionary
let status = CVPixelBufferCreate(nil, 3, 2, kCVPixelFormatType_DepthFloat32, attrs, &buffer)
precondition(status == kCVReturnSuccess)
let b = buffer!
CVPixelBufferLockBaseAddress(b, [])
let rowBytes = CVPixelBufferGetBytesPerRow(b)
precondition(rowBytes > 12)
let words: [UInt32] = [0x7fc0_1234, 0x8000_0000, 0x3f00_0000, 0, 0x7f80_0000, 0x3f80_0000]
let expected = words.withUnsafeBytes { Data($0) }
for i in 0..<2 {
  expected.copyBytes(
    to: CVPixelBufferGetBaseAddress(b)!.advanced(by: i * rowBytes).assumingMemoryBound(
      to: UInt8.self), from: i * 12..<(i + 1) * 12)
}
CVPixelBufferUnlockBaseAddress(b, [])
let reading = try Reading(b)
precondition(reading.bytes == expected)
try reading.bytes.write(to: frames.appendingPathComponent("000001.depth.f32"))
try Data("{}".utf8).write(to: root.appendingPathComponent("metadata.json"))
try archive(root, to: root.appendingPathExtension("zip"))

try archive(root, to: root.appendingPathExtension("wide.zip"), forceWide: true)
var guide = Guide()
var time = 0.0
func feed(_ yaw: Float, _ pitch: Float, sharp: Bool = true, usable: Bool = true) {
  time += 0.1
  let q =
    simd_quatf(angle: -yaw * .pi / 180, axis: SIMD3(0, 1, 0))
    * simd_quatf(angle: -pitch * .pi / 180, axis: SIMD3(1, 0, 0))
  _ = guide.update(
    simd_float4x4(q), at: time, distance: 0.4, usable: usable, sharp: sharp, neutralFace: true)
}
feed(0, 0, sharp: false)
feed(0, 0, usable: false)
precondition(guide.neutral == nil)
for _ in 0..<2 { feed(0, 0) }
precondition(!guide.regions[0].complete)
feed(0, 0)
precondition(guide.regions[0].complete)
feed(65, 0)
precondition(guide.warning == "Ease back toward center" && guide.regions[3].hits == 0)
for region in guide.regions {
  for _ in 0..<6 { feed(region.yaw, region.pitch) }
}
precondition(guide.regions.allSatisfy(\.complete))
var matrix = matrix_identity_float4x4
matrix.columns.3 = SIMD4(1, 2, 3, 1)
precondition(rows(matrix)[1] == [0, 1, 0, 2])

// A modest turn in either direction works without requiring a profile.
for sign: Float in [-1, 1] {
  guide = Guide()
  for _ in 0..<3 { feed(0, 0) }
  for _ in 0..<4 { feed(sign * 24, 5) }
  precondition(guide.target == 2)
  let before = guide.hits
  _ = guide.update(nil, at: time, distance: 0.4, usable: true, sharp: true, neutralFace: true)
  precondition(guide.prompt == "Ease back toward center" && guide.hits == before)
  for _ in 0..<4 { feed(-sign * 22, 0) }
  for _ in 0..<4 { feed(0, 17) }
  precondition(!guide.done)
  for _ in 0..<4 { feed(0, -18) }
  precondition(guide.done && !guide.regions[3].complete)
}

// Adjacent targets overlap at 8 degrees. Credit only the nearest one.
guide = Guide()
for _ in 0..<3 { feed(0, 0) }
precondition(guide.goal == 8)
for _ in 0..<4 { feed(8, 0) }
precondition(guide.regions[0].hits == 3 && guide.regions[1].complete)
precondition(guide.goal != 1)
for region in guide.regions {
  for _ in 0..<5 { feed(region.yaw, region.pitch) }
}
precondition(guide.done && guide.detailed && guide.destination != nil)

let prompts = try JSONDecoder().decode(
  [String].self, from: Data(contentsOf: URL(fileURLWithPath: "App/Cues.json")))
let source = try String(contentsOfFile: "App/Guide.swift", encoding: .utf8)
for line in source.components(separatedBy: "\n")
where line.contains("return ") || line.contains("warning =") {
  for (i, word) in line.components(separatedBy: "\"").enumerated() where i % 2 == 1 && !word.isEmpty
  {
    precondition(prompts.contains(word), "Missing prompt \(word)")
  }
}
for pack in ["im_nicola", "af_heart", "am_michael"] {
  for index in prompts.indices {
    let clip = try Data(contentsOf: URL(fileURLWithPath: "App/Audio/\(pack)-\(index).m4a"))
    precondition(clip.count > 1000)
  }
}

// Simulate a user following the highlighted dots. Even when a side is
// finished, the director must return through local waypoints to cross over.
guide = Guide()
for _ in 0..<3 { feed(0, 0) }
var route = [Int]()
for _ in 0..<40 {
  guard let goal = guide.goal else { break }
  precondition(guide.gap(goal) <= 26)
  precondition(abs(guide.yaw) <= 8 || guide.yaw * guide.regions[goal].yaw >= 0)
  route.append(goal)
  let r = guide.regions[goal]
  for _ in 0..<4 { feed(r.yaw, r.pitch) }
}
precondition(guide.done && guide.detailed, "Unfinished route \(route)")
precondition(guide.finished && guide.prompt == "All angles captured. You can save now.")
for sign: Float in [-1, 1] {
  guide = Guide()
  for _ in 0..<3 { feed(0, 0) }
  let extreme = simd_float4x4(simd_quatf(angle: -sign * 46 * .pi / 180, axis: SIMD3(0, 1, 0)))
  time += 2
  let rejected = guide.update(
    extreme, at: time, distance: 0.4, usable: true, sharp: true, neutralFace: false)
  precondition(rejected == nil && guide.prompt == "Ease back toward center")
  for _ in 0..<3 { feed(sign * 44, 0) }
  precondition(guide.prompt == "Ease back toward center")
  for _ in 0..<4 { feed(sign * 26, 0) }
  precondition(!guide.prompt.contains(sign > 0 ? "right" : "left"))
  for i in guide.regions.indices { guide.regions[i].hits = 3 }
  guide.regions[sign > 0 ? 6 : 3].hits = 0
  while guide.pass == 1 { feed(sign * 45, 0) }
  for yaw: Float in [45, 30, 15, 0] {
    for _ in 0..<4 { feed(sign * yaw, 0) }
    precondition(guide.gap(guide.goal!) <= 26)
    if yaw > 0 {
      precondition(guide.prompt == "Turn to center", "\(yaw) \(guide.prompt) \(guide.goal!)")
    }
  }
}

// Match speech to the physical left/right of the map. The video mirror
// preference deliberately never enters this coordinate conversion.
for sign: Float in [-1, 1] {
  guide = Guide()
  for _ in 0..<3 { feed(0, 0) }
  for i in guide.regions.indices { guide.regions[i].hits = 3 }
  let outside = sign > 0 ? 2 : 5
  guide.regions[outside].hits = 0
  while guide.pass == 1 { feed(0, 0) }
  precondition(Guide.userX(sign * 30) == -sign * 30)
  precondition(guide.prompt.contains(sign > 0 ? "left" : "right"))
  for _ in 0..<5 { feed(sign * 45, 0) }
  precondition(guide.prompt == "Turn slightly toward center")
}

guide = Guide()
for _ in 0..<3 { feed(0, 0) }
let first = guide.destination
// Center jitter can't flip a spoken instruction to the opposite side.
for i in 0..<31 {
  feed(i % 2 == 0 ? 1.2 : -1.2, 0)
  precondition(guide.destination == first)
}
// Timeout is per waypoint, even when a different point is nearby.
for _ in 0..<7 { feed(6, 0) }
precondition(guide.destination == 11 && guide.timeouts == [8])
precondition([0] + route == Guide.route, "\(route)")

// Exhaust every arrangement of four missed points at six pairs/second.
// Reach each other point after ~1.8s. Hold each retry until complete.
for mask in 0..<(1 << 13) where mask.nonzeroBitCount == 4 {
  var g = Guide()
  var firstPass = [Int]()
  var retrySet = Set<Int>()
  var seenAttempt = 0
  var ticks = 0
  var retryTime = Double.infinity
  for tick in 0..<360 {
    guard let point = g.destination else { break }
    if tick == 0 || seenAttempt != g.attempt {
      seenAttempt = max(1, g.attempt)
      ticks = 0
      if g.pass == 1 {
        firstPass.append(point)
      } else {
        retrySet.insert(point)
        retryTime = min(retryTime, Double(tick) / 6)
      }
    }
    let missed = mask & (1 << point) != 0 && firstPass.dropLast().contains(point) == false
    let region = g.regions[point]
    let q =
      simd_quatf(angle: -region.yaw * .pi / 180, axis: SIMD3(0, 1, 0))
      * simd_quatf(angle: -region.pitch * .pi / 180, axis: SIMD3(1, 0, 0))
    let valid = tick == 0 || (g.pass == 1 ? !missed && ticks >= 7 : ticks >= 12)
    _ = g.update(
      simd_float4x4(q), at: Double(tick) / 6, distance: 0.4, usable: true, sharp: valid,
      neutralFace: true)
    ticks += 1
  }
  precondition(
    firstPass == Guide.route && g.timeouts.count == 4, "\(mask) \(firstPass) \(g.timeouts)")
  precondition(
    (retryTime <= 48 || retrySet.isEmpty) && g.detailed && retrySet.count <= 4,
    "\(mask) \(retryTime) \(retrySet)")
}

for (index, word) in [(1, "Left"), (4, "Right"), (7, "Up"), (8, "Down")] {
  guide = Guide()
  for i in guide.regions.indices where i != index { guide.regions[i].hits = Guide.required }
  feed(0, 0)
  while guide.destination != index { feed(0, 0) }
  let point = guide.regions[index]
  for _ in 0..<3 { feed(0, point.pitch * 0.25) }
  precondition(guide.cue == word, "Expected \(word), got \(guide.cue)")
}

// Regression for physical head motion, independent of the angle generator.
// Rounded portrait axes for neutral and a physical left turn of about 25°.
// The second case reflects that motion for a physical right turn.
let portrait = simd_float4x4(
  columns: (
    SIMD4(0, 1, 0, 0), SIMD4(-1, 0, 0, 0), SIMD4(0, 0, 1, 0), SIMD4(0, 0, -0.4, 1)
  ))
for physicalLeft in [true, false] {
  var g = Guide()
  let side: Float = physicalLeft ? -1 : 1
  let expected = physicalLeft ? 2 : 5
  let opposite = physicalLeft ? [4, 5, 6, 10, 12] : [1, 2, 3, 9, 11]
  for t in 0..<3 {
    _ = g.update(
      portrait, at: Double(t) / 6, distance: 0.4, usable: true, sharp: true, neutralFace: true)
  }
  precondition(g.cue == "Lower your chin slightly" && g.goal == 8)
  let turn = simd_float4x4(
    columns: (
      SIMD4(0, 0.9063, -side * 0.4226, 0), SIMD4(-1, 0, 0, 0),
      SIMD4(0, side * 0.4226, 0.9063, 0), SIMD4(0, 0, -0.4, 1)
    ))
  for t in 0..<3 {
    let hit = g.update(
      turn, at: 1 + Double(t) / 6, distance: 0.4, usable: true, sharp: true, neutralFace: true)
    precondition(hit == expected)
    precondition(Guide.userX(g.yaw) * side > 0 && Guide.userX(g.regions[expected].yaw) * side > 0)
  }
  precondition(g.regions[expected].complete && opposite.allSatisfy { g.regions[$0].hits == 0 })
}

let photos = root.deletingLastPathComponent().appendingPathComponent("photos")
try FileManager.default.createDirectory(
  at: photos.appendingPathComponent("rear"), withIntermediateDirectories: true)
try Data("photo".utf8).write(to: photos.appendingPathComponent("rear/001.jpg"))
for suffix in ["zip", "wide.zip"] {
  let original = root.appendingPathExtension(suffix)
  let before = try Data(contentsOf: original)
  try archive(photos, to: root.appendingPathExtension("photos." + suffix), addingTo: original)
  let after = try Data(contentsOf: original)
  precondition(before == after)
}
for suffix in ["zip", "wide.zip", "photos.zip", "photos.wide.zip"] {
  let reader = try ScanReader(root.appendingPathExtension(suffix))
  let pixels = try reader.data("frames/000001.depth.f32")
  precondition(pixels == expected)
  if suffix.hasPrefix("photos") {
    let photo = try reader.data("rear/001.jpg")
    precondition(photo == Data("photo".utf8))
  }
}

func testRing() {
  var ring = Ring()
  let center = SIMD2<Double>(4, -3)
  var t = 0.0
  func send(_ offset: SIMD2<Double>?) {
    ring.observe(offset.map { $0 + center }, time: t)
    t += 0.15
  }
  for _ in 0..<5 { send(.zero) }
  precondition(ring.count == 0)
  send([-22, 0])
  precondition(ring.active == 12)
  send(nil)
  send([-22, 0])
  precondition(ring.count == 0)
  send([-22, 0])
  precondition(ring.count == 1)
  send([22, 0])
  precondition(ring.active == 4 && ring.count == 1 && ring.hint == "Slow down")
  for i in 0..<16 {
    let angle = Double(i) * Double.pi / 8
    let point = SIMD2(22 * sin(angle), -17 * cos(angle))
    send(point)
    send(point)
    precondition(ring.hits[i] == 2)
  }
  precondition(ring.count == 16)
}

func testSmoothing() {
  let w = 20
  let h = 10
  var z = [Float]()
  for i in 0..<w * h {
    let plane: Float = i % w < w / 2 ? 0.4 : 0.45
    z.append(plane + (i % 2 == 0 ? -0.001 : 0.001))
  }
  z[1] = Float(bitPattern: 0x7fc0_1234)
  z[2] = 0
  z[3] = -.infinity
  z[4] = -1
  let original = z.withUnsafeBytes { Data($0) }
  for level in DepthFilter.allCases {
    let data = level.apply(original, width: w, height: h)
    if level == .off {
      precondition(data == original)
      continue
    }
    data.withUnsafeBytes { bytes in
      let out = bytes.bindMemory(to: Float.self)
      for i in 1...4 { precondition(out[i].bitPattern == z[i].bitPattern) }
      for i in w * 5..<w * h {
        let plane: Float = i % w < w / 2 ? 0.4 : 0.45
        precondition(abs(out[i] - plane) < abs(z[i] - plane))
      }
    }
    precondition(original == z.withUnsafeBytes { Data($0) })
  }
}
testRing()
testSmoothing()

precondition(Guide.route == [0, 8, 11, 2, 3, 2, 9, 7, 0, 1, 0, 8, 12, 5, 6, 5, 10, 7, 0, 4, 0])
precondition(Performance.duration == 83 && Performance.clock == "1:23")
precondition(Performance.plan.count == 29 && Set(Performance.plan.map(\.id)).count == 29)
for (i, p) in Performance.plan.enumerated() {
  precondition(prompts.contains(p.request) && !p.request.hasPrefix("Hold"))
  precondition(Performance(p.start).index == i && Performance(p.end - 0.001).index == i)
  if i > 0 { precondition(Performance.plan[i - 1].end == p.start) }
  if p.category == "speech" { precondition(p.end - p.start == 1.5) }
}
precondition(Performance(54).prompt.id == "speechAh" && Performance(63).prompt.id == "gazeUp")
precondition(Performance(70.99).countdown == nil && Performance(71).countdown == 2)
precondition(Performance(72.99).phase == "ready" && Performance(73).phase == "freestyle")
for t in 0...10 { precondition(Performance(Double(73 + t)).countdown == Double(10 - t)) }
for hz in [6, 15] {
  var log = PerformanceLog()
  for i in 0..<(83 * hz) {
    let t = Double(i) / Double(hz)
    let stage = Performance(t)
    let frame = log.record(stage, number: i + 1, timestamp: 100 + t, faceTracked: stage.index != 1)
    precondition(frame["expressionID"] as? String == stage.prompt.id)
  }
  let manifest = log.manifest(elapsed: 83)
  precondition(JSONSerialization.isValidJSONObject(manifest))
  let plan = manifest["prompts"] as! [[String: Any]]
  precondition(
    plan[1]["status"] as? String == "untracked" && plan[2]["status"] as? String == "tracked")
  precondition(log.segments.count == 30 && log.segments.last!["firstFrame"] as? Int == 73 * hz + 1)
  precondition(plan.reduce(0) { $0 + ($1["frames"] as! Int) } == 83 * hz)
}
var partial = PerformanceLog()
_ = partial.record(Performance(0), number: 1, timestamp: 100, faceTracked: true)
_ = partial.record(Performance(6), number: 2, timestamp: 106, faceTracked: true)
let labels = partial.manifest(elapsed: 6)["prompts"] as! [[String: Any]]
precondition(
  labels[1]["status"] as? String == "noFrames" && labels[3]["status"] as? String == "notReached")
for cue in [
  "Center both eyes", "Both eyes in frame", "Move a little to your left",
  "Move a little to your right", "Lower your head", "Raise your head",
  "Bring your left eye forward", "Bring your right eye forward", "Show your left ear",
  "Show your right ear", "Show the back of your head", "Show your hairline", "Relax your mouth",
  "Smile and show your teeth",
] {
  precondition(prompts.contains(cue))
}

// Reject incomplete imports before publishing a new library item.
do {
  try validateImport(root.appendingPathExtension("zip"))
  preconditionFailure("Imported a scan without RGB")
} catch {}
try Data(#"{"frames":1,"depthSize":[3,2]}"#.utf8).write(
  to: root.appendingPathComponent("metadata.json"))
try Data([0xff, 0xd8, 0xff, 0xd9]).write(to: frames.appendingPathComponent("000001.jpg"))
try Data("{}".utf8).write(to: frames.appendingPathComponent("000001.json"))
for wide in [true, false] {
  let file = root.appendingPathExtension(wide ? "import64.zip" : "import.zip")
  try archive(root, to: file, forceWide: wide)
  try validateImport(file)
}

// Standalone partial passes and appended passes keep the first ZIP intact.
func photoPass(_ name: String, purpose: String, standalone: Bool) throws -> URL {
  let folder = root.deletingLastPathComponent().appendingPathComponent(name)
  let prefix = "rear/" + name + "/"
  let dir = folder.appendingPathComponent(prefix)
  try FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)
  if standalone { try writePhotoMetadata(in: folder) }
  let record: [String: Any] = [
    "path": prefix + "001.jpg", "eyeCrops": ["leftEye": prefix + "001-left.png"],
  ]
  try Data([0xff, 0xd8, 0xff, 0xd9]).write(to: dir.appendingPathComponent("001.jpg"))
  try Data([1, 2, 3]).write(to: dir.appendingPathComponent("001-left.png"))
  try JSONSerialization.data(withJSONObject: [
    "photos": [record], "purpose": purpose, "plannedPhotos": 4, "complete": false,
  ]).write(to: dir.appendingPathComponent("manifest.json"))
  return folder
}
let eyes = try photoPass("eye-study", purpose: "eyeDetail", standalone: true)
let bundle = eyes.appendingPathExtension("zip")
try archive(eyes, to: bundle)
try validateImport(bundle)
let standaloneReader = try ScanReader(bundle)
precondition(standaloneReader.photoTitle == "Eye detail" && standaloneReader.rearPhotos.count == 1)
precondition(!standaloneReader.names.contains { $0.hasPrefix("frames/") })
let originalBundle = try Data(contentsOf: bundle)
let portraits = try photoPass("portrait-study", purpose: "portrait", standalone: false)
let combined = portraits.appendingPathExtension("zip")
try archive(portraits, to: combined, addingTo: bundle)
try validateImport(combined)
let combinedReader = try ScanReader(combined)
precondition(combinedReader.rearPhotos.count == 2 && combinedReader.photoTitle == "Photo bundle")
let unchanged = try Data(contentsOf: bundle)
precondition(unchanged == originalBundle)
