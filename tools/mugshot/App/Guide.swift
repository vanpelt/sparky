import CoreVideo
import Foundation
import simd

struct Region {
  let name: String
  let yaw: Float
  let pitch: Float
  var hits = 0
  var complete: Bool { hits >= Guide.required }
  init(_ name: String, _ yaw: Float, _ pitch: Float) {
    self.name = name
    self.yaw = yaw
    self.pitch = pitch
  }
}

struct Guide {
  var regions = [
    Region("Look straight ahead", 0, 0),
    Region("Slight left", 15, 0), Region("Turn left", 30, 0), Region("Further left", 45, 0),
    Region("Slight right", -15, 0), Region("Turn right", -30, 0), Region("Further right", -45, 0),
    Region("Chin up", 0, 20), Region("Chin down", 0, -20),
    Region("Up and left", 25, 15), Region("Up and right", -25, 15),
    Region("Down and left", 25, -15), Region("Down and right", -25, -15),
  ]
  var neutral: simd_float4x4?
  var previous: (Double, SIMD3<Float>)?
  var yaw: Float = 0, pitch: Float = 0, speed: Float = 0
  var warning = ""
  static let labels = ["Center", "Side 1", "Side 2", "Up", "Down"]
  static let required = 3
  var hits = [Int](repeating: 0, count: 5)
  var firstSide: Float = 0
  var current: Int?
  var target: Int { hits.firstIndex(where: { $0 < Self.required }) ?? hits.count }
  var done: Bool { target == hits.count }
  var goal: Int? = 0
  var detailed: Bool { regions.allSatisfy(\.complete) }
  var visible = false
  private var now = 0.0
  func gap(_ i: Int) -> Float { hypot(regions[i].yaw - yaw, regions[i].pitch - pitch) }

  // A return through a green dot still requires a fresh hold.
  // Never reorder this pass based on momentary head motion.
  static let route = [0, 8, 11, 2, 3, 2, 9, 7, 0, 1, 0, 8, 12, 5, 6, 5, 10, 7, 0, 4, 0]
  private var arrivalHits = 0
  var finished: Bool { detailed && destination == nil }
  private var queue = Guide.route
  private(set) var pass = 1
  private(set) var timeouts = [Int]()
  private(set) var attempt = 0
  var destination: Int? { queue.first }
  private var recovering = false
  static func userX(_ yaw: Float) -> Float { -yaw }

  var duration: Double = 60
  private var start: Double?
  private var began = 0.0
  private var deadline = 0.0
  var secondsLeft: Double { max(0, deadline - now) }
  var fractionLeft: Double { min(1, secondsLeft / max(deadline - began, 0.001)) }
  var nextDestination: Int? { queue.dropFirst().first }

  private mutating func beginAttempt(_ t: Double) {
    arrivalHits = 0
    attempt += 1
    began = t
    let scale = duration / 60
    let elapsed = t - (start ?? t)
    if pass == 1 {
      // Reserve time for each stop and leave twelve seconds for retries.
      let available = 48 * scale - elapsed
      let reserved = Double(queue.count - 1) * 1.85 * scale
      deadline = t + max(0, min(3.5 * scale, available - reserved))
    } else {
      // Give every missed point a turn before another lap.
      let remaining = max(0, duration - elapsed)
      deadline = t + min(6, remaining / Double(max(1, queue.count)))
    }
  }

  private mutating func advance(_ t: Double) {
    guard let first = destination else { return }
    let arrived = pass == 1 ? arrivalHits >= Self.required : regions[first].complete
    if !arrived && t < deadline { return }
    if !regions[first].complete { timeouts.append(first) }
    queue.removeFirst()
    if pass > 1 { queue.removeAll { regions[$0].complete } }
    if queue.isEmpty && !detailed {
      pass += 1
      // Freeze a short route for this retry lap. Start near the current
      // pose and give partially collected points priority on close ties.
      var missing = regions.indices.filter { !regions[$0].complete }
      var x = yaw
      var y = pitch
      while !missing.isEmpty {
        func cost(_ i: Int) -> Float {
          hypot(regions[i].yaw - x, regions[i].pitch - y) - Float(regions[i].hits) * 2
        }
        guard let i = missing.min(by: { cost($0) < cost($1) }) else { break }
        queue.append(i)
        missing.removeAll { $0 == i }
        x = regions[i].yaw
        y = regions[i].pitch
      }
    }
    if !queue.isEmpty { beginAttempt(t) }
  }

  private mutating func retarget(_ t: Double) {
    advance(t)
    guard let destination else {
      goal = nil
      return
    }
    let crossing = abs(yaw) > 6 && yaw * regions[destination].yaw < 0
    goal = step(toward: recovering || crossing ? 0 : destination)
  }
  private func step(toward end: Int) -> Int {
    guard gap(end) > 26 else { return end }
    // On the way home use the horizontal centerline, never a diagonal detour.
    if end == 0, abs(yaw) > 20 {
      let level = regions.indices.filter {
        regions[$0].pitch == 0 && regions[$0].yaw * yaw > 0 && abs(regions[$0].yaw) < abs(yaw)
          && gap($0) <= 26
      }
      if let next = level.min(by: { abs(regions[$0].yaw) < abs(regions[$1].yaw) }) { return next }
    }
    func remaining(_ i: Int) -> Float {
      hypot(regions[i].yaw - regions[end].yaw, regions[i].pitch - regions[end].pitch)
    }
    let candidates = regions.indices.filter {
      gap($0) > 6 && gap($0) <= 26 && remaining($0) < gap(end)
        && (abs(yaw) <= 6 || regions[$0].yaw * yaw >= 0)
    }
    return candidates.min { remaining($0) < remaining($1) } ?? regions.indices.min {
      gap($0) < gap($1)
    }!
  }

  private mutating func retreat(_ t: Double) {
    recovering = true
    warning = "Ease back toward center"
    goal = step(toward: 0)
  }

  var prompt: String {
    if finished { return "All angles captured. You can save now." }
    if !warning.isEmpty { return warning }
    if neutral == nil { return "Look straight ahead" }
    guard let goal else {
      if current == target { return "Hold still" }
      if abs(yaw) > 6 { return "Turn to center" }
      switch target {
      case 0: return "Look straight ahead"
      case 1: return "Turn slowly to your left"
      case 2: return firstSide > 0 ? "Turn slowly to your right" : "Turn slowly to your left"
      case 3: return "Lift your chin slightly"
      default: return "Lower your chin slightly"
      }
    }
    let dx = Self.userX(regions[goal].yaw) - Self.userX(yaw)
    let dy = regions[goal].pitch - pitch
    if goal == destination && gap(goal) <= 9
      && regions.indices.min(by: { gap($0) < gap($1) }) == goal
    {
      return "Hold still"
    }
    // Returning from a turn is not a request to face the opposite side.
    let inward = abs(yaw) > 6 && dx * Self.userX(yaw) < 0
    if inward && (abs(dx) > 6 || abs(dx) > abs(dy)) {
      if regions[goal].yaw == 0 || destination.map({ regions[$0].yaw * yaw <= 0 }) == true {
        return "Turn to center"
      }
      return "Turn slightly toward center"
    }
    if abs(dx) > 8 && abs(dy) > 8 {
      if dy > 0 { return dx < 0 ? "Up and to your left" : "Up and to your right" }
      return dx < 0 ? "Down and to your left" : "Down and to your right"
    }
    if abs(dx) > abs(dy) {
      if abs(dx) > 20 { return dx < 0 ? "Turn slowly to your left" : "Turn slowly to your right" }
      return dx < 0 ? "A little to your left" : "A little to your right"
    }
    return dy > 0 ? "Lift your chin slightly" : "Lower your chin slightly"
  }
  // Once aligned on one axis, give just the small remaining correction.
  var cue: String {
    let text = prompt
    guard let goal, visible, warning.isEmpty, !finished else { return text }
    if text == "Hold still" { return "Hold" }
    if text == "Turn to center" && abs(yaw) <= 17 { return "Center" }
    if text == "Turn slightly toward center" || text == "Turn to center" { return text }
    let dx = Self.userX(regions[goal].yaw) - Self.userX(yaw)
    let dy = regions[goal].pitch - pitch
    let small = gap(goal) <= 18 || now - began >= 1.6
    if small && (abs(dx) < 8 || abs(dy) < 8 || now - began >= 1.6) {
      if abs(dx) > abs(dy) { return dx < 0 ? "Left" : "Right" }
      return dy > 0 ? "Up" : "Down"
    }
    return text
  }
  mutating func update(
    _ pose: simd_float4x4?, at t: Double, distance: Float?, usable: Bool, sharp: Bool,
    neutralFace: Bool
  ) -> Int? {
    if start == nil {
      start = t
      beginAttempt(t)
    }
    now = t
    defer { retarget(t) }
    visible = false
    warning = ""
    current = nil
    guard let pose else {
      retreat(t)
      previous = nil
      return nil
    }
    if distance == nil && abs(yaw) > 30 {
      retreat(t)
      return nil
    }
    guard let distance else {
      warning = "Center your face"
      return nil
    }
    if distance < 0.28 {
      warning = "Move back"
      return nil
    }
    if distance > 0.52 {
      warning = "Move closer"
      return nil
    }
    if neutral == nil {
      guard usable && sharp && neutralFace else {
        warning = "Relax your face"
        return nil
      }
      neutral = pose
    }
    let axis = (simd_inverse(neutral!) * pose).columns.2
    let n = SIMD3(axis.x, axis.y, axis.z)
    // On the front camera, turning physically left moves the neutral-relative
    // forward axis toward negative X. Convert once to the guide’s left-positive yaw.
    yaw = atan2(-n.x, n.z) * 180 / .pi
    pitch = atan2(n.y, hypot(n.x, n.z)) * 180 / .pi
    speed = 0
    if let (time, last) = previous, t > time {
      speed = acos(min(1, max(-1, simd_dot(n, last)))) * 180 / .pi / Float(t - time)
    }
    previous = (t, n)
    visible = true

    if abs(yaw) <= 30 { recovering = false }
    if abs(yaw) > 48 || (abs(yaw) >= 34 && (!neutralFace || !usable || !sharp)) {
      retreat(t)
      return nil
    }
    // Still count good observations as the user returns from a failed turn.
    if recovering {
      warning = "Ease back toward center"
      if !neutralFace || !usable || !sharp || speed >= 50 { return nil }
    }
    guard speed < 50 else {
      warning = "Slow down"
      return nil
    }
    guard usable else {
      warning = "Center your face"
      return nil
    }
    guard sharp else {
      warning = "Hold still for detail"
      return nil
    }
    guard neutralFace else {
      warning = "Relax your face"
      return nil
    }
    // Broad guided views are independent of the 13 detailed reconstruction bins.
    if abs(yaw) <= 12 && abs(pitch) <= 10 {
      current = 0
    } else if (18...50).contains(abs(yaw)) && abs(pitch) <= 14 {
      if firstSide == 0 { firstSide = yaw > 0 ? 1 : -1 }
      current = yaw * firstSide > 0 ? 1 : 2
    } else if abs(yaw) <= 15 && (13...35).contains(abs(pitch)) {
      current = pitch > 0 ? 3 : 4
    }
    if let current { hits[current] += 1 }

    guard let i = regions.indices.min(by: { gap($0) < gap($1) }), gap(i) <= 9 else {
      return nil
    }
    if i == destination { arrivalHits += 1 }
    regions[i].hits += 1
    return i
  }
}

// Central luma Laplacian variance, sampled on a sparse grid.
func sharpness(_ image: CVPixelBuffer) -> Double {
  guard CVPixelBufferGetPlaneCount(image) > 0,
    CVPixelBufferLockBaseAddress(image, .readOnly) == kCVReturnSuccess
  else { return 0 }
  defer { CVPixelBufferUnlockBaseAddress(image, .readOnly) }
  guard let p = CVPixelBufferGetBaseAddressOfPlane(image, 0)?.assumingMemoryBound(to: UInt8.self)
  else { return 0 }
  let w = CVPixelBufferGetWidthOfPlane(image, 0)
  let h = CVPixelBufferGetHeightOfPlane(image, 0)
  let row = CVPixelBufferGetBytesPerRowOfPlane(image, 0)
  var sum = 0.0
  var squares = 0.0
  var count = 0.0
  for y in stride(from: h / 4, to: h * 3 / 4, by: max(1, h / 120)) {
    for x in stride(from: w / 4, to: w * 3 / 4, by: max(1, w / 120)) {
      let i = y * row + x
      let diff = Int(p[i - 1]) + Int(p[i + 1]) + Int(p[i - row]) + Int(p[i + row]) - 4 * Int(p[i])
      sum += Double(diff)
      squares += Double(diff * diff)
      count += 1
    }
  }
  return squares / count - pow(sum / count, 2)
}

func rows(_ m: simd_float4x4) -> [[Float]] {
  (0..<4).map { [m[0][$0], m[1][$0], m[2][$0], m[3][$0]] }
}
