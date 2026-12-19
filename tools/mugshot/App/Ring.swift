import Foundation

// Screen coordinates relative to neutral. +X is the user's right, +Y is down.
struct Ring {
  static let sectors = 16
  private(set) var hits = Array(repeating: 0, count: sectors)
  private var samples = [SIMD2<Double>]()
  private var neutral: SIMD2<Double>?
  private var prior: SIMD2<Double>?
  private(set) var active: Int?
  private(set) var hint = "Look straight ahead"
  private var lastTime: Double?
  var count: Int { hits.filter { $0 >= 2 }.count }

  mutating func observe(_ direction: SIMD2<Double>?, time: Double) {
    active = nil
    guard let direction, direction.x.isFinite, direction.y.isFinite else {
      hint = "Center your face in the ring"
      prior = nil
      if neutral == nil { samples.removeAll() }
      return
    }
    if neutral == nil {
      if let first = samples.first, hypot(first.x - direction.x, first.y - direction.y) > 6 {
        samples.removeAll()
      }
      samples.append(direction)
      guard samples.count >= 4 else { return }
      neutral = samples.reduce(.zero, +) / Double(samples.count)
    }
    let delta = (direction - neutral!) / SIMD2(22, 17)
    let last = prior
    prior = delta
    defer { lastTime = time }
    guard count < Self.sectors else {
      hint = "Full circle · Stop when ready"
      return
    }
    let radius = hypot(delta.x, delta.y)
    guard radius >= 0.70 else {
      hint = "Trace a slow circle with your nose"
      return
    }
    guard radius < 2.25 else {
      hint = "Ease back toward center"
      return
    }
    let sector = Self.index(delta)
    active = sector
    guard let last, let lastTime, time > lastTime, time - lastTime < 0.55 else { return }
    let change = hypot(delta.x - last.x, delta.y - last.y)
    guard change / (time - lastTime) < 3.2 else {
      hint = "Slow down"
      return
    }
    // Two observations in the same slice, with no synthetic gap filling.
    if Self.index(last) == sector && (0.70..<2.25).contains(hypot(last.x, last.y)) {
      hits[sector] = 2
    } else {
      hits[sector] = max(1, hits[sector])
    }
    hint = count == Self.sectors ? "Full circle · Stop when ready" : "Follow the unlit segments"
  }
  static func index(_ p: SIMD2<Double>) -> Int {
    let a = atan2(p.x, -p.y)
    return (Int((a * Double(sectors) / (2 * .pi)).rounded()) + sectors) % sectors
  }
}
