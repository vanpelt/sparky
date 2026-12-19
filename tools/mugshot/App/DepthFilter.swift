import Foundation

// Range-weighted spatial averaging in meters, applied only to a preview copy.
enum DepthFilter: String, CaseIterable {
  case off = "Original"
  case light = "Light"
  case smooth = "Smooth"

  func apply(_ input: Data, width: Int, height: Int) -> Data {
    guard self != .off, width > 0, height > 0, input.count == width * height * 4 else {
      return input
    }
    let radius = self == .light ? 2 : 4
    let spatial: Float = self == .light ? 1.2 : 2.2
    let sigma: Float = self == .light ? 0.0025 : 0.004
    // Lookup table with 0.1 mm steps. Samples beyond 3 sigma don't contribute.
    let weights = (0...Int(sigma * 30000)).map { i -> Float in
      let x = Float(i) * 0.0001 / sigma
      return exp(-0.5 * x * x)
    }
    var taps = [(Int, Int, Float)]()
    for y in -radius...radius {
      for x in -radius...radius where x * x + y * y <= radius * radius {
        taps.append((x, y, exp(-Float(x * x + y * y) / (2 * spatial * spatial))))
      }
    }
    var output = input
    input.withUnsafeBytes { raw in
      let z = raw.bindMemory(to: Float.self)
      output.withUnsafeMutableBytes { bytes in
        let filtered = bytes.bindMemory(to: Float.self)
        for y in 0..<height {
          for x in 0..<width {
            let i = y * width + x
            let center = z[i]
            guard center.isFinite, center > 0 else { continue }
            var sum: Float = 0
            var total: Float = 0
            for (dx, dy, weight) in taps {
              let u = x + dx
              let v = y + dy
              guard u >= 0, u < width, v >= 0, v < height else { continue }
              let neighbor = z[v * width + u]
              let delta = neighbor - center
              guard neighbor > 0, abs(delta) <= 3 * sigma else { continue }
              let w = weight * weights[min(weights.count - 1, Int(abs(delta) * 10000))]
              total += w
              sum += w * delta
            }
            filtered[i] = center + sum / total
          }
        }
      }
    }
    return output
  }
}
