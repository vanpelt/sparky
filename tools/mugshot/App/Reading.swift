import CoreVideo
import Foundation

struct Reading {
  let w: Int, h: Int, bytes: Data
  let distance: Float?
  let validFraction: Float
  init(_ buffer: CVPixelBuffer) throws {
    let width = CVPixelBufferGetWidth(buffer)
    let height = CVPixelBufferGetHeight(buffer)
    w = width
    h = height
    guard CVPixelBufferLockBaseAddress(buffer, .readOnly) == kCVReturnSuccess else {
      throw Failure("Depth unavailable")
    }
    defer { CVPixelBufferUnlockBaseAddress(buffer, .readOnly) }
    guard let ptr = CVPixelBufferGetBaseAddress(buffer) else {
      throw Failure("Missing depth pixels")
    }
    var data = Data(capacity: width * height * 4)
    for y in 0..<height {
      data.append(
        ptr.advanced(by: y * CVPixelBufferGetBytesPerRow(buffer)).assumingMemoryBound(
          to: UInt8.self), count: width * 4)
    }
    bytes = data
    let stats = data.withUnsafeBytes { raw -> (Float?, Float) in
      let pixels = raw.bindMemory(to: Float.self)
      var values = [Float]()
      var total = 0
      for y in height * 4 / 10..<height * 6 / 10 {
        for x in stride(from: width * 4 / 10, to: width * 6 / 10, by: 4) {
          let z = pixels[y * width + x]
          total += 1
          if z.isFinite && z > 0 { values.append(z) }
        }
      }
      return (
        values.isEmpty ? nil : values.sorted()[values.count / 2],
        Float(values.count) / Float(max(1, total))
      )
    }
    distance = stats.0
    validFraction = stats.1
  }
}
struct Failure: LocalizedError {
  let errorDescription: String?
  init(_ message: String) { errorDescription = message }
}
