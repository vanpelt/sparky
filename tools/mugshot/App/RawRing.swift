import SwiftUI
import Vision

// One frame in flight, separate from the synchronized capture writer.
final class FaceSampler {
  private let worker = DispatchQueue(label: "Mugshot.angles", qos: .userInitiated)
  private let gate = DispatchSemaphore(value: 1)
  private let context = CIContext()
  func sample(_ buffer: CVPixelBuffer, completion: @escaping (SIMD2<Double>?) -> Void) {
    guard gate.wait(timeout: .now()) == .success else { return }
    worker.async {
      defer { self.gate.signal() }
      let angle: SIMD2<Double>? = autoreleasepool {
        let image = CIImage(cvPixelBuffer: buffer)
        let scale = 640 / image.extent.width
        let small = image.transformed(by: CGAffineTransform(scaleX: scale, y: scale))
        guard let cg = self.context.createCGImage(small, from: small.extent) else { return nil }
        let request = VNDetectFaceRectanglesRequest()
        do { try VNImageRequestHandler(cgImage: cg, orientation: .right).perform([request]) } catch
        { return nil }
        guard let faces = request.results, faces.count == 1, let face = faces.first,
          face.confidence >= 0.65,
          abs(face.boundingBox.midX - 0.5) < 0.22, abs(face.boundingBox.midY - 0.5) < 0.25,
          let yaw = face.yaw?.doubleValue, let pitch = face.pitch?.doubleValue
        else { return nil }
        return SIMD2(yaw, pitch) * (180 / Double.pi)
      }
      completion(angle)
    }
  }
}

struct RawRing: View {
  let ring: Ring
  var body: some View {
    GeometryReader { geo in
      let size = min(geo.size.width - 32, geo.size.height - 104)
      let radius = max(1, size / 2)
      ZStack {
        ForEach(0..<Ring.sectors, id: \.self) { i in
          let done = ring.hits[i] >= 2
          let active = ring.active == i
          let step = 1 / CGFloat(Ring.sectors)
          Circle().trim(from: step * 0.08, to: step * 0.92)
            .stroke(
              active
                ? Color.white : done ? .mint : ring.hits[i] > 0 ? .yellow : .white.opacity(0.32),
              style: StrokeStyle(lineWidth: active ? 9 : 6, lineCap: .round)
            )
            .rotationEffect(.degrees(-90 + (Double(i) - 0.5) * 360 / Double(Ring.sectors)))
            .shadow(color: .black.opacity(0.7), radius: 2)
        }
      }.frame(width: radius * 2, height: radius * 2)
        .position(x: geo.size.width / 2, y: geo.size.height / 2 - 10)
        .animation(.easeOut(duration: 0.16), value: ring.hits)
    }.allowsHitTesting(false)
  }
}
