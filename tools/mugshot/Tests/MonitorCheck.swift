import CoreImage
import Foundation
import Vision

@main struct MonitorCheck {
  static func main() {
    let host = MonitorLink()
    let client = MonitorLink()
    precondition(MonitorTicket("bad") == nil)
    var actions = [MonitorAction]()
    var paired = false
    var displayed = 0
    var notices = [String]()
    var closed = false
    host.onClose = { closed = true }
    let timer = Timer.scheduledTimer(withTimeInterval: 0.1, repeats: true) { _ in
      if (!host.problem.isEmpty && !closed) || !client.problem.isEmpty {
        print("Link error", host.problem, client.problem)
        exit(1)
      }
      if let ticket = host.ticket, !paired {
        paired = true
        let qr = CIFilter(
          name: "CIQRCodeGenerator",
          parameters: ["inputMessage": Data(ticket.code.utf8), "inputCorrectionLevel": "M"])!
          .outputImage!.transformed(by: CGAffineTransform(scaleX: 8, y: 8))
        let image = CIContext().createCGImage(qr, from: qr.extent)!
        let request = VNDetectBarcodesRequest()
        request.symbologies = [.qr]
        try! VNImageRequestHandler(cgImage: image).perform([request])
        let read = request.results!.first!.payloadStringValue!
        precondition(read == ticket.code)
        client.join(MonitorTicket(read)!)
      }
      if host.connected && !actions.contains(.save) {
        host.push(
          ViewfinderFrame(
            jpeg: Data(repeating: 42, count: 75000), kind: "Eye detail", lens: "Telephoto",
            distance: 128, cue: "Hold", alignment: "", eyes: [[0.3, 0.5], [0.7, 0.5]], count: 1,
            total: 4, running: true, teleAvailable: true, wide: false))
      }
      if actions == [.start, .pause, .save] && displayed >= 3 && notices == ["Saving", "Saved"]
        && closed
      {
        print("Monitor frames, commands and pairing passed")
        host.stop()
        client.stop()
        exit(0)
      }
    }
    host.onAction = { action in
      actions.append(action)
      if action == .save {
        host.saving()
        host.acknowledgeSave()
      }
    }
    client.onFrame = { frame in
      if frame.jpeg.isEmpty {
        notices.append(frame.cue)
        if frame.cue == "Saved" { client.stop() }
        return
      }
      precondition(frame.jpeg.count == 75000 && frame.eyes.count == 2)
      displayed += 1
      if displayed == 1 { client.command(.start) }
      if displayed == 2 { client.command(.pause) }
      if displayed == 3 { client.command(.save) }
    }
    host.host()
    RunLoop.main.run(until: Date().addingTimeInterval(18))
    timer.invalidate()
    print("Timed out", paired, host.connected, client.connected)
    exit(1)
  }
}
