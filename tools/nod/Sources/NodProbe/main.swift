import CoreVideo
import Foundation
import ImageIO
import NodKit
import UniformTypeIdentifiers
import VideoToolbox

// nod-probe — a headless look at the link, for debugging a camera (or the mock).
//
//   nod-probe                 talk to the built-in mock camera
//   nod-probe 192.168.2.1     talk to a real camera you're already on Wi-Fi with
//   nod-probe ... --dump out.bin    also save the video elementary stream
//   nod-probe ... --raw out.raw     also save every datagram (u16 length, u32 ms, bytes)
//   nod-probe ... --seconds 20 --still   run longer; don't nudge the gimbal
//   nod-probe ... --ask 02:19[:hex][@secs]  send a command (set:id:payload) and print the reply
//   nod-probe --decode out.bin [frame.png]   decode a saved stream offline

setvbuf(stdout, nil, _IOLBF, 0)
var args = Array(CommandLine.arguments.dropFirst())
func savePNG(_ buffer: CVPixelBuffer, to path: String) {
    var image: CGImage?
    VTCreateCGImageFromCVPixelBuffer(buffer, options: nil, imageOut: &image)
    guard let image, let dest = CGImageDestinationCreateWithURL(URL(fileURLWithPath: path) as CFURL, UTType.png.identifier as CFString, 1, nil) else { return }
    CGImageDestinationAddImage(dest, image, nil)
    CGImageDestinationFinalize(dest)
}

// --parse-list camera.log: decode the file-list chunks Nod logged ("list 00/27 …" lines).
if let i = args.firstIndex(of: "--parse-list"), i + 1 < args.count {
    let text = (try? String(contentsOfFile: args[i + 1], encoding: .utf8)) ?? ""
    var bytes: [UInt8] = []
    for line in text.split(separator: "\n") {
        guard let range = line.range(of: "list 00/27") else { continue }
        let chunk = line[range.upperBound...].split(separator: " ").compactMap { UInt8($0, radix: 16) }
        if chunk.count > 10, chunk[1] == 0x01 { bytes += chunk[10...] }
    }
    let files = MediaFile.parse(bytes)
    print("\(files.count) files")
    for file in files {
        print(String(format: "  %@  handle %@  size %@  trusted %@", file.name,
                     file.handle.map { String(format: "%08x", $0) } ?? "?", file.size.map(String.init) ?? "?",
                     MediaFile.handleIsTrustworthy(file, among: files) ? "yes" : "NO"))
    }
    exit(0)
}

if let i = args.firstIndex(of: "--decode"), i + 1 < args.count {
    let bytes = [UInt8](try Data(contentsOf: URL(fileURLWithPath: args[i + 1])))
    let decoder = VideoDecoder()
    var last: CVPixelBuffer?
    decoder.onFrame = { last = $0 }
    var offset = 0
    while offset < bytes.count {   // in datagram-sized bites, as it would arrive
        let end = min(bytes.count, offset + 1400)
        decoder.ingest(Array(bytes[offset..<end]))
        offset = end
    }
    decoder.drain()
    let size = last.map { "\(CVPixelBufferGetWidth($0))x\(CVPixelBufferGetHeight($0))" } ?? "—"
    print("\(decoder.codec ?? "unknown codec"): decoded \(decoder.decodedFrames) frames at \(size)")
    if let last, i + 2 < args.count { savePNG(last, to: args[i + 2]) }
    exit(decoder.decodedFrames > 0 ? 0 : 2)
}

var dumpPath: String?
if let i = args.firstIndex(of: "--dump"), i + 1 < args.count {
    dumpPath = args[i + 1]
    args.removeSubrange(i...i + 1)
}
var rawPath: String?
if let i = args.firstIndex(of: "--raw"), i + 1 < args.count {
    rawPath = args[i + 1]
    args.removeSubrange(i...i + 1)
}
var seconds = 6.0
if let i = args.firstIndex(of: "--seconds"), i + 1 < args.count {
    seconds = Double(args[i + 1]) ?? seconds
    args.removeSubrange(i...i + 1)
}
// --ask 02:19[:payload hex] (repeatable): send a command wanting a reply, print what comes back.
var questions: [(set: UInt8, id: UInt8, payload: [UInt8], at: Double?)] = []
while let i = args.firstIndex(of: "--ask"), i + 1 < args.count {
    // An "@seconds" suffix says when to send it.
    let timed = args[i + 1].split(separator: "@").map(String.init)
    let at = timed.count > 1 ? Double(timed[1]) : nil
    let parts = timed[0].split(separator: ":").map(String.init)
    if parts.count >= 2, let set = UInt8(parts[0], radix: 16), let id = UInt8(parts[1], radix: 16) {
        var payload: [UInt8] = []
        if parts.count > 2 {
            let hex = Array(parts[2])
            payload = stride(from: 0, to: hex.count - 1, by: 2).compactMap { UInt8(String(hex[$0...$0 + 1]), radix: 16) }
        }
        questions.append((set, id, payload, at))
    }
    args.removeSubrange(i...i + 1)
}
// --heartbeat 00011400: override the camera heartbeat's payload (an experiment knob).
var heartbeat: [UInt8]?
if let i = args.firstIndex(of: "--heartbeat"), i + 1 < args.count {
    let hex = Array(args[i + 1])
    heartbeat = stride(from: 0, to: hex.count - 1, by: 2).compactMap { UInt8(String(hex[$0...$0 + 1]), radix: 16) }
    args.removeSubrange(i...i + 1)
}
let noMove = args.contains("--still")
args.removeAll { $0 == "--still" }

var mock: MockCamera?
let link: DJILink
if let host = args.first {
    let iface = LocalNetwork.interface(sharingSubnetWith: host)
    print("camera \(host) via \(iface?.name ?? "default route")")
    link = DJILink(host: host, interface: iface?.name)
} else {
    let m = try MockCamera()
    m.start()
    mock = m
    print("mock camera on 127.0.0.1:\(m.port)")
    link = DJILink(host: "127.0.0.1", port: m.port)
}

if let heartbeat { link.cameraHeartbeat = heartbeat }
let decoder = VideoDecoder()
var lastSize = "—"
decoder.onFrame = { lastSize = "\(CVPixelBufferGetWidth($0))x\(CVPixelBufferGetHeight($0))" }
var telemetry = Telemetry()
var seen: [String: Int] = [:]
var dump: FileHandle?
if let dumpPath {
    FileManager.default.createFile(atPath: dumpPath, contents: nil)
    dump = FileHandle(forWritingAtPath: dumpPath)
}

// --raw saves every datagram, each prefixed with its 2-byte little-endian length.
var raw: FileHandle?
if let rawPath {
    FileManager.default.createFile(atPath: rawPath, contents: nil)
    raw = FileHandle(forWritingAtPath: rawPath)
}
let began = Date()
link.onRaw = { bytes in
    // Record layout: u16 length, u32 milliseconds since start, datagram.
    let ms = UInt32(Date().timeIntervalSince(began) * 1000)
    raw?.write(Data([UInt8(bytes.count & 0xFF), UInt8(bytes.count >> 8),
                     UInt8(ms & 0xFF), UInt8((ms >> 8) & 0xFF), UInt8((ms >> 16) & 0xFF), UInt8(ms >> 24)] + bytes))
}

link.onVideo = { bytes in
    dump?.write(Data(bytes))
    decoder.ingest(bytes)
}
link.onDUML = { p in
    if p.cmdType & 0x4 != 0, questions.contains(where: { $0.set == p.cmdSet && $0.id == p.cmdID }) {
        print(String(format: "reply %02x/%02x  ", p.cmdSet, p.cmdID) + p.payload.map { String(format: "%02x", $0) }.joined(separator: " "))
    }
    _ = telemetry.apply(p)
    seen[String(format: "set %02x cmd %02x from dev %d (%dB)", p.cmdSet, p.cmdID, p.senderType, p.payload.count), default: 0] += 1
}

link.connect { result in
    switch result {
    case .failure(let error):
        print("handshake failed: \(error.localizedDescription)")
        exit(1)
    case .success:
        print("handshake ok")
        link.start()
        link.startVideo()
        // Pan right for a moment so attitude feedback is visible.
        for (n, q) in questions.enumerated() {
            DispatchQueue.global().asyncAfter(deadline: .now() + (q.at ?? 1.5 + Double(n) * 0.4)) {
                link.request(DUML.Packet(receiverType: DUML.Device.camera, cmdSet: q.set, cmdID: q.id, payload: q.payload)) { code in
                    print(String(format: "ask %02x/%02x → ", q.set, q.id) + (code.map { String(format: "return code %02x", $0) } ?? "no reply"))
                }
            }
        }
        guard !noMove else { return }
        DispatchQueue.global().asyncAfter(deadline: .now() + 2) { link.setGimbalSpeed(yaw: 0.5, pitch: 0.2) }
        DispatchQueue.global().asyncAfter(deadline: .now() + 3.5) { link.setGimbalSpeed(yaw: 0, pitch: 0) }
    }
}

for second in 1...Int(seconds) {
    Thread.sleep(forTimeInterval: 1)
    let s = link.snapshot()
    print(String(format: "t+%ds  rx %d pkts  video %d pkts %.2f MB  decoded %d (%@ %@)  yaw %.1f pitch %.1f  battery %@  rec %@",
                 second, s.rxPackets, s.videoPackets, Double(s.videoBytes) / 1e6, decoder.decodedFrames, decoder.codec ?? "?", lastSize,
                 telemetry.yaw, telemetry.pitch, telemetry.battery.map { "\($0)%" } ?? "—",
                 telemetry.recording ? "yes" : "no"))
}

let final = link.snapshot()
print("frame types:", final.typeCounts.sorted { $0.key < $1.key }.map { "\($0.key)×\($0.value)" }.joined(separator: " "))
for (key, count) in seen.sorted(by: { $0.key < $1.key }) { print("  \(count)× \(key)") }
link.stop()
mock?.stop()
Thread.sleep(forTimeInterval: 0.3)
exit(decoder.decodedFrames > 0 ? 0 : 2)
