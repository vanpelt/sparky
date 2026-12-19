// Spike: drive a Sony over USB through ImageCaptureCore's raw PTP pass-through, on the Mac,
// to see whether the same Camera Remote Command ops Rig sends over Wi-Fi PTP/IP work over USB.
//   swiftc -O -o usb-probe usb-probe.swift && ./usb-probe [seconds] [outdir]
// Camera: USB connection mode "PC Remote" (Remote shooting on, USB).
import Foundation
import ImageCaptureCore

func u16(_ v: UInt16) -> [UInt8] { [UInt8(v & 0xFF), UInt8(v >> 8)] }
func u32(_ v: UInt32) -> [UInt8] { (0..<4).map { UInt8((v >> (8 * $0)) & 0xFF) } }
func rd16(_ b: [UInt8], _ i: Int) -> UInt16 { UInt16(b[i]) | UInt16(b[i + 1]) << 8 }
func rd32(_ b: [UInt8], _ i: Int) -> UInt32 { (0..<4).reduce(0) { $0 | UInt32(b[i + $1]) << (8 * $1) } }
func hex(_ b: some Collection<UInt8>, _ n: Int = 32) -> String { b.prefix(n).map { String(format: "%02X", $0) }.joined(separator: " ") }

let frames = CommandLine.arguments.count > 1 ? Int(CommandLine.arguments[1]) ?? 5 : 5 // seconds of live view
let outDir = URL(fileURLWithPath: CommandLine.arguments.count > 2 ? CommandLine.arguments[2] : FileManager.default.currentDirectoryPath)
let t0 = Date()
func log(_ s: String) { print(String(format: "%7.3f ", Date().timeIntervalSince(t0)) + s); fflush(stdout) }

final class Probe: NSObject, ICDeviceBrowserDelegate, ICCameraDeviceDelegate {
    let browser = ICDeviceBrowser()
    var camera: ICCameraDevice?
    var tx: UInt32 = 0
    let queue = DispatchQueue(label: "probe")

    func start() {
        browser.delegate = self
        browser.browsedDeviceTypeMask = ICDeviceTypeMask(rawValue: ICDeviceTypeMask.camera.rawValue | ICDeviceLocationTypeMask.local.rawValue)!
        #if os(iOS) // iOS asks the person once; the Mac doesn't.
        log("authorization: control \(browser.controlAuthorizationStatus.rawValue), contents \(browser.contentsAuthorizationStatus.rawValue)")
        browser.requestControlAuthorization { status in log("control authorization: \(status.rawValue)") }
        #endif
        browser.start()
        log("browsing")
    }

    func deviceBrowser(_ browser: ICDeviceBrowser, didAdd device: ICDevice, moreComing: Bool) {
        log("found \(device.name ?? "?") type \(device.type.rawValue) transport \(device.transportType ?? "?") caps \(device.capabilities)")
        guard camera == nil, let cam = device as? ICCameraDevice else { return }
        camera = cam
        cam.delegate = self
        cam.requestOpenSession(options: nil) { error in
            log("open session: \(error.map { "\($0)" } ?? "ok")")
            if error == nil { self.queue.async { self.run() } } else { exit(1) }
        }
    }
    func deviceBrowser(_ browser: ICDeviceBrowser, didRemove device: ICDevice, moreGoing: Bool) { log("removed \(device.name ?? "?")") }
    func didRemove(_ device: ICDevice) { log("device removed") }
    func device(_ device: ICDevice, didOpenSessionWithError error: (any Error)?) {}
    func device(_ device: ICDevice, didCloseSessionWithError error: (any Error)?) { log("session closed") }
    func deviceDidBecomeReady(withCompleteContentCatalog device: ICCameraDevice) { log("catalog ready, \(device.mediaFiles?.count ?? 0) files") }
    func cameraDevice(_ camera: ICCameraDevice, didAdd items: [ICCameraItem]) {}
    func cameraDevice(_ camera: ICCameraDevice, didRemove items: [ICCameraItem]) {}
    func cameraDevice(_ camera: ICCameraDevice, didRenameItems items: [ICCameraItem]) {}
    func cameraDevice(_ camera: ICCameraDevice, didReceiveThumbnail thumbnail: CGImage?, for item: ICCameraItem, error: (any Error)?) {}
    func cameraDevice(_ camera: ICCameraDevice, didReceiveMetadata metadata: [AnyHashable: Any]?, for item: ICCameraItem, error: (any Error)?) {}
    func cameraDeviceDidChangeCapability(_ camera: ICCameraDevice) {}
    func cameraDeviceDidRemoveAccessRestriction(_ device: ICDevice) {}
    func cameraDeviceDidEnableAccessRestriction(_ device: ICDevice) {}
    func cameraDevice(_ camera: ICCameraDevice, didReceivePTPEvent eventData: Data) {
        log("event \(hex([UInt8](eventData), 24))")
    }

    /// One PTP transaction: a USB command container, optional data out. Returns (rc, data in).
    func op(_ code: UInt16, _ params: [UInt32] = [], out: [UInt8]? = nil, quiet: Bool = false) -> (UInt16, [UInt8]) {
        tx += 1
        var cmd = u32(UInt32(12 + 4 * params.count)) + u16(1) + u16(code) + u32(tx)
        for p in params { cmd += u32(p) }
        let done = DispatchSemaphore(value: 0)
        var result: (UInt16, [UInt8]) = (0, [])
        let start = Date()
        camera!.requestSendPTPCommand(Data(cmd), outData: out.map { Data($0) }) { data, response, error in
            let r = [UInt8](response)
            let rc = r.count >= 8 ? rd16(r, 6) : 0
            result = (rc, [UInt8](data))
            if !quiet || rc != 0x2001 {
                log(String(format: "op %04X %@ -> rc %04X, %d bytes in %.0f ms%@  resp[%@] data[%@]", code,
                           params.map { String(format: "%X", $0) }.joined(separator: ","), rc, data.count,
                           Date().timeIntervalSince(start) * 1000, error.map { " error \($0)" } ?? "", hex(r), hex([UInt8](data), 16)))
            }
            done.signal()
        }
        done.wait()
        return result
    }

    func run() {
        let (_, info) = op(0x1001) // GetDeviceInfo
        if info.count > 8 {
            // Vendor extension ID at 2, then the description string; just show the ops Sony lists.
            log("device info \(info.count) bytes, vendor ext \(String(format: "%08X", rd32(info, 2)))")
        }
        for (code, params) in [(UInt16(0x9201), [UInt32(1), 0, 0]), (0x9201, [2, 0, 0]), (0x9202, [0x012C, 0, 0]),
                               (0x9201, [3, 0, 0]), (0x9202, [0x012C, 0, 0])] {
            _ = op(code, params)
            Thread.sleep(forTimeInterval: 0.3)
        }
        Thread.sleep(forTimeInterval: 1)
        let (rc, props) = op(0x9209, [0]) // GetAllExtDevicePropInfo
        log("settings: rc \(String(format: "%04X", rc)), \(props.count) bytes, \(props.count >= 8 ? rd32(props, 0) : 0) properties")
        _ = op(0x1008, [0xFFFF_C002]) // GetObjectInfo on live view
        var got = 0, bytes = 0
        let t = Date()
        // Poll for `frames` seconds; 200F means no new frame yet, so wait a moment and ask again.
        var i = 0, notReady = 0
        while Date().timeIntervalSince(t) < Double(frames) {
            let (rc, data) = op(0x1009, [0xFFFF_C002], quiet: true) // GetObject: live view
            if rc == 0x200F { notReady += 1; Thread.sleep(forTimeInterval: 0.005); continue }
            defer { i += 1 }
            guard rc == 0x2001, let s = data.indices.dropLast().first(where: { data[$0] == 0xFF && data[$0 + 1] == 0xD8 }) else { continue }
            let jpeg = Data(data[s...])
            got += 1; bytes += jpeg.count
            if i < 3 {
                let url = outDir.appendingPathComponent("usb-liveview-\(i).jpg")
                try? jpeg.write(to: url)
                log("frame \(i): \(jpeg.count / 1024) KB, header \(hex(data.prefix(s), 16)) -> \(url.lastPathComponent)")
            }
        }
        let secs = Date().timeIntervalSince(t)
        log(String(format: "%d frames (%d not-ready polls) in %.2f s: %.1f fps, %d KB a frame", got, notReady, secs, Double(got) / secs, got > 0 ? bytes / got / 1024 : 0))
        camera!.requestCloseSession(options: nil) { _ in exit(0) }
    }
}

let probe = Probe()
probe.start()
DispatchQueue.main.asyncAfter(deadline: .now() + 60) { log("timed out"); exit(2) }
RunLoop.main.run()
