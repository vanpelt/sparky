import Foundation
import ImageCaptureCore
import RigKit

/// The Sony over USB-C: ImageCaptureCore finds it (USB mode "PC Remote" on the camera) and passes
/// Sony's PTP commands through unchanged, so `SonyPTPSession` drives it exactly as over Wi-Fi,
/// with no SSH and no network. On the Mac the same path gave 30 live view frames a second.
final class USBCameras: NSObject, ICDeviceBrowserDelegate {
    private let browser = ICDeviceBrowser()
    private let lock = NSLock()
    private var current: ICCameraDevice?
    var log: (String) -> Void = { _ in }
    /// A camera that takes PTP commands was plugged in (true) or unplugged (false). Main queue.
    var onChange: ((Bool) -> Void)?

    /// The plugged-in camera, if any. Any thread.
    var camera: ICCameraDevice? { lock.withLock { current } }

    func start() {
        browser.delegate = self
        browser.browsedDeviceTypeMask = ICDeviceTypeMask(rawValue:
            ICDeviceTypeMask.camera.rawValue | ICDeviceLocationTypeMask.local.rawValue)!
        browser.start()
    }

    func deviceBrowser(_ browser: ICDeviceBrowser, didAdd device: ICDevice, moreComing: Bool) {
        guard let camera = device as? ICCameraDevice else { return }
        let ptp = camera.capabilities.contains(ICDeviceCapability.cameraDeviceCanAcceptPTPCommands.rawValue)
        log("USB: found \(device.name ?? "a camera")\(ptp ? "" : ", which doesn't take PTP commands")")
        guard ptp, self.camera == nil else { return }
        lock.withLock { current = camera }
        onChange?(true)
    }

    func deviceBrowser(_ browser: ICDeviceBrowser, didRemove device: ICDevice, moreGoing: Bool) {
        guard device === camera else { return }
        log("USB: \(device.name ?? "the camera") unplugged")
        lock.withLock { current = nil }
        onChange?(false)
    }

    func didRemove(_ device: ICDevice) {}
}

/// PTP over USB through ImageCaptureCore. Each call blocks the camera thread until the camera
/// answers; ImageCaptureCore owns the PTP session and its transaction IDs.
final class USBTransport: NSObject, PTPTransport, ICCameraDeviceDelegate {
    private let camera: ICCameraDevice
    private var transaction: UInt32 = 0
    private let lock = NSLock()
    private var events = 0
    private var removed = false

    init(camera: ICCameraDevice) {
        self.camera = camera
    }

    func connect(clientName: String) throws -> String {
        try authorize()
        camera.delegate = self
        camera.ptpEventHandler = { [weak self] _ in self?.lock.withLock { self?.events += 1 } }
        let opened = DispatchSemaphore(value: 0)
        var failure: Error?
        camera.requestOpenSession(options: nil) { error in
            failure = error
            opened.signal()
        }
        guard opened.wait(timeout: .now() + 10) == .success else { throw PTPError("the camera didn't open over USB") }
        if let failure { throw PTPError("the camera wouldn't open over USB: \(failure.localizedDescription)") }
        _ = try transact(0x1001, [], dataOut: nil) // GetDeviceInfo, as over Wi-Fi
        return camera.name ?? ""
    }

    /// iOS asks once whether Rig may control the camera.
    private func authorize() throws {
        let browser = ICDeviceBrowser()
        guard browser.controlAuthorizationStatus != .authorized else { return }
        let answered = DispatchSemaphore(value: 0)
        var status = ICAuthorizationStatus.notDetermined
        browser.requestControlAuthorization { status = $0; answered.signal() }
        _ = answered.wait(timeout: .now() + 120)
        guard status == .authorized else { throw PTPError("Rig isn't allowed to control the camera (Settings › Rig)") }
    }

    func transact(_ code: UInt16, _ params: [UInt32], dataOut: [UInt8]?) throws -> (UInt16, [UInt8]) {
        if lock.withLock({ removed }) { throw PTPError("the camera was unplugged") }
        transaction += 1
        // A USB command container: length, type 1 (command), code, transaction, parameters.
        var command = Bytes.u32(UInt32(12 + 4 * params.count)) + Bytes.u16(1) + Bytes.u16(code) + Bytes.u32(transaction)
        for param in params { command += Bytes.u32(param) }
        let done = DispatchSemaphore(value: 0)
        var result: (UInt16, [UInt8]) = (0, [])
        var failure: Error?
        camera.requestSendPTPCommand(Data(command), outData: dataOut.map { Data($0) }) { data, response, error in
            let reply = [UInt8](response)
            result = (reply.count >= 8 ? Bytes.u16(reply, 6) : 0, [UInt8](data))
            failure = error
            done.signal()
        }
        guard done.wait(timeout: .now() + 30) == .success else { throw PTPError("the camera stopped answering over USB") }
        if let failure, result.0 == 0 { throw PTPError("USB: \(failure.localizedDescription)") }
        return result
    }

    func pumpEvents() throws -> Int {
        try lock.withLock {
            if removed { throw PTPError("the camera was unplugged") }
            defer { events = 0 }
            return events
        }
    }

    func disconnect() throws {
        let closed = DispatchSemaphore(value: 0)
        camera.requestCloseSession(options: nil) { _ in closed.signal() }
        _ = closed.wait(timeout: .now() + 5)
    }

    // MARK: ICCameraDeviceDelegate (only removal matters here)

    func didRemove(_ device: ICDevice) { lock.withLock { removed = true } }
    func device(_ device: ICDevice, didOpenSessionWithError error: (any Error)?) {}
    func device(_ device: ICDevice, didCloseSessionWithError error: (any Error)?) {}
    func cameraDevice(_ camera: ICCameraDevice, didAdd items: [ICCameraItem]) {}
    func cameraDevice(_ camera: ICCameraDevice, didRemove items: [ICCameraItem]) {}
    func cameraDevice(_ camera: ICCameraDevice, didRenameItems items: [ICCameraItem]) {}
    func cameraDevice(_ camera: ICCameraDevice, didReceiveThumbnail thumbnail: CGImage?, for item: ICCameraItem,
                      error: (any Error)?) {}
    func cameraDevice(_ camera: ICCameraDevice, didReceiveMetadata metadata: [AnyHashable: Any]?, for item: ICCameraItem,
                      error: (any Error)?) {}
    func cameraDeviceDidChangeCapability(_ camera: ICCameraDevice) {}
    func cameraDeviceDidRemoveAccessRestriction(_ device: ICDevice) {}
    func cameraDeviceDidEnableAccessRestriction(_ device: ICDevice) {}
    func cameraDevice(_ camera: ICCameraDevice, didReceivePTPEvent eventData: Data) {}
    func deviceDidBecomeReady(withCompleteContentCatalog device: ICCameraDevice) {}
}
