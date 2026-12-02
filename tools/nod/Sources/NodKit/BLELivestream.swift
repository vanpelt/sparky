import CoreBluetooth
import Foundation

/// The camera's built-in livestream, driven over Bluetooth: the camera joins a Wi-Fi
/// network of your choosing and pushes RTMP (up to 1920×1080) to a server on it. This is
/// the one wireless route to more than the 720p live view — at the cost of the usual
/// control link, since the camera leaves its own access point to do it.
///
/// The message sequence and the Pocket 4's start payload follow the open-source Moblin
/// app (which captured them from DJI Mimo). Everything here is experimental.
public final class BLELivestream: NSObject, CBCentralManagerDelegate, CBPeripheralDelegate, @unchecked Sendable {
    public struct Settings {
        public var ssid: String
        public var password: String
        public var url: String              // e.g. rtmp://10.0.0.233:1935/live/nod
        public var bitrateKbps: Int = 8000
        public var hevc = true
        public init(ssid: String, password: String, url: String) {
            self.ssid = ssid; self.password = password; self.url = url
        }
    }

    /// Progress and every reply, for the on-screen log. Called on the main queue.
    public var onLog: ((String) -> Void)? {
        get { logHandler }
        set {
            logHandler = newValue.map { handler in
                { [weak self] line in
                    self?.record("-- " + line)
                    DispatchQueue.main.async { handler(line) }
                }
            }
        }
    }
    private var logHandler: ((String) -> Void)?

    private var central: CBCentralManager?
    private var peripheral: CBPeripheral?
    private var writer: CBCharacteristic?
    private var nextID: UInt16 = 0x0B00
    private var waiting: [UInt16: ([UInt8]?) -> Void] = [:]
    private var onReady: ((Bool) -> Void)?
    private var paired = false

    public override init() { super.init() }

    public var isConnected: Bool { peripheral?.state == .connected && writer != nil }

    // MARK: Session

    /// Finds the camera, connects and pairs. `done(true)` once commands can be sent.
    public func connect(done: @escaping (Bool) -> Void) {
        onReady = done
        paired = false
        central = CBCentralManager(delegate: self, queue: .main)
        DispatchQueue.main.asyncAfter(deadline: .now() + 30) { [weak self] in self?.ready(false) }
    }

    public func disconnect() {
        if let peripheral { central?.cancelPeripheralConnection(peripheral) }
        peripheral = nil
        writer = nil
        waiting.values.forEach { $0(nil) }
        waiting = [:]
    }

    private func ready(_ ok: Bool) {
        let done = onReady
        onReady = nil
        done?(ok)
    }

    // MARK: Commands

    /// Sends one command and returns the reply's payload, or nil after `timeout`.
    public func send(to target: UInt16, set: UInt8, id cmd: UInt8, payload: [UInt8], timeout: TimeInterval = 6) async -> [UInt8]? {
        await withCheckedContinuation { continuation in
            // All Bluetooth state lives on the main queue, where its callbacks arrive.
            DispatchQueue.main.async { [self] in
                guard let peripheral, let writer else { continuation.resume(returning: nil); return }
                let id = nextID
                nextID &+= 1
                waiting[id] = { continuation.resume(returning: $0) }
                write(BLEWaker.message(target: target, id: id, type: [0x40, set, cmd], payload: payload), to: peripheral, writer)
                DispatchQueue.main.asyncAfter(deadline: .now() + timeout) { [weak self] in
                    self?.waiting.removeValue(forKey: id)?(nil)
                }
            }
        }
    }

    /// Sends a command without waiting for anything — for the stream of gimbal speeds.
    public func post(to target: UInt16, set: UInt8, id cmd: UInt8, payload: [UInt8]) {
        DispatchQueue.main.async { [self] in
            guard let peripheral, let writer else { return }
            let id = nextID
            nextID &+= 1
            write(BLEWaker.message(target: target, id: id, type: [0x00, set, cmd], payload: payload), to: peripheral, writer)
        }
    }

    /// Appends to ~/Library/Logs/Nod/stream-ble.log, for working out what the camera said.
    private func record(_ line: String) {
        let url = FileManager.default.urls(for: .libraryDirectory, in: .userDomainMask)[0].appendingPathComponent("Logs/Nod/stream-ble.log")
        try? FileManager.default.createDirectory(at: url.deletingLastPathComponent(), withIntermediateDirectories: true)
        if !FileManager.default.fileExists(atPath: url.path) { FileManager.default.createFile(atPath: url.path, contents: nil) }
        guard let handle = try? FileHandle(forWritingTo: url) else { return }
        defer { try? handle.close() }
        _ = try? handle.seekToEnd()
        let stamp = Date().formatted(.iso8601.time(includingFractionalSeconds: true))
        try? handle.write(contentsOf: Data("\(stamp)  \(line)\n".utf8))
    }

    private func write(_ message: [UInt8], to peripheral: CBPeripheral, _ writer: CBCharacteristic) {
        // The Wi-Fi join (set 07, id 47) carries the network password: note it, not its bytes.
        let secret = message.count > 10 && message[9] == 0x07 && message[10] == 0x47
        record("tx " + (secret ? "(Wi-Fi join, \(message.count) bytes, not logged)"
                               : message.prefix(60).map { String(format: "%02x", $0) }.joined(separator: " ")))
        let type: CBCharacteristicWriteType = writer.properties.contains(.writeWithoutResponse) ? .withoutResponse : .withResponse
        // Long messages (the start command carries a URL) go out in pieces the link can carry.
        let limit = max(20, peripheral.maximumWriteValueLength(for: type))
        var offset = 0
        while offset < message.count {
            let end = min(message.count, offset + limit)
            peripheral.writeValue(Data(message[offset..<end]), for: writer, type: type)
            offset = end
        }
    }

    /// Runs the whole start sequence. Returns nil on success, or what went wrong.
    public func start(_ settings: Settings) async -> String? {
        func hex(_ b: [UInt8]?) -> String { b.map { $0.map { String(format: "%02x", $0) }.joined(separator: " ") } ?? "no reply" }
        func packed(_ text: String) -> [UInt8] { let b = Array(text.utf8); return [UInt8(b.count)] + b }

        // Clear any stream left over from before, then put the camera into livestream mode.
        let cleanup = await send(to: 0x0802, set: 0x02, id: 0x8E, payload: [0x01, 0x01, 0x1A, 0x00, 0x01, 0x02], timeout: 4)
        onLog?("stop any old stream → \(hex(cleanup))")
        let prepared = await send(to: 0x0802, set: 0x02, id: 0xE1, payload: [0x1A])
        onLog?("livestream mode → \(hex(prepared))")
        guard prepared != nil else { return "The camera didn't answer the request to enter livestream mode." }

        let joined = await send(to: 0x0702, set: 0x07, id: 0x47, payload: packed(settings.ssid) + packed(settings.password), timeout: 30)
        onLog?("join \(settings.ssid) → \(hex(joined))")
        guard let joined, joined.count >= 2, joined[0] == 0, joined[1] == 0 else {
            return "The camera couldn't join “\(settings.ssid)”. Check the network name and password (2.4 or 5 GHz, WPA2)."
        }

        // Pocket 4 start payload: 01, body length, then resolution (0A = 1080p), bitrate in
        // kb/s, two bytes Moblin copies from Mimo, frame rate (03 = 30), padding, and a JSON tail.
        let json = "{\"codec\":\"\(settings.hevc ? "HEVC" : "AVC")\",\"EnhancedRTMP\":\(settings.hevc),\"supportStopLive\":false,"
            + "\"watermark\":0,\"rtmpAddress\":\"\(settings.url)\",\"orientation\":\"landscape\"}"
        let tail = Array(json.utf8)
        var body: [UInt8] = [0x0A]
        body.appendLE(UInt16(settings.bitrateKbps))
        body += [0x02, 0x01, 0x03, 0x00, 0x00, 0x00]
        body.appendLE(UInt16(tail.count))
        body += tail
        var payload: [UInt8] = [0x01]
        payload.appendLE(UInt16(body.count))
        payload += body
        guard payload.count <= 242 else { return "The stream address is too long for the camera's message format." }

        let started = await send(to: 0x0802, set: 0x08, id: 0x78, payload: payload, timeout: 20)
        onLog?("start streaming to \(settings.url) → \(hex(started))")
        post(to: 0x0802, set: 0x02, id: 0x8E, payload: [0x01, 0x01, 0x1A, 0x00, 0x01, 0x01])
        if started == nil { onLog?("no acknowledgement of the start command; carrying on in case it started anyway") }
        return nil
    }

    /// Stops the stream and returns the camera to ordinary video mode.
    public func stop() async {
        let stopped = await send(to: 0x0802, set: 0x02, id: 0x8E, payload: [0x01, 0x01, 0x1A, 0x00, 0x01, 0x02], timeout: 6)
        onLog?("stop → \(stopped == nil ? "no reply" : "ok")")
        let video = await send(to: 0x0102, set: 0x02, id: 0xE1, payload: [0x01], timeout: 4)
        onLog?("back to video mode → \(video == nil ? "no reply" : "ok")")
    }

    /// Gimbal speed in -1...1, over Bluetooth — the open question this experiment answers.
    public func gimbal(yaw: Double, pitch: Double) {
        func raw(_ v: Double) -> UInt16 { UInt16(max(0, min(2048, 1024 + v * 1024))) }
        var payload: [UInt8] = []
        payload.appendLE(raw(pitch)); payload.appendLE(0); payload.appendLE(raw(yaw))
        payload.appendLE(0x8000); payload.appendLE(0x0042)
        post(to: 0x0402, set: 0x04, id: 0x01, payload: payload)
    }

    // MARK: CoreBluetooth

    public func centralManagerDidUpdateState(_ central: CBCentralManager) {
        guard central.state == .poweredOn else {
            if central.state == .poweredOff || central.state == .unauthorized { onLog?("Bluetooth is off or not allowed"); ready(false) }
            return
        }
        onLog?("looking for the camera…")
        central.scanForPeripherals(withServices: nil)
    }

    public func centralManager(_ central: CBCentralManager, didDiscover peripheral: CBPeripheral,
                               advertisementData: [String: Any], rssi RSSI: NSNumber) {
        guard self.peripheral == nil,
              let data = advertisementData[CBAdvertisementDataManufacturerDataKey] as? Data, data.count >= 4 else { return }
        let m = [UInt8](data)
        guard m[0] == 0xAA, m[1] == 0x08 || m[1] == 0xF7, m[2] == 0x20 || m[2] == 0x21 else { return }   // a Pocket 3 or 4
        self.peripheral = peripheral
        central.stopScan()
        onLog?("found \(peripheral.name ?? "camera"); connecting…")
        peripheral.delegate = self
        central.connect(peripheral)
    }

    public func centralManager(_ central: CBCentralManager, didConnect peripheral: CBPeripheral) {
        peripheral.discoverServices(nil)
    }

    public func centralManager(_ central: CBCentralManager, didDisconnectPeripheral peripheral: CBPeripheral, error: Error?) {
        onLog?("Bluetooth disconnected")
        writer = nil
    }

    public func peripheral(_ peripheral: CBPeripheral, didDiscoverServices error: Error?) {
        for service in peripheral.services ?? [] { peripheral.discoverCharacteristics(nil, for: service) }
    }

    public func peripheral(_ peripheral: CBPeripheral, didDiscoverCharacteristicsFor service: CBService, error: Error?) {
        for c in service.characteristics ?? [] {
            if c.properties.contains(.notify) || c.properties.contains(.indicate) { peripheral.setNotifyValue(true, for: c) }
            if c.uuid == CBUUID(string: "FFF5") {
                writer = c
                write(BLEWaker.pairMessage(), to: peripheral, c)
            }
        }
    }

    public func peripheral(_ peripheral: CBPeripheral, didUpdateValueFor characteristic: CBCharacteristic, error: Error?) {
        guard let value = characteristic.value else { return }
        let b = [UInt8](value)
        guard b.count >= 13, b[0] == 0x55 else { return }
        let id = b.u16(6)
        let isReply = b[8] & 0x80 != 0
        let payload = Array(b[11..<(b.count - 2)])
        record("rx " + (isReply ? "reply" : "push ") + String(format: " set %02x id %02x  ", b[9], b[10])
               + payload.prefix(40).map { String(format: "%02x", $0) }.joined(separator: " "))
        if !paired, id == 0x8092 {
            paired = true
            onLog?("paired; waiting for the camera to accept…")
            // The camera ignores commands until it announces the pairing as accepted
            // (Wi-Fi set, 0x46, payload 1) a few seconds later. Don't wait on it forever.
            DispatchQueue.main.asyncAfter(deadline: .now() + 10) { [weak self] in self?.ready(true) }
            return
        }
        if paired, onReady != nil, b[9] == 0x07, b[10] == 0x46, payload.first == 1 {
            onLog?("pairing accepted")
            ready(true)
        }
        if isReply, let waiter = waiting.removeValue(forKey: id) { waiter(payload) }
    }
}
