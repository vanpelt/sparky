import CoreBluetooth
import Foundation

/// Wakes the camera's Wi-Fi access point by pairing over Bluetooth LE — the
/// same nudge DJI Mimo gives it. The access point comes up ~20 s later.
///
/// CoreBluetooth needs `NSBluetoothAlwaysUsageDescription`, so this only
/// works from the bundled app.
public final class BLEWaker: NSObject, CBCentralManagerDelegate, CBPeripheralDelegate {
    public enum WakeError: LocalizedError, Equatable {
        case unavailable(String)
        case notFound
        case noReply

        public var errorDescription: String? {
            switch self {
            case .unavailable(let why): why
            case .notFound: "Couldn't find your camera. Make sure it's switched on and nearby, then try again."
            case .noReply: "The camera didn't answer the pairing request."
            }
        }
    }

    private static let notifyUUID = CBUUID(string: "FFF4")
    private static let writeUUID = CBUUID(string: "FFF5")
    private static let pairID: UInt16 = 0x8092
    /// Manufacturer-data model codes for DJI cameras that aren't a Pocket.
    private static let otherModels: Set<UInt8> = [0x10, 0x12, 0x14, 0x15, 0x17, 0x18]

    /// Everything the camera says over Bluetooth is appended here (minus its Wi-Fi
    /// password), for working out what else it offers.
    public static let logURL = FileManager.default.urls(for: .libraryDirectory, in: .userDomainMask)[0]
        .appendingPathComponent("Logs/Nod/bluetooth.log")
    /// How long to keep listening after pairing, for anything the camera volunteers.
    private static let lingerSeconds = 2.0

    /// What the wake step learned about the camera.
    public struct Camera {
        public var name: String
        /// Its Wi-Fi network and password, when it was willing to say.
        public var ssid: String?
        public var password: String?
    }

    private func log(_ line: String) {
        let url = Self.logURL
        try? FileManager.default.createDirectory(at: url.deletingLastPathComponent(), withIntermediateDirectories: true)
        if !FileManager.default.fileExists(atPath: url.path) { FileManager.default.createFile(atPath: url.path, contents: nil) }
        guard let handle = try? FileHandle(forWritingTo: url) else { return }
        defer { try? handle.close() }
        _ = try? handle.seekToEnd()
        let stamp = Date().formatted(.iso8601.time(includingFractionalSeconds: true))
        try? handle.write(contentsOf: Data("\(stamp)  \(line)\n".utf8))
    }

    /// Hex, plus the printable characters, so names and passwords stand out.
    private static func describe(_ bytes: [UInt8]) -> String {
        let hex = bytes.map { String(format: "%02x", $0) }.joined(separator: " ")
        let text = String(bytes.map { (0x20...0x7E).contains($0) ? Character(UnicodeScalar($0)) : "." })
        return "\(hex)  |\(text)|"
    }

    private var writer: CBCharacteristic?
    private var lastAsked = Date.distantPast
    private var found: Camera?
    private var deadline: DispatchWorkItem?

    private var central: CBCentralManager?
    private var peripheral: CBPeripheral?
    private var progress: ((String) -> Void)?
    private var completion: ((Result<Camera, Error>) -> Void)?
    private var timeout: DispatchWorkItem?

    /// Scans, pairs, and reports the camera's Bluetooth name. Callbacks arrive on the main queue.
    public func wake(timeout seconds: TimeInterval = 90,
                     progress: @escaping (String) -> Void,
                     completion: @escaping (Result<Camera, Error>) -> Void) {
        self.progress = progress
        self.completion = completion
        central = CBCentralManager(delegate: self, queue: .main)
        startTimeout(seconds)
        // A camera that's on answers within a couple of seconds; say so if it hasn't.
        DispatchQueue.main.asyncAfter(deadline: .now() + 6) { [weak self] in
            guard let self, self.peripheral == nil, self.completion != nil else { return }
            self.progress?("Can't see the camera yet. Is it switched on? Still looking…")
        }
    }

    private func startTimeout(_ seconds: TimeInterval) {
        timeout?.cancel()
        let item = DispatchWorkItem { [weak self] in
            guard let self else { return }
            self.finish(.failure(self.peripheral == nil ? WakeError.notFound : WakeError.noReply))
        }
        timeout = item
        DispatchQueue.main.asyncAfter(deadline: .now() + seconds, execute: item)
    }

    public func cancel() {
        guard completion != nil else { return }   // already finished; let any lingering run out
        finish(.failure(WakeError.notFound))
    }

    private func finish(_ result: Result<Camera, Error>) {
        guard completion != nil || timeout != nil else { return }
        timeout?.cancel()
        timeout = nil
        deadline?.cancel()
        deadline = nil
        central?.stopScan()
        var paired = false
        if case .success = result { paired = true }
        if case .failure(let error) = result { log("finished: \(error.localizedDescription)") }
        if let peripheral, let central {
            // After a successful pairing, stay connected a while and keep logging; the
            // closure holds the waker (and so the connection) alive until then.
            DispatchQueue.main.asyncAfter(deadline: .now() + (paired ? Self.lingerSeconds : 0.5)) { [self] in
                log("disconnecting")
                central.cancelPeripheralConnection(peripheral)
            }
        }
        let done = completion
        completion = nil
        progress = nil
        done?(result)
    }

    // MARK: CBCentralManagerDelegate

    public func centralManagerDidUpdateState(_ central: CBCentralManager) {
        switch central.state {
        case .poweredOn:
            progress?("Looking for your camera…")
            central.scanForPeripherals(withServices: nil)
        case .poweredOff:
            finish(.failure(WakeError.unavailable("Bluetooth is off.")))
        case .unauthorized:
            finish(.failure(WakeError.unavailable("Nod isn't allowed to use Bluetooth.")))
        case .unsupported:
            finish(.failure(WakeError.unavailable("This Mac has no Bluetooth LE.")))
        default:
            break
        }
    }

    public func centralManager(_ central: CBCentralManager, didDiscover peripheral: CBPeripheral,
                               advertisementData: [String: Any], rssi RSSI: NSNumber) {
        guard self.peripheral == nil,
              let data = advertisementData[CBAdvertisementDataManufacturerDataKey] as? Data, data.count >= 4
        else { return }
        let m = [UInt8](data)
        // DJI (0x08AA) and its Xtra sub-brand (0xF7AA); skip Action and 360 cameras.
        guard m[0] == 0xAA, m[1] == 0x08 || m[1] == 0xF7, !Self.otherModels.contains(m[2]) else { return }
        self.peripheral = peripheral
        central.stopScan()
        startTimeout(20)   // found it: now it only has to answer
        log("---- found \(peripheral.name ?? "?")  rssi \(RSSI)  manufacturer data: \(Self.describe(m))")
        if let local = advertisementData[CBAdvertisementDataLocalNameKey] as? String { log("advertised name: \(local)") }
        progress?("Found \(peripheral.name ?? "a DJI camera"). Pairing…")
        peripheral.delegate = self
        central.connect(peripheral)
    }

    public func centralManager(_ central: CBCentralManager, didConnect peripheral: CBPeripheral) {
        peripheral.discoverServices(nil)
    }

    public func centralManager(_ central: CBCentralManager, didFailToConnect peripheral: CBPeripheral, error: Error?) {
        finish(.failure(error ?? WakeError.noReply))
    }

    // MARK: CBPeripheralDelegate

    public func peripheral(_ peripheral: CBPeripheral, didDiscoverServices error: Error?) {
        for service in peripheral.services ?? [] {
            peripheral.discoverCharacteristics(nil, for: service)
        }
    }

    public func peripheral(_ peripheral: CBPeripheral, didDiscoverCharacteristicsFor service: CBService, error: Error?) {
        for c in service.characteristics ?? [] {
            log("service \(service.uuid)  characteristic \(c.uuid)  properties 0x\(String(c.properties.rawValue, radix: 16))")
            // Listen on everything that can talk, not just the channel pairing answers on.
            if c.properties.contains(.notify) || c.properties.contains(.indicate) {
                peripheral.setNotifyValue(true, for: c)
            }
            if c.uuid == Self.writeUUID { writer = c }
            if c.uuid == Self.writeUUID {
                let type: CBCharacteristicWriteType = c.properties.contains(.writeWithoutResponse) ? .withoutResponse : .withResponse
                log("tx \(c.uuid)  \(Self.describe(Self.pairMessage()))")
                peripheral.writeValue(Data(Self.pairMessage()), for: c, type: type)
                progress?("If the camera asks, confirm the connection on its screen.")
            }
        }
    }

    public func peripheral(_ peripheral: CBPeripheral, didUpdateValueFor characteristic: CBCharacteristic, error: Error?) {
        guard let value = characteristic.value else { return }
        let b = [UInt8](value)
        // DJI's BLE frame: 55, length, 04, crc8, target (2), id (2), type (3), payload, crc16.
        let framed = b.count >= 13 && b[0] == 0x55
        let isReply = framed && b[8] & 0x80 != 0
        let header = framed
            ? String(format: "target %04x id %04x type %02x%02x%02x  ", b.u16(4), b.u16(6), b[10], b[9], b[8]) : ""
        if framed, isReply, b[9] == 0x07, b[10] == 0x0E {
            log("rx \(characteristic.uuid)  \(header)(Wi-Fi passphrase reply, not logged)")
        } else {
            log("rx \(characteristic.uuid)  \(header)\(Self.describe(b))")
        }
        guard framed else { return }

        // Replies to the Wi-Fi questions: a return code, a length, then the text.
        if isReply, b[9] == 0x07, b[10] == 0x07 || b[10] == 0x0E, let text = Self.string(in: b) {
            if b[10] == 0x07 { found?.ssid = text } else { found?.password = text }
            if found?.ssid != nil, found?.password != nil { deliver() }
            return
        }
        // Wi-Fi set, command 0x46 with payload 1: the camera reporting the pairing as accepted.
        // It repeats every second, so this also retries the questions until they're answered.
        if b[9] == 0x07, b[10] == 0x46, b[11] == 1, found != nil { askForWiFiDetails(peripheral) }

        guard b.u16(6) == Self.pairID, found == nil else { return }
        // Paired. Hold on a little for the Wi-Fi details; the access point needs ~20 s anyway.
        found = Camera(name: peripheral.name ?? "DJI camera")
        timeout?.cancel()
        progress?("Paired. Asking for its Wi-Fi details…")
        let item = DispatchWorkItem { [weak self] in self?.deliver() }
        deadline = item
        DispatchQueue.main.asyncAfter(deadline: .now() + 12, execute: item)
        DispatchQueue.main.asyncAfter(deadline: .now() + 3) { [self] in askForWiFiDetails(peripheral) }
    }

    private func deliver() {
        deadline?.cancel()
        deadline = nil
        guard let found else { return }
        log("paired with \(found.name); Wi-Fi name \(found.ssid ?? "unknown"), password \(found.password == nil ? "not given" : "received")")
        finish(.success(found))
    }

    /// The length-prefixed string in a reply's payload (after its one-byte return code).
    private static func string(in b: [UInt8]) -> String? {
        guard b.count >= 15, b[11] == 0 else { return nil }
        let length = Int(b[12])
        guard length > 0, 13 + length <= b.count - 2 else { return nil }
        return String(bytes: b[13..<13 + length], encoding: .utf8)
    }

    /// Two read-only questions from DJI's Wi-Fi command set — "AP SSID Get" (0x07) and
    /// "AP Passphrase Get" (0x0E) — which
    /// a Pocket 4 answers with its network name and password, as it must for DJI Mimo.
    private func askForWiFiDetails(_ peripheral: CBPeripheral) {
        guard completion != nil, let writer, peripheral.state == .connected,
              Date().timeIntervalSince(lastAsked) > 1.5 else { return }
        lastAsked = Date()
        let type: CBCharacteristicWriteType = writer.properties.contains(.writeWithoutResponse) ? .withoutResponse : .withResponse
        for (id, command) in [(UInt16(0x0A07), UInt8(0x07)), (0x0A0E, 0x0E)] {
            let message = Self.message(target: 0x0702, id: id, type: [0x40, 0x07, command], payload: [])
            log("tx \(writer.uuid)  \(Self.describe(message))")
            peripheral.writeValue(Data(message), for: writer, type: type)
        }
    }

    // MARK: Message

    /// DJI's BLE flavour of DUML: one-byte length, then target, id and a 3-byte type
    /// (command type, command set, command id).
    static func message(target: UInt16, id: UInt16, type: [UInt8], payload: [UInt8]) -> [UInt8] {
        var b: [UInt8] = [0x55, UInt8(13 + payload.count), 0x04]
        b.append(DUML.crc8(b[...]))
        b.appendLE(target)
        b.appendLE(id)
        b += type
        b += payload
        b.appendLE(DUML.crc16(b[...]))
        return b
    }

    /// The pairing request, in DJI's BLE flavour of DUML (one-byte length, 24-bit type).
    static func pairMessage() -> [UInt8] {
        // Client identity and PIN, as the open-source Moblin app presents them.
        var payload: [UInt8] = [0x20] + Array("284ae5b8d76b3375a04a6417ad71bea3".utf8)
        let pin = Array("mbln".utf8)
        payload += [UInt8(pin.count)] + pin

        return message(target: 0x0702, id: pairID, type: [0x40, 0x07, 0x45], payload: payload)
    }
}
