import CoreBluetooth
import Foundation
import RigKit

/// The Pocket over DJI's camera protocol (Spike S1). Pairs like DJI's own GPS remote: send a
/// connection request, accept the code on the Pocket's screen the first time, answer the
/// camera's own request, then subscribe to status pushes.
///
/// Every notification is logged raw, so if the Pocket 4 answers in DUML (0x55…) instead, the log
/// shows it.
final class PocketLink: NSObject, CBPeripheralDelegate {
    enum Stage: String {
        case idle = "Not connected"
        case discovering = "Connecting"
        case requesting = "Asking the Pocket"
        case waitingForApproval = "Accept on the Pocket's screen"
        case connected = "Connected"
        case rejected = "The Pocket said no"
    }

    private(set) var peripheral: CBPeripheral?
    private(set) var stage = Stage.idle {
        didSet { onStage?(stage) }
    }

    var onStage: ((Stage) -> Void)?
    var onStatus: ((OsmoStatus) -> Void)?
    var log: (String) -> Void = { _ in }

    private static let fff4 = CBUUID(string: "FFF4")
    private static let fff5 = CBUUID(string: "FFF5")
    private var write: CBCharacteristic?
    private var notifying = false
    private var assembler = OsmoFrameAssembler()
    private var seq: UInt16 = 0
    private var lastStatus: OsmoStatus?

    /// Our identity to the camera. It remembers it after the first approval, so keep it stable.
    private let deviceID: UInt32 = PocketLink.stableBytes("rig.pocket.deviceID", 4).reduce(0) { $0 << 8 | UInt32($1) }
    private let mac: [UInt8] = PocketLink.stableBytes("rig.pocket.mac", 6)

    private var paired: Bool {
        get { UserDefaults.standard.bool(forKey: "rig.pocket.paired") }
        set { UserDefaults.standard.set(newValue, forKey: "rig.pocket.paired") }
    }

    func attach(_ peripheral: CBPeripheral) {
        self.peripheral = peripheral
        peripheral.delegate = self
        if peripheral.state == .connected { didConnect() }
    }

    func didConnect() {
        stage = .discovering
        assembler = OsmoFrameAssembler()
        peripheral?.discoverServices(nil) // Moblin discovers everything too; FFF0 on the Action cameras
    }

    func didDisconnect() {
        write = nil
        notifying = false
        stage = .idle
    }

    /// Asks for the on-screen approval again, as if pairing for the first time.
    func repair() {
        paired = false
        requestConnection()
    }

    func record(start: Bool) {
        send(Osmo.record(start: start, seq: nextSeq()))
    }

    func wake() {
        send(Osmo.wake(seq: nextSeq()))
    }

    private func nextSeq() -> UInt16 {
        seq &+= 1
        return seq
    }

    private func requestConnection() {
        guard write != nil, notifying else { return }
        stage = .requesting
        let code = UInt16.random(in: 0..<10000)
        log("Pocket: connection request, \(paired ? "already paired" : "first pairing, code \(code)")")
        send(Osmo.connectionRequest(deviceID: deviceID, mac: mac, firstPairing: !paired, code: code, seq: nextSeq()))
    }

    private func send(_ frame: OsmoFrame) {
        guard let peripheral, let write else {
            log("Pocket not ready; dropped \(String(format: "%02X%02X", frame.cmdSet, frame.cmdID))")
            return
        }
        let bytes = frame.encode()
        let type: CBCharacteristicWriteType = write.properties.contains(.writeWithoutResponse) ? .withoutResponse : .withResponse
        let chunk = max(20, peripheral.maximumWriteValueLength(for: type))
        var start = 0
        while start < bytes.count {
            let end = min(start + chunk, bytes.count)
            peripheral.writeValue(Data(bytes[start..<end]), for: write, type: type)
            start = end
        }
        log("Pocket ← \(Bytes.hex(bytes))")
    }

    private func handle(_ frame: OsmoFrame) {
        if let status = OsmoStatus(frame) {
            if status != lastStatus { log("Pocket status: \(status.modeName), \(status.resolutionName), \(status.framesPerSecond.map { "\($0)p" } ?? "?"), \(status.isRecording ? "recording" : "standing by"), battery \(status.battery.map { String($0) } ?? "?")%") }
            lastStatus = status
            onStatus?(status)
            return
        }
        if let connection = OsmoCameraConnection(frame) {
            if connection.allowed {
                send(Osmo.acceptConnection(frame, deviceID: deviceID))
                paired = true
                stage = .connected
                send(Osmo.subscribeToStatus(seq: nextSeq()))
            } else {
                stage = .rejected
                log("Pocket rejected the connection")
            }
            return
        }
        if frame.isResponse, frame.cmdSet == Osmo.Command.connect.0, frame.cmdID == Osmo.Command.connect.1 {
            let ok = frame.payload.count > 4 && frame.payload[4] == 0
            log("Pocket answered the request: \(ok ? "OK" : "error \(frame.payload.count > 4 ? frame.payload[4] : 0xFF)")")
            if ok, stage == .requesting { stage = .waitingForApproval }
            return
        }
        if frame.isResponse, frame.cmdSet == Osmo.Command.record.0, frame.cmdID == Osmo.Command.record.1 {
            log("Pocket record answer: \(frame.payload.first.map { $0 == 0 ? "OK" : "error \($0)" } ?? "empty")")
            return
        }
        log(String(format: "Pocket → %02X%02X %@", frame.cmdSet, frame.cmdID, Bytes.hex(frame.payload)))
    }

    private static func stableBytes(_ key: String, _ count: Int) -> [UInt8] {
        if let saved = UserDefaults.standard.data(forKey: key), saved.count == count { return [UInt8](saved) }
        let fresh = (0..<count).map { _ in UInt8.random(in: 0...255) }
        UserDefaults.standard.set(Data(fresh), forKey: key)
        return fresh
    }

    // MARK: CBPeripheralDelegate

    func peripheral(_ peripheral: CBPeripheral, didDiscoverServices error: Error?) {
        for service in peripheral.services ?? [] {
            peripheral.discoverCharacteristics([Self.fff4, Self.fff5], for: service)
        }
    }

    func peripheral(_ peripheral: CBPeripheral, didDiscoverCharacteristicsFor service: CBService, error: Error?) {
        for characteristic in service.characteristics ?? [] {
            if characteristic.uuid == Self.fff5 { write = characteristic }
            if characteristic.uuid == Self.fff4 { peripheral.setNotifyValue(true, for: characteristic) }
        }
    }

    func peripheral(_ peripheral: CBPeripheral, didUpdateNotificationStateFor characteristic: CBCharacteristic, error: Error?) {
        if let error {
            log("Pocket FFF4 notify: \(error.localizedDescription)")
            return
        }
        guard characteristic.uuid == Self.fff4, characteristic.isNotifying else { return }
        notifying = true
        requestConnection()
    }

    func peripheral(_ peripheral: CBPeripheral, didUpdateValueFor characteristic: CBCharacteristic, error: Error?) {
        guard let value = characteristic.value else { return }
        let bytes = [UInt8](value)
        if bytes.first == DUMLFrame.startOfFrame {
            log("Pocket → DUML \(Bytes.hex(bytes))")
        } else if stage != .connected {
            log("Pocket → \(Bytes.hex(bytes))")
        }
        for frame in assembler.feed(bytes) { handle(frame) }
    }
}
