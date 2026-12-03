import CoreBluetooth
import Foundation
import RigKit

/// The Pocket over BLE (Spike S1). First tries DJI's camera protocol, the one DJI's GPS remote
/// speaks: send a connection request, accept the code on the Pocket's screen the first time,
/// answer the camera's own request, then subscribe to status pushes.
///
/// If the Pocket sends no 0xAA frame back within a few seconds, falls back to DUML and pairs the
/// way Moblin and Nod (tools/nod) do, which works on this Pocket 4. In that mode Start/Stop send
/// DJI's "Do Record", which Nod confirmed over Wi-Fi, and the status comes from the camera-state
/// pushes Nod decoded. Neither is proven over BLE yet: the log shows what comes back.
final class PocketLink: NSObject, CBPeripheralDelegate {
    enum Stage: String {
        case idle = "Not connected"
        case discovering = "Connecting"
        case requesting = "Asking the Pocket"
        case waitingForApproval = "Accept on the Pocket's screen"
        case connected = "Connected"
        case connectedDUML = "Connected over DUML"
        case rejected = "The Pocket said no"
    }

    enum Wire: String {
        case osmo, duml
    }

    private(set) var peripheral: CBPeripheral?
    private(set) var stage = Stage.idle {
        didSet { if stage != oldValue { onStage?(stage) } }
    }

    var isConnected: Bool { stage == .connected || stage == .connectedDUML }

    var onStage: ((Stage) -> Void)?
    var onStatus: ((OsmoStatus) -> Void)?
    var onBattery: ((Int) -> Void)?
    /// Over DUML the Pocket doesn't push its recording state over Bluetooth, so its answer to each
    /// record command stands in for it: true if it's now recording. Its own button isn't seen.
    var onRecordAnswer: ((Bool) -> Void)?
    var log: (String) -> Void = { _ in }

    private static let fff4 = CBUUID(string: "FFF4")
    private static let fff5 = CBUUID(string: "FFF5")
    /// How long to wait for any 0xAA frame before trying DUML.
    private static let osmoTimeout: TimeInterval = 4

    private var write: CBCharacteristic?
    private var notifying = false
    private var requested = false
    private var sawOsmo = false
    private var osmo = OsmoFrameAssembler()
    private var duml = DUMLFrameAssembler()
    private var seq: UInt16 = 0
    private var dumlID: UInt16 = 0x9000
    private var lastStatus: OsmoStatus?
    private var lastDUML: [UInt32: (payload: [UInt8], at: Date)] = [:]
    private var cameraState = DUMLCameraState()
    private var pendingRecord: Bool?
    private var attempt = 0

    /// Our identity to the camera. It remembers it after the first approval, so keep it stable.
    private let deviceID: UInt32 = PocketLink.stableBytes("rig.pocket.deviceID", 4).reduce(0) { $0 << 8 | UInt32($1) }
    private let mac: [UInt8] = PocketLink.stableBytes("rig.pocket.mac", 6)

    private var paired: Bool {
        get { UserDefaults.standard.bool(forKey: "rig.pocket.paired") }
        set { UserDefaults.standard.set(newValue, forKey: "rig.pocket.paired") }
    }

    /// The protocol that worked last time, so a reconnect goes straight to it.
    private(set) var proto: Wire {
        get { Wire(rawValue: UserDefaults.standard.string(forKey: "rig.pocket.protocol") ?? "") ?? .osmo }
        set { UserDefaults.standard.set(newValue.rawValue, forKey: "rig.pocket.protocol") }
    }

    func attach(_ peripheral: CBPeripheral) {
        self.peripheral = peripheral
        peripheral.delegate = self
        if peripheral.state == .connected { didConnect() }
    }

    func didConnect() {
        stage = .discovering
        write = nil
        notifying = false
        requested = false
        sawOsmo = false
        osmo = OsmoFrameAssembler()
        duml = DUMLFrameAssembler()
        lastDUML = [:]
        cameraState = DUMLCameraState()
        peripheral?.discoverServices(nil) // Moblin discovers everything too; FFF0 on the Action cameras
    }

    func didDisconnect() {
        write = nil
        notifying = false
        requested = false
        attempt += 1
        stage = .idle
    }

    /// Asks for the on-screen approval again, as if pairing for the first time, starting over
    /// with DJI's camera protocol.
    func repair() {
        paired = false
        proto = .osmo
        requested = false
        sawOsmo = false
        requestConnection()
    }

    func record(start: Bool) {
        if stage == .connectedDUML {
            dumlID &+= 1
            log("Pocket: DUML record \(start ? "start" : "stop")")
            pendingRecord = start
            send(DUML.record(start: start, id: dumlID))
        } else {
            send(Osmo.record(start: start, seq: nextSeq()))
        }
    }

    func wake() {
        send(Osmo.wake(seq: nextSeq()))
    }

    private func nextSeq() -> UInt16 {
        seq &+= 1
        return seq
    }

    private func requestConnection() {
        guard write != nil, notifying, !requested else { return }
        requested = true
        if proto == .duml {
            requestDUML()
            return
        }
        stage = .requesting
        let code = UInt16.random(in: 0..<10000)
        log("Pocket: DJI camera-protocol request, \(paired ? "already paired" : "first pairing, code \(code)")")
        send(Osmo.connectionRequest(deviceID: deviceID, mac: mac, firstPairing: !paired, code: code, seq: nextSeq()))
        let thisAttempt = attempt
        DispatchQueue.main.asyncAfter(deadline: .now() + Self.osmoTimeout) { [weak self] in
            guard let self, self.attempt == thisAttempt, !self.sawOsmo, !self.isConnected, self.write != nil else { return }
            self.log("Pocket: no answer in DJI's camera protocol after \(Int(Self.osmoTimeout)) s; trying DUML (Moblin's pairing)")
            self.requestDUML()
        }
    }

    private func requestDUML() {
        stage = .requesting
        log("Pocket: DUML pair request")
        send(DUML.pair())
    }

    private func send(_ frame: OsmoFrame) {
        send(frame.encode(), String(format: "%02X%02X", frame.cmdSet, frame.cmdID))
    }

    private func send(_ frame: DUMLFrame) {
        send(frame.encode(), String(format: "DUML %02X/%02X", frame.cmdSet, frame.cmdID))
    }

    private func send(_ bytes: [UInt8], _ label: String) {
        guard let peripheral, let write else {
            log("Pocket not ready; dropped \(label)")
            return
        }
        // Moblin writes without response; DJI's demo too.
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

    // MARK: DJI camera protocol

    private func handle(_ frame: OsmoFrame) {
        sawOsmo = true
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
                proto = .osmo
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

    // MARK: DUML

    private func handle(_ frame: DUMLFrame) {
        if let answer = DUML.pairAnswer(frame) {
            log("Pocket DUML pair answer: \(Bytes.hex(frame.payload))")
            switch answer {
            case .paired: connectedOverDUML()
            case .waitingForApproval: stage = .waitingForApproval
            }
            return
        }
        // Moblin treats any message after the approval prompt as "paired".
        if stage == .waitingForApproval, proto == .duml || !sawOsmo { connectedOverDUML() }
        if let battery = DUML.battery(frame) { onBattery?(battery) }
        if DUML.isRecordReply(frame) {
            let ok = frame.payload.first == 0
            log("Pocket DUML record answer: \(frame.payload.first.map { $0 == 0 ? "OK" : String(format: "error %02X", $0) } ?? "empty")")
            if let start = pendingRecord { onRecordAnswer?(ok ? start : !start) }
            pendingRecord = nil
            return
        }
        if cameraState.apply(frame), let status = cameraState.status {
            if status != lastStatus {
                log("Pocket status (DUML): \(status.modeName), \(status.resolutionName), \(status.framesPerSecond.map { "\($0)p" } ?? "?"), \(status.isRecording ? "recording" : "standing by"), battery \(status.battery.map { String($0) } ?? "?")%")
            }
            lastStatus = status
            onStatus?(status)
        }

        // The Pocket pushes some types ~10 times a second: log each type when it changes, at most
        // every 2 s, so a capture of what it says stays readable.
        let now = Date()
        if let last = lastDUML[frame.type], last.payload == frame.payload || now.timeIntervalSince(last.at) < 2 { return }
        lastDUML[frame.type] = (frame.payload, now)
        log(String(format: "Pocket → DUML %02X/%02X flags %02X from %04X id %04X: %@", frame.cmdSet, frame.cmdID,
                   frame.flags, frame.target, frame.id, Bytes.hex(frame.payload)))
    }

    private func connectedOverDUML() {
        guard stage != .connectedDUML else { return }
        proto = .duml
        stage = .connectedDUML
        log("Pocket paired over DUML. Start/Stop send DJI's Do Record; status comes from its camera-state pushes, if it sends them over Bluetooth.")
    }

    private static func stableBytes(_ key: String, _ count: Int) -> [UInt8] {
        if let saved = UserDefaults.standard.data(forKey: key), saved.count == count { return [UInt8](saved) }
        let fresh = (0..<count).map { _ in UInt8.random(in: 0...255) }
        UserDefaults.standard.set(Data(fresh), forKey: key)
        return fresh
    }

    // MARK: CBPeripheralDelegate

    func peripheral(_ peripheral: CBPeripheral, didDiscoverServices error: Error?) {
        if let error { log("Pocket services: \(error.localizedDescription)") }
        for service in peripheral.services ?? [] {
            log("Pocket service \(service.uuid.uuidString)")
            peripheral.discoverCharacteristics(nil, for: service)
        }
    }

    func peripheral(_ peripheral: CBPeripheral, didDiscoverCharacteristicsFor service: CBService, error: Error?) {
        for characteristic in service.characteristics ?? [] {
            log("Pocket characteristic \(service.uuid.uuidString)/\(characteristic.uuid.uuidString) props \(characteristic.properties.rawValue)")
            if characteristic.uuid == Self.fff5, write == nil { write = characteristic }
            if characteristic.uuid == Self.fff4 { peripheral.setNotifyValue(true, for: characteristic) }
        }
        requestConnection()
    }

    func peripheral(_ peripheral: CBPeripheral, didUpdateNotificationStateFor characteristic: CBCharacteristic, error: Error?) {
        if let error {
            log("Pocket \(characteristic.uuid.uuidString) notify: \(error.localizedDescription)")
            return
        }
        guard characteristic.uuid == Self.fff4, characteristic.isNotifying else { return }
        notifying = true
        requestConnection()
    }

    func peripheral(_ peripheral: CBPeripheral, didUpdateValueFor characteristic: CBCharacteristic, error: Error?) {
        guard let value = characteristic.value else { return }
        let bytes = [UInt8](value)
        if !isConnected { log("Pocket → raw \(Bytes.hex(bytes))") }
        for frame in osmo.feed(bytes) { handle(frame) }
        for frame in duml.feed(bytes) { handle(frame) }
    }
}
