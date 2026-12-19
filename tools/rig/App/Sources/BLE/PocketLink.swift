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
        /// Already paired, but the Pocket isn't ready for us yet: just after it powers on it
        /// answers "waiting" (00 03) and takes ~20 s before a repeat request gets "paired".
        case waking = "Reconnecting"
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
    /// The Pocket dropped the link within seconds of connecting, before pairing could start: it
    /// does that when another phone (Rig elsewhere, or DJI Mimo) already has it.
    var onHangUp: (() -> Void)?
    private var connectedAt: Date?
    /// The link has gone quiet: drop the connection so iOS connects again from scratch.
    var onStale: (() -> Void)?
    var onStatus: ((OsmoStatus) -> Void)?
    var onBattery: ((Int) -> Void)?
    /// Over DUML the Pocket doesn't push its recording state over Bluetooth, so its answer to each
    /// record command stands in for it: true if it's now recording. Its own button isn't seen.
    var onRecordAnswer: ((Bool) -> Void)?
    /// Every reply to a command of ours; return true to keep it out of the log (the key scan).
    var onResponse: ((DUMLFrame) -> Bool)?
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
    private var busyRetries = 0
    private var attempt = 0
    /// When anything last came from the Pocket, for the heartbeat.
    private var lastHeard = Date.distantPast
    private var lastPairRequest = Date.distantPast
    private var pingSent: Date?

    /// How often to repeat the pair request while a paired Pocket wakes up, and for how long.
    private static let wakeRetry: TimeInterval = 3
    private static let wakeGiveUp: TimeInterval = 120
    /// An unanswered pair request is sent again after this long; a Pocket silent this long is reconnected.
    private static let unanswered: TimeInterval = 5
    private static let silentGiveUp: TimeInterval = 30
    /// The Pocket pushes state several times a second; this long without a word, ask if it's there.
    private static let quiet: TimeInterval = 8
    /// And this long without an answer to that, start the connection over.
    private static let pingTimeout: TimeInterval = 4
    private var wakingSince: Date?
    /// The Pocket has a Wi-Fi session with Rig: it stops talking over Bluetooth and answers a
    /// pair request "busy", so neither means the link is dead. Set by the rig every tick.
    var heldElsewhere = false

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
        connectedAt = Date()
        stage = .discovering
        write = nil
        notifying = false
        requested = false
        sawOsmo = false
        osmo = OsmoFrameAssembler()
        duml = DUMLFrameAssembler()
        lastDUML = [:]
        cameraState = DUMLCameraState()
        wakingSince = nil
        pingSent = nil
        lastHeard = Date()
        lastPairRequest = .distantPast
        peripheral?.discoverServices(nil) // Moblin discovers everything too; FFF0 on the Action cameras
    }

    func didDisconnect() {
        if let at = connectedAt, Date().timeIntervalSince(at) < 10, stage == .discovering || stage == .requesting {
            onHangUp?()
        }
        connectedAt = nil
        write = nil
        notifying = false
        requested = false
        attempt += 1
        wakingSince = nil
        pingSent = nil
        stage = .idle
    }

    /// Once a second from the rig. Two jobs, both so nobody has to tap "Pair again":
    ///
    /// - A Pocket that's paired before but has just powered on answers the pair request with
    ///   "waiting" for ~20 s. There's no prompt to accept, so keep asking until it says "paired".
    /// - Once paired, a heartbeat: if the Pocket has gone quiet, send the pair request as a ping
    ///   (a paired Pocket answers it at once); no answer, drop the link and let iOS reconnect.
    func tick(at now: Date) {
        guard write != nil else { return }
        // A Pocket that has only just booted can take the connection and drop the first pair
        // request without a word: ask again, and if it stays silent, start the connection over.
        if stage == .requesting, lastPairRequest != .distantPast, now.timeIntervalSince(lastPairRequest) >= Self.unanswered {
            if now.timeIntervalSince(lastHeard) > Self.silentGiveUp {
                log("Pocket: nothing back for \(Int(Self.silentGiveUp)) s; starting the connection over")
                lastPairRequest = .distantPast
                onStale?()
            } else {
                log("Pocket: no answer to the pair request; asking again")
                requestDUML(quietly: true)
            }
            return
        }
        if stage == .waking, let since = wakingSince {
            if now.timeIntervalSince(since) > Self.wakeGiveUp {
                log("Pocket: still not ready after \(Int(Self.wakeGiveUp)) s; starting over")
                wakingSince = nil
                onStale?()
            } else if now.timeIntervalSince(lastPairRequest) >= Self.wakeRetry {
                requestDUML(quietly: true)
            }
            return
        }
        guard stage == .connectedDUML, !heldElsewhere else {
            pingSent = nil
            return
        }
        if let sent = pingSent {
            if now.timeIntervalSince(sent) > Self.pingTimeout, lastHeard < sent {
                log("Pocket: no answer to the heartbeat for \(Int(Self.pingTimeout)) s; reconnecting")
                pingSent = nil
                onStale?()
            } else if lastHeard >= sent {
                pingSent = nil
            }
        } else if now.timeIntervalSince(lastHeard) > Self.quiet {
            pingSent = now
            send(DUML.pair(), quiet: true)
        }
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

    func record(start: Bool, target: UInt16 = DUML.cameraTarget) {
        if stage == .connectedDUML {
            dumlID &+= 1
            log(String(format: "Pocket: DUML record %@ to %04X", start ? "start" : "stop", target))
            pendingRecord = start
            send(DUML.record(start: start, id: dumlID, target: target))
        } else {
            send(Osmo.record(start: start, seq: nextSeq()))
        }
    }

    /// For the record-command probe: answer the Pocket's own requests (flags 0x40) with OK, in
    /// case it holds commands back from a client that leaves them unanswered.
    var answerRequests = false

    /// For the probe: register with the Pocket's processors the way Mimo does over Wi-Fi (Nod's
    /// DJILink), then keep its heartbeats going: the camera heartbeat (0x8E `00 01 14 00`) at 5 Hz and
    /// the app announcement (0x00/0x88) every second.
    var mimoKeepAlive = false {
        didSet {
            keepAliveTimer?.invalidate()
            keepAliveTimer = nil
            guard mimoKeepAlive else { return }
            var identity = [UInt8](repeating: 0, count: 64)
            identity.replaceSubrange(1...3, with: Array("APP".utf8))
            sendDUML(target: 0x4802, type: 0x81_0040, payload: identity, "register 00/81 APP to 48")
            sendDUML(target: 0x4802, type: 0x82_0040, payload: [0], "register 00/82 to 48")
            var tick = 0
            keepAliveTimer = Timer.scheduledTimer(withTimeInterval: 0.2, repeats: true) { [weak self] _ in
                guard let self else { return }
                self.sendDUML(target: 0x0102, type: 0x8E_0200, payload: [0x00, 0x01, 0x14, 0x00])
                if tick % 5 == 0 {
                    self.sendDUML(target: 0x2802, type: 0x88_0000,
                                  payload: [0x17, 0x00, 0x46, 0x23, 0x73, 0x41, 0x50, 0x50, 0, 0, 0, 0, 0, 0x02])
                }
                tick += 1
            }
        }
    }
    private var keepAliveTimer: Timer?

    /// For the probe: the handshake that makes an Osmo Nano take Do Record over Bluetooth
    /// (action-multicam-remote, nano-dash): `00/2B [04 00]` to 0xF0, then `00/2B [01 01]` to 0xF0
    /// every second, and the wake `53/10 [00 00 00 00]` to 0x1C.
    var nanoKeepAlive = false {
        didSet {
            nanoTimer?.invalidate()
            nanoTimer = nil
            guard nanoKeepAlive else { return }
            sendDUML(target: 0xF002, type: 0x2B_0040, payload: [0x04, 0x00], "00/2B 04 00 to F0")
            sendDUML(target: 0xF002, type: 0x2B_0040, payload: [0x01, 0x01], "00/2B 01 01 to F0")
            sendDUML(target: 0x1C02, type: 0x10_5340, payload: [0, 0, 0, 0], "53/10 wake to 1C")
            sendDUML(target: 0x0402, type: 0xDA_0340, payload: [0x05, 0xFF, 0xFF, 0xFF, 0xFF], "03/DA to the gimbal (Mimo)")
            nanoTimer = Timer.scheduledTimer(withTimeInterval: 1, repeats: true) { [weak self] _ in
                self?.sendDUML(target: 0xF002, type: 0x2B_0040, payload: [0x01, 0x01])
            }
        }
    }
    private var nanoTimer: Timer?

    // MARK: Station mode

    private var replies: [UInt16: ([UInt8]?) -> Void] = [:]

    /// Sends a DUML request and hands its reply's payload to `reply` (nil after `timeout`).
    /// `secret`: the frame carries a password, so the log names it instead of showing its bytes.
    func request(_ make: (UInt16) -> DUMLFrame, timeout: TimeInterval = 3, secret: Bool = false,
                 reply: @escaping ([UInt8]?) -> Void) {
        dumlID &+= 1
        let id = dumlID
        replies[id] = reply
        let frame = make(id)
        if secret { log(String(format: "Pocket ← DUML %02X/%02X (password not logged)", frame.cmdSet, frame.cmdID)) }
        send(frame, quiet: secret)
        DispatchQueue.main.asyncAfter(deadline: .now() + timeout) { [weak self] in
            self?.replies.removeValue(forKey: id)?(nil)
        }
    }

    /// Puts the Pocket on a Wi-Fi network as a client ("station mode", OpenPocketCine): video
    /// mode first (a later mode change dropped station control there), then `07/48 [01]`, ~10 s,
    /// then `07/47` with the network. `done` gets nil on success, else what went wrong.
    func joinWiFi(ssid: String, password: String, done: @escaping (String?) -> Void) {
        guard stage == .connectedDUML else { done("the Pocket isn't connected over Bluetooth"); return }
        joinRun += 1
        let run = joinRun
        func hex(_ payload: [UInt8]?) -> String { payload.map { Bytes.hex($0) } ?? "no answer" }
        request({ DUML.wifiRole(id: $0) }, timeout: 1.5) { [weak self] role in
            guard let self else { return }
            self.log("Pocket Wi-Fi role (00 00 own network, 00 01 client): \(hex(role))")
            self.request({ DUMLFrame(target: DUML.wifiCameraTarget, id: $0, type: 0xE1_0240, payload: [0x01]) }, timeout: 1.5) { mode in
                self.log("Pocket video mode → \(hex(mode))")
                self.request({ DUML.stationMode(true, id: $0) }) { switched in
                    self.log("Pocket station mode → \(hex(switched))")
                    guard let switched, switched.first == 0 else {
                        done("the Pocket refused station mode (\(hex(switched)))")
                        return
                    }
                    DispatchQueue.main.asyncAfter(deadline: .now() + 10) {
                        // Another network chosen meanwhile: that join carries on, this one stops.
                        guard run == self.joinRun else {
                            self.log("Pocket: not joining \(ssid), another network was chosen")
                            return
                        }
                        self.log("Pocket: join \(ssid)")
                        self.request({ DUML.joinWiFi(ssid: ssid, password: password, id: $0) }, timeout: 30, secret: true) { joined in
                            self.log("Pocket join \(ssid) → \(hex(joined))")
                            guard let joined, joined.count >= 2, joined[0] == 0, joined[1] == 0 else {
                                done(joined == nil ? "the Pocket didn't answer the join"
                                     : "the Pocket couldn't join \(ssid) (\(hex(joined))); WPA3 networks fail, WPA2 works")
                                return
                            }
                            done(nil)
                        }
                    }
                }
            }
        }
    }

    private var joinRun = 0

    /// Abandons a join under way before it sends the network (the step 10 s in).
    func cancelJoin() { joinRun += 1 }

    /// Sends any DUML command, for the probe.
    @discardableResult
    func sendDUML(target: UInt16, type: UInt32, payload: [UInt8], _ label: String? = nil) -> UInt16 {
        dumlID &+= 1
        if let label { log("Pocket probe: \(label)") }
        send(DUMLFrame(target: target, id: dumlID, type: type, payload: payload), quiet: label == nil)
        return dumlID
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

    private func requestDUML(quietly: Bool = false) {
        if stage != .waking { stage = .requesting }
        lastPairRequest = Date()
        if !quietly { log("Pocket: DUML pair request") }
        send(DUML.pair(), quiet: quietly)
    }

    private func send(_ frame: OsmoFrame) {
        send(frame.encode(), String(format: "%02X%02X", frame.cmdSet, frame.cmdID))
    }

    private func send(_ frame: DUMLFrame, quiet: Bool = false) {
        send(frame.encode(), String(format: "DUML %02X/%02X", frame.cmdSet, frame.cmdID), quiet: quiet)
    }

    private func send(_ bytes: [UInt8], _ label: String, quiet: Bool = false) {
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
        if !quiet { log("Pocket ← \(Bytes.hex(bytes))") }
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
            if stage != .waking, stage != .connectedDUML { log("Pocket DUML pair answer: \(Bytes.hex(frame.payload))") }
            switch answer {
            case .paired: connectedOverDUML()
            case .waitingForApproval where proto == .duml:
                // Paired before: it's still booting, not showing a prompt. `tick` asks again.
                if stage != .waking {
                    log("Pocket isn't ready yet; asking again every \(Int(Self.wakeRetry)) s")
                    wakingSince = Date()
                    stage = .waking
                }
            case .waitingForApproval: stage = .waitingForApproval
            case .busy where heldElsewhere:
                // Its Wi-Fi session with Rig is the one it's busy with.
                lastHeard = Date()
                pingSent = nil
            case .busy:
                busyRetries += 1
                guard busyRetries <= 3 else { stage = .rejected; return }
                log("Pocket busy (00 06); asking again in 3 s")
                DispatchQueue.main.asyncAfter(deadline: .now() + 3) { [weak self] in
                    guard let self, !self.isConnected, self.write != nil else { return }
                    self.requestDUML()
                }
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
        // OpenPocketCine acknowledges the Pocket's 07/46 (approval) request; so does Rig, always.
        if answerRequests || (frame.cmdSet == 0x07 && frame.cmdID == 0x46), !frame.isResponse, frame.flags & 0x40 != 0 {
            // Back to the sender, same id and command, flagged as a reply.
            // 00/81 asks who we are: Mimo answers with its "APP" device info (osmosis,
            // open-mimo-control). Everything else gets a plain OK.
            var answer: [UInt8] = [0]
            if frame.cmdSet == 0x00, frame.cmdID == 0x81 {
                answer = [0] + Array("APP".utf8) + [UInt8](repeating: 0, count: 37) + [0x02]
                    + [UInt8](repeating: 0, count: 8) + [0x02, 0x08] + [UInt8](repeating: 0, count: 10)
            }
            let reply = DUMLFrame(target: frame.target >> 8 | frame.target << 8, id: frame.id,
                                  type: frame.type & 0xFFFF00 | 0x80, payload: answer)
            log(String(format: "Pocket: answering its %02X/%02X with OK", frame.cmdSet, frame.cmdID))
            send(reply)
        }
        if frame.isResponse {
            if let reply = replies.removeValue(forKey: frame.id) {
                reply(frame.payload)
                return
            }
            if onResponse?(frame) == true { return }
            // Answers to our own commands: always worth a line.
            log(String(format: "Pocket answered %02X/%02X from %04X id %04X: %@", frame.cmdSet, frame.cmdID,
                       frame.target, frame.id, Bytes.hex(frame.payload)))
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
        if let since = wakingSince { log("Pocket woke up after \(Int(Date().timeIntervalSince(since))) s") }
        wakingSince = nil
        proto = .duml
        busyRetries = 0
        stage = .connectedDUML
        log("Pocket paired over DUML (Bluetooth). It records only over Wi-Fi; Bluetooth sets that up.")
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
        lastHeard = Date()
        if !isConnected { log("Pocket → raw \(Bytes.hex(bytes))") }
        for frame in osmo.feed(bytes) { handle(frame) }
        for frame in duml.feed(bytes) { handle(frame) }
    }
}
