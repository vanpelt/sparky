import Darwin
import Foundation

/// The camera's UDP session: handshake, sliding-window ACKs, keep-alives,
/// and DUML commands in both directions. Mirrors what DJI Mimo sends.
///
/// Everything mutable lives on `queue`. Callbacks fire on that queue too.
public final class DJILink {
    public enum LinkError: LocalizedError {
        case handshakeTimeout
        case unreachable(Int32)

        public var errorDescription: String? {
            switch self {
            case .handshakeTimeout:
                return "The camera didn't answer. Make sure DJI Mimo isn't connected to it."
            case .unreachable(let code):
                let reason = String(cString: strerror(code))
                return code == EHOSTUNREACH || code == EPERM
                    ? "Can't reach the camera (\(reason)). If this keeps happening, check that Nod is allowed under System Settings › Privacy & Security › Local Network."
                    : "Can't reach the camera (\(reason))."
            }
        }
    }

    public struct Stats {
        public var rxPackets = 0
        public var txPackets = 0
        public var rxBytes = 0
        public var videoPackets = 0
        public var videoBytes = 0
        public var dumlPackets = 0
        public var typeCounts: [UInt8: Int] = [:]
        public var lastReceive: Date?
    }

    /// Raw H.264 (Annex B) as it arrives, in arbitrary fragments.
    public var onVideo: (([UInt8]) -> Void)?
    public var onDUML: ((DUML.Packet) -> Void)?
    /// A complete media list, reassembled from the camera's chunks. See `MediaFile`.
    public var onFileList: (([UInt8]) -> Void)?
    /// Every datagram exactly as received, for diagnostics.
    public var onRaw: (([UInt8]) -> Void)?
    /// Payload of the 5 Hz camera heartbeat, as Mimo sends it to a Pocket. What its bytes mean is unknown.
    public var cameraHeartbeat: [UInt8] = [0x00, 0x01, 0x14, 0x00]

    private let queue = DispatchQueue(label: "nod.link", qos: .userInteractive)
    private let destination: sockaddr_in
    private let interface: String?
    private var socket: UDPSocket?
    private var timers: [DispatchSourceTimer] = []

    private var sessionID = UInt16.random(in: 0...0xFFFF)
    private var commandSeq: UInt16 = 0
    private var messageSeq: UInt16 = 1
    private var videoRxSeq: UInt16 = 0
    private var ackedTelemetryRxSeq: UInt16 = 0
    private var commandRxSeq: UInt16 = 0

    private struct PendingKey: Hashable { let set: UInt8, id: UInt8, seq: UInt16 }
    private var pending: [PendingKey: ([UInt8]?) -> Void] = [:]
    private var listChunks: [UInt16: [UInt8]] = [:]

    private var handshake: ((Result<Void, Error>) -> Void)?
    private var established = false
    private var stats = Stats()

    private var gimbalYaw = 0.0
    private var gimbalPitch = 0.0
    private var gimbalTrailingStops = 0
    private var heartbeatTick = 0
    private var videoHeartbeatCounter: UInt8 = 0
    private var videoRequested = false

    public init(host: String = "192.168.2.1", port: UInt16 = 9004, interface: String? = nil) {
        destination = UDPSocket.address(host, port)
        self.interface = interface
    }

    public func snapshot() -> Stats { queue.sync { stats } }

    // MARK: Lifecycle

    /// Opens the socket and performs the one-shot handshake. The camera ties its
    /// sequence windows to the seed we send, so each attempt uses a fresh link.
    public func connect(timeout: TimeInterval = 4, completion: @escaping (Result<Void, Error>) -> Void) {
        queue.async { [self] in
            do {
                let socket = try UDPSocket()
                if let interface { socket.bind(toInterface: interface) }
                self.socket = socket
                socket.startReceiving { [weak self] bytes, _ in
                    self?.queue.async { self?.receive(bytes) }
                }
            } catch {
                completion(.failure(error)); return
            }

            let seed = UInt16.random(in: 0...0xFFFF) & 0xFFF8
            videoRxSeq = seed; ackedTelemetryRxSeq = seed; commandSeq = seed; messageSeq = 1

            // Link parameters as Mimo announces them to a Pocket.
            let body: [UInt8] = [
                UInt8(seed & 0xFF), UInt8(seed >> 8),
                0x64, 0x00, 0x64, 0x00, 0xC0, 0x05,
                0x14, 0x00, 0x00, 0x64, 0x00, 0x00, 0x01, 0x90,
                0x01, 0xC0, 0x05, 0x14, 0x00, 0x00, 0x64, 0x00,
                0x14, 0x00, 0x64, 0x00, 0xC0, 0x05, 0x14, 0x00,
                0x00, 0x64, 0x00, 0x01, 0x01, 0x04, 0x01, 0x02,
            ]
            handshake = completion
            let code = transmit(DJIFrame.build(type: DJIFrame.handshake, session: sessionID, seq: 0, body: body))
            if code != 0 { finishHandshake(.failure(LinkError.unreachable(code))); return }
            queue.asyncAfter(deadline: .now() + timeout) { [weak self] in
                self?.finishHandshake(.failure(LinkError.handshakeTimeout))
            }
        }
    }

    private func finishHandshake(_ result: Result<Void, Error>) {
        guard let completion = handshake else { return }
        handshake = nil
        if case .success = result { established = true } else { closeSocket() }
        completion(result)
    }

    /// Starts the ACK, keep-alive and gimbal loops. Call after a successful `connect`.
    public func start() {
        queue.async { [self] in
            guard established, timers.isEmpty else { return }
            every(0.02) { [weak self] in self?.sendAck() }            // ~50 Hz, like Mimo
            every(1.0 / 30) { [weak self] in self?.gimbalTick() }
            every(0.2) { [weak self] in self?.heartbeatTickFired() }
        }
    }

    /// Registers as a video client; the camera streams for as long as heartbeats continue.
    public func startVideo() {
        queue.async { [self] in
            guard established else { return }
            push(to: DUML.Device.dm368, id: 1, set: DUML.CmdSet.general, cmd: 0x88,
                 payload: [0x17, 0x00, 0x46, 0x23, 0x73, 0x41, 0x50, 0x50, 0, 0, 0, 0, 0, 0x02])
            registerVideoClient()
            videoRequested = true
        }
    }

    public func stop() {
        queue.async { [self] in
            timers.forEach { $0.cancel() }
            timers = []
            established = false
            videoRequested = false
            closeSocket()
        }
    }

    private func closeSocket() {
        socket?.close()
        socket = nil
    }

    private func every(_ interval: TimeInterval, _ work: @escaping () -> Void) {
        let t = DispatchSource.makeTimerSource(queue: queue)
        t.schedule(deadline: .now() + interval, repeating: interval, leeway: .milliseconds(2))
        t.setEventHandler(handler: work)
        t.resume()
        timers.append(t)
    }

    // MARK: Receive

    private func receive(_ b: [UInt8]) {
        guard b.count >= 8 else { return }
        onRaw?(b)
        let type = b[6]
        let seq = b.u16(4)
        stats.rxPackets += 1
        stats.rxBytes += b.count
        stats.typeCounts[type, default: 0] += 1
        stats.lastReceive = Date()

        if handshake != nil {
            guard type == DJIFrame.handshake else { return }
            sessionID = b.u16(2)  // the camera's id is used from here on
            finishHandshake(.success(()))
            return
        }
        guard established else { return }

        switch type {
        case DJIFrame.video:
            if DJIFrame.isAhead(seq, of: videoRxSeq) { videoRxSeq = seq }
            // 8-byte header, 8 bytes of window info, 4 of frame info, then H.264.
            guard b.count > 20 else { return }
            stats.videoPackets += 1
            stats.videoBytes += b.count - 20
            onVideo?(Array(b[20...]))
        case DJIFrame.telemetry:
            dispatch(b[8...])
        case DJIFrame.ackedTelemetry:
            if DJIFrame.isAhead(seq, of: ackedTelemetryRxSeq) { ackedTelemetryRxSeq = seq }
            dispatch(b[8...])
        case DJIFrame.command:
            if DJIFrame.isAhead(seq, of: commandRxSeq) { commandRxSeq = seq }
            dispatch(b[8...])
        default:
            break
        }
    }

    private func dispatch(_ body: ArraySlice<UInt8>) {
        for packet in DUML.parse(body) {
            stats.dumlPackets += 1
            // Bit 7 of the command byte marks a reply; it echoes our sequence number.
            if packet.cmdType & 0x4 != 0,
               let reply = pending.removeValue(forKey: PendingKey(set: packet.cmdSet, id: packet.cmdID, seq: packet.seq)) {
                reply(packet.payload)
            }
            if packet.cmdSet == 0x00, packet.cmdID == 0x27 { collectList(packet.payload) }
            onDUML?(packet)
        }
    }

    /// List chunks carry a 10-byte header: 0x4A, a kind (4 start, 1 data, 3 end), and a
    /// sequence number at offset 6. The end marker repeats, so a list is delivered once.
    private func collectList(_ p: [UInt8]) {
        guard p.count >= 10, p[0] == 0x4A else { return }
        switch p[1] {
        case 0x04: listChunks = [:]
        case 0x01: listChunks[p.u16(6)] = Array(p[10...])
        case 0x03 where !listChunks.isEmpty:
            let whole = listChunks.keys.sorted().flatMap { listChunks[$0] ?? [] }
            listChunks = [:]
            onFileList?(whole)
        default: break
        }
    }

    // MARK: Transmit

    @discardableResult
    private func transmit(_ bytes: [UInt8]) -> Int32 {
        guard let socket else { return ENOTCONN }
        stats.txPackets += 1
        return socket.send(bytes, to: destination)
    }

    /// Three 8-byte windows (video rx, acked-telemetry rx, command tx) and an empty payload length.
    private func sendAck() {
        var body: [UInt8] = []
        for seq in [videoRxSeq, ackedTelemetryRxSeq, commandSeq] {
            body.appendLE(seq); body.appendLE(seq); body.appendLE(0); body.appendLE(0)
        }
        body.appendLE(0)
        transmit(DJIFrame.build(type: DJIFrame.ack, session: sessionID, seq: 0, body: body))
    }

    private func sendOnQueue(_ packet: DUML.Packet) {
        guard established else { return }
        var packet = packet
        let seq = commandSeq
        commandSeq &+= 8  // Mimo advances the command window by 8 per packet
        packet.seq = seq

        var body: [UInt8] = []
        body.appendLE(seq &- 32); body.appendLE(seq)  // send window
        body.appendLE(0); body.appendLE(0)            // nothing to resend
        body.append(UInt8(messageSeq & 0xFF))
        body.append(0x01)                             // the camera drops the packet without this
        body.appendLE(0x0060)
        messageSeq &+= 1
        body.append(contentsOf: DUML.build(packet))
        transmit(DJIFrame.build(type: DJIFrame.command, session: sessionID, seq: seq, body: body))
    }

    public func send(_ packet: DUML.Packet) {
        queue.async { self.sendOnQueue(packet) }
    }

    private func push(to device: UInt8, id: UInt8 = 0, set: UInt8, cmd: UInt8, payload: [UInt8] = []) {
        sendOnQueue(DUML.Packet(receiverType: device, receiverID: id, cmdType: DUML.CmdType.push,
                                cmdSet: set, cmdID: cmd, payload: payload))
    }

    // MARK: Keep-alives

    private func registerVideoClient() {
        var identity = [UInt8](repeating: 0, count: 64)
        identity.replaceSubrange(1...3, with: Array("APP".utf8))
        sendOnQueue(DUML.Packet(receiverType: DUML.Device.dm368, receiverID: 2, cmdType: DUML.CmdType.write,
                                cmdSet: DUML.CmdSet.general, cmdID: 0x81, payload: identity))
        sendOnQueue(DUML.Packet(receiverType: DUML.Device.dm368, receiverID: 2, cmdType: DUML.CmdType.write,
                                cmdSet: DUML.CmdSet.general, cmdID: 0x82, payload: [0x00]))
    }

    /// 5 Hz: camera heartbeat always; video heartbeat and re-registration once video is on.
    private func heartbeatTickFired() {
        let tick = heartbeatTick
        heartbeatTick += 1

        push(to: DUML.Device.camera, set: DUML.CmdSet.camera, cmd: 0x8E, payload: cameraHeartbeat)
        if tick % 5 == 0 { push(to: DUML.Device.camera, set: DUML.CmdSet.camera, cmd: 0xA0) }
        if tick % 10 == 0 { push(to: DUML.Device.camera, set: DUML.CmdSet.camera, cmd: 0x61) }

        guard videoRequested else { return }
        push(to: DUML.Device.dm368, id: 2, set: DUML.CmdSet.general, cmd: 0x4F,
             payload: [0x01, 0x00, videoHeartbeatCounter, 0x00, 0x00, 0xFF, 0xFF, 0xFF, 0xFF])
        if tick % 2 == 1 { videoHeartbeatCounter &+= 1 }  // each value goes out twice
        if tick > 0, tick % 10 == 0 { registerVideoClient() }
        // The Pocket 4 was seen to start a fresh stream (with a keyframe) only after this
        // announcement was repeated, so say it again at one second, then every five.
        if tick == 5 || (tick > 0 && tick % 25 == 0) {
            push(to: DUML.Device.dm368, id: 1, set: DUML.CmdSet.general, cmd: 0x88,
                 payload: [0x17, 0x00, 0x68, 0x23, 0x69, 0x41, 0x50, 0x50, 0, 0, 0, 0, 0, 0x02])
        }
    }

    // MARK: Gimbal

    /// Continuous speed in -1...1. Positive yaw pans right, positive pitch tilts up.
    public func setGimbalSpeed(yaw: Double, pitch: Double) {
        queue.async { [self] in
            gimbalYaw = max(-1, min(1, yaw))
            gimbalPitch = max(-1, min(1, pitch))
        }
    }

    /// Speed commands are only sent while moving, then a short run of explicit
    /// stops — so Nod never fights the joystick on the camera itself.
    private func gimbalTick() {
        let moving = abs(gimbalYaw) > 0.001 || abs(gimbalPitch) > 0.001
        if moving {
            gimbalTrailingStops = 8
        } else if gimbalTrailingStops > 0 {
            gimbalTrailingStops -= 1
        } else {
            return
        }
        func raw(_ v: Double) -> UInt16 { UInt16(max(0, min(2048, 1024 + (moving ? v : 0) * 1024))) }
        var payload: [UInt8] = []
        // Pitch, roll, yaw — DJI's usual order, confirmed on a Pocket 4. (The Pocket 3
        // reference has yaw first; on the Pocket 4 that swaps pan and tilt.)
        payload.appendLE(raw(gimbalPitch))
        payload.appendLE(0)                 // roll
        payload.appendLE(raw(gimbalYaw))
        payload.appendLE(0x8000)            // speed-mode flags, as captured from Mimo
        payload.appendLE(0x0042)
        sendOnQueue(DUML.Packet(receiverType: DUML.Device.gimbal, cmdSet: DUML.CmdSet.gimbal, cmdID: 0x01, payload: payload))
    }

    // MARK: Camera

    /// The camera's answer to a command: its return code (0 is success), or nil if it never replied.
    public typealias Reply = (UInt8?) -> Void

    /// DJI "Do Capture Photo". (The Pocket 3 reference used 0x01 with no payload.)
    public func takePhoto(reply: @escaping Reply) {
        request(DUML.Packet(receiverType: DUML.Device.camera, cmdSet: DUML.CmdSet.camera, cmdID: 0x01, payload: [0x01]), reply: reply)
    }

    /// DJI "Do Record": 1 starts, 0 stops. (The reference's 0x20/0x21 are really "Scene Mode Set/Get".)
    public func setRecording(_ on: Bool, reply: @escaping Reply) {
        request(DUML.Packet(receiverType: DUML.Device.camera, cmdSet: DUML.CmdSet.camera, cmdID: 0x02, payload: [on ? 1 : 0]), reply: reply)
    }

    /// DJI "Digital Effect Set" — on a Pocket, the colour profile. See `Telemetry.colorProfiles`.
    public func setColorProfile(_ code: Int, reply: @escaping Reply) {
        request(DUML.Packet(receiverType: DUML.Device.camera, cmdSet: DUML.CmdSet.camera, cmdID: 0x42, payload: [UInt8(code)]), reply: reply)
    }

    /// Asks for the newest files on the camera; the list arrives through `onFileList`.
    public func requestFileList(internalStorage: Bool, reply: @escaping Reply) {
        request(DUML.Packet(receiverType: DUML.Device.camera, cmdSet: DUML.CmdSet.general, cmdID: 0x26,
                            payload: MediaFile.listRequest(internalStorage: internalStorage)), reply: reply)
    }

    /// Switches the camera's shooting mode (`0x02/0xE1`): 1 video, 5 photo, 0 slow motion,
    /// 2 timelapse… as documented by the Osmosis and Kaze projects. Read back in byte 57 of state.
    public func setShootingMode(_ mode: Int, reply: @escaping Reply) {
        request(DUML.Packet(receiverType: DUML.Device.camera, cmdSet: DUML.CmdSet.camera, cmdID: 0xE1, payload: [UInt8(mode)]), reply: reply)
    }

    /// Asks for a keyframe (`0x09/0xA8` to the video processor) — what Mimo-style clients send
    /// after a dropped frame. DJI's older "Request IFrame" (`0x02/0xB3`) is refused by a Pocket 4.
    public func requestKeyframe(reply: @escaping Reply) {
        request(DUML.Packet(receiverType: DUML.Device.dm368, cmdSet: 0x09, cmdID: 0xA8,
                            payload: [0x00, 0x04, 0x02, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00]), reply: reply)
    }

    /// DJI "Focus Region Set": where to focus, as fractions of the frame from the top-left.
    /// A Pocket 4 answers "Focus Region Get" with a return code, x and y as little-endian
    /// floats, then 14 zero bytes; `padded` sends the set in that same 22-byte shape.
    public func setFocusPoint(x: Float, y: Float, padded: Bool, reply: @escaping Reply) {
        var payload: [UInt8] = []
        for value in [x, y] {
            let bits = value.bitPattern
            payload += [UInt8(bits & 0xFF), UInt8((bits >> 8) & 0xFF), UInt8((bits >> 16) & 0xFF), UInt8(bits >> 24)]
        }
        if padded { payload += [UInt8](repeating: 0, count: 14) }
        request(DUML.Packet(receiverType: DUML.Device.camera, cmdSet: DUML.CmdSet.camera, cmdID: 0x30, payload: payload), reply: reply)
    }

    /// DJI "Video Format Set", with DJI's resolution and frame-rate codes. The layout mirrors
    /// what a Pocket 4 returns from "Video Format Get": resolution, rate, then three zero bytes.
    public func setVideoFormat(resolution: Int, frameRate: Int, reply: @escaping Reply) {
        request(DUML.Packet(receiverType: DUML.Device.camera, cmdSet: DUML.CmdSet.camera, cmdID: 0x18,
                            payload: [UInt8(resolution), UInt8(frameRate), 0, 0, 0]), reply: reply)
    }

    /// Sends a command asking for an acknowledgement, and reports the camera's return code.
    public func request(_ packet: DUML.Packet, timeout: TimeInterval = 1.5, reply: @escaping Reply) {
        requestPayload(packet, timeout: timeout) { reply($0.map { $0.first ?? 0 }) }
    }

    /// Deletes one file on the camera by handle (`0x00/0x28`). Irreversible. `reply` gets true
    /// only for the camera's explicit "deleted" answer (`00 00`).
    public func deleteFile(handle: UInt32, reply: @escaping (Bool) -> Void) {
        requestPayload(DUML.Packet(receiverType: DUML.Device.camera, cmdSet: DUML.CmdSet.general, cmdID: 0x28,
                                   payload: MediaFile.deleteRequest(handle: handle)), timeout: 4) { payload in
            reply(payload.map { $0.count >= 2 && $0[0] == 0 && $0[1] == 0 } ?? false)
        }
    }

    /// As `request`, but hands back the whole reply payload (nil if the camera never answered).
    public func requestPayload(_ packet: DUML.Packet, timeout: TimeInterval = 1.5, reply: @escaping ([UInt8]?) -> Void) {
        queue.async { [self] in
            guard established else { reply(nil); return }
            var packet = packet
            packet.cmdType = DUML.CmdType.push   // 0x40 in the command byte: "acknowledge after acting"
            let seq = commandSeq                 // the sequence sendOnQueue is about to assign
            let key = PendingKey(set: packet.cmdSet, id: packet.cmdID, seq: seq)
            pending[key] = reply
            sendOnQueue(packet)
            queue.asyncAfter(deadline: .now() + timeout) { [weak self] in
                self?.pending.removeValue(forKey: key)?(nil)
            }
        }
    }
}

// MARK: - Telemetry

/// What the camera tells us about itself, folded from its DUML pushes.
public struct Telemetry: Equatable {
    public var yaw = 0.0     // degrees
    public var pitch = 0.0
    public var roll = 0.0
    public var hasAttitude = false
    public var battery: Int?
    public var recording = false
    public var mode: Int?
    public var sdInserted: Bool?
    /// Storage left on the card, in megabytes, and recording time left, in seconds.
    public var sdFreeMB: Int?
    public var remainingSeconds: Int?
    /// DJI's codes for the video format, as pushed in "Camera Shot Params".
    public var videoFormatCode: Int?
    public var videoFpsCode: Int?
    /// The colour profile ("digital filter" in DJI's layout).
    public var colorProfileCode: Int?
    /// The shooting mode as `setShootingMode` numbers it (byte 57 of camera state).
    public var shootingMode: Int?

    public init() {}

    public var modeName: String? {
        switch mode {
        case 0: "Photo"
        case 1: "Video"
        case 2, 7: "Playback"
        default: nil
        }
    }

    /// Resolution and frame rate as the camera's screen would show them, e.g. "4K 24".
    /// The codes are DJI's long-standing ones; anything unrecognised is shown raw.
    public var videoFormatName: String? {
        guard let videoFormatCode, let videoFpsCode else { return nil }
        let resolution = Self.resolutions[videoFormatCode] ?? "#\(videoFormatCode)"
        let rate = Self.frameRates[videoFpsCode].map(String.init) ?? "#\(videoFpsCode)"
        return "\(resolution) \(rate)"
    }

    /// Colour profile codes seen on a Pocket 4. Normal and D-Log were confirmed by switching
    /// between them on the camera; HDR is inferred (the third value seen, before it was named).
    public static let colorProfiles: [Int: String] = [0x3F: "Normal", 0x17: "D-Log", 0x3C: "HDR"]
    public var colorProfileName: String? { colorProfileCode.flatMap { Self.colorProfiles[$0] } }

    public static let resolutions: [Int: String] = [10: "1080p", 16: "4K", 22: "C4K", 24: "2.7K"]
    public static let frameRates: [Int: Int] = [1: 24, 2: 25, 3: 30, 4: 48, 5: 50, 6: 60, 7: 120, 8: 240, 10: 100]

    /// Returns true when the packet changed something.
    public mutating func apply(_ p: DUML.Packet) -> Bool {
        guard p.cmdType & 0x4 == 0 else { return false }  // replies share command ids with pushes
        let before = self
        let d = p.payload
        switch (p.cmdSet, p.cmdID) {
        case (DUML.CmdSet.gimbal, 0x05) where d.count >= 6:   // attitude, ~10 Hz: pitch, roll, yaw
            pitch = Double(d.i16(0)) / 10
            roll = Double(d.i16(2)) / 10
            yaw = Double(d.i16(4)) / 10
            hasAttitude = true
        case (DUML.CmdSet.camera, 0x80) where d.count >= 0x15:  // "Camera State Info", ~10 Hz
            let flags = UInt32(d.u16(0)) | UInt32(d.u16(2)) << 16
            recording = flags & 0x00C0 != 0
            sdInserted = flags & 0x0200 != 0
            mode = Int(d[4])
            sdFreeMB = Int(d.u16(0x09)) | Int(d.u16(0x0B)) << 16
            remainingSeconds = Int(d.u16(0x11)) | Int(d.u16(0x13)) << 16
            if d.count > 57 { shootingMode = Int(d[57]) }
        case (DUML.CmdSet.camera, 0x81) where d.count >= 0x0F:  // "Camera Shot Params"
            videoFormatCode = Int(d[0x0D])
            videoFpsCode = Int(d[0x0E])
            if d.count > 0x1F { colorProfileCode = Int(d[0x1F]) }
        case (DUML.CmdSet.esc, 0x02) where d.count >= 21:     // battery
            if d[20] <= 100 { battery = Int(d[20]) }
        default:
            break
        }
        return self != before
    }
}
