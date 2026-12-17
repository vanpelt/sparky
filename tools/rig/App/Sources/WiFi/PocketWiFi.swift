import Darwin
import Foundation
import RigKit
import Security

/// The Pocket 4 over Wi-Fi: the only way found to make it record. Over Bluetooth it acknowledges
/// Do Record and ignores it (DESIGN.md, "Results on the hardware"); over its Wi-Fi datalink the
/// same command records (Nod, OpenPocketCine). In station mode the Pocket joins the same network
/// as the Sony and the phone, so nothing has to switch networks.
///
/// The session is Nod's (tools/nod, DJILink.swift): a TCP poke on 7001, a UDP handshake on 9004,
/// ~50 Hz window acks and Mimo's 5 Hz camera heartbeats. No video is requested.
final class PocketWiFi: ObservableObject {
    enum Stage: String {
        case off = "Off"
        case finding = "Looking on the network"
        case joining = "Asking the Pocket to join"
        case connecting = "Connecting"
        case connected = "Connected"
        case notFound = "Not on the network"
    }

    @Published private(set) var stage = Stage.off
    @Published private(set) var host: String?

    /// Main thread.
    var log: (String) -> Void = { _ in }
    var onStatus: ((OsmoStatus) -> Void)?

    var isConnected: Bool { stage == .connected }

    #if DEBUG
    func demo() {
        stage = .connected
        host = "10.0.0.82"
    }
    #endif

    // MARK: Network to join (station mode)

    static let ssidKey = "rig.pocket.ssid"
    static let hostKey = "rig.pocket.wifiHost"
    private static let service = "Rig Pocket Wi-Fi"

    var ssid: String {
        get { UserDefaults.standard.string(forKey: Self.ssidKey) ?? "" }
        set {
            UserDefaults.standard.set(newValue, forKey: Self.ssidKey)
            objectWillChange.send()
        }
    }

    var password: String {
        get {
            let query: [String: Any] = [kSecClass as String: kSecClassGenericPassword, kSecAttrService as String: Self.service,
                                        kSecAttrAccount as String: ssid, kSecReturnData as String: true]
            var result: AnyObject?
            guard SecItemCopyMatching(query as CFDictionary, &result) == errSecSuccess, let data = result as? Data else { return "" }
            return String(decoding: data, as: UTF8.self)
        }
        set {
            let match: [String: Any] = [kSecClass as String: kSecClassGenericPassword, kSecAttrService as String: Self.service,
                                        kSecAttrAccount as String: ssid]
            SecItemDelete(match as CFDictionary)
            var add = match
            add[kSecValueData as String] = Data(newValue.utf8)
            add[kSecAttrAccessible as String] = kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly
            SecItemAdd(add as CFDictionary, nil)
        }
    }

    /// Whether a password was saved for `network` (an open network saves an empty one).
    func hasPassword(for network: String) -> Bool {
        let query: [String: Any] = [kSecClass as String: kSecClassGenericPassword, kSecAttrService as String: Self.service,
                                    kSecAttrAccount as String: network]
        return SecItemCopyMatching(query as CFDictionary, nil) == errSecSuccess
    }

    /// The password saved for `network`, without making it the Pocket's network.
    func password(for network: String) -> String {
        let saved = ssid
        defer { UserDefaults.standard.set(saved, forKey: Self.ssidKey) }
        UserDefaults.standard.set(network, forKey: Self.ssidKey)
        return password
    }

    /// Every network with a saved password, by name.
    var savedNetworks: [String] {
        let query: [String: Any] = [kSecClass as String: kSecClassGenericPassword, kSecAttrService as String: Self.service,
                                    kSecMatchLimit as String: kSecMatchLimitAll, kSecReturnAttributes as String: true]
        var result: AnyObject?
        guard SecItemCopyMatching(query as CFDictionary, &result) == errSecSuccess,
              let items = result as? [[String: Any]] else { return [] }
        return items.compactMap { $0[kSecAttrAccount as String] as? String }.sorted()
    }

    /// The last network the Pocket was found on after joining it.
    var goodNetwork: String? {
        get { UserDefaults.standard.string(forKey: "rig.pocket.goodNetwork") }
        set { UserDefaults.standard.set(newValue, forKey: "rig.pocket.goodNetwork") }
    }

    /// Networks the Pocket has been found on after joining: the ones Rig follows the phone to.
    var workedNetworks: Set<String> {
        get {
            // goodNetwork came first: the network it names worked too.
            Set(UserDefaults.standard.stringArray(forKey: "rig.pocket.workedNetworks") ?? []).union(goodNetwork.map { [$0] } ?? [])
        }
        set { UserDefaults.standard.set(Array(newValue), forKey: "rig.pocket.workedNetworks") }
    }

    /// Networks the Pocket accepted but never showed up on (WPA3, a band it lacks, its name…).
    /// Rig doesn't send it to one of these on its own; choosing one by hand clears it.
    var failedNetworks: Set<String> {
        get { Set(UserDefaults.standard.stringArray(forKey: "rig.pocket.failedNetworks") ?? []) }
        set {
            UserDefaults.standard.set(Array(newValue), forKey: "rig.pocket.failedNetworks")
            objectWillChange.send()
        }
    }

    // MARK: Finding the Pocket

    /// Tries the address that worked last, then every host on the phone's networks with the
    /// Pocket's DUML port (7001) open, `attempts` times `interval` apart. `exclude` is the Sony.
    /// A cancelled search calls no completion.
    func find(exclude: String?, attempts: Int = 1, interval: TimeInterval = 5, completion: ((Bool) -> Void)? = nil) {
        // A fresh handshake would end the session that's up.
        if isConnected { completion?(true); return }
        stage = .finding
        let remembered = UserDefaults.standard.string(forKey: Self.hostKey)
        for seen in [remembered, exclude] { cam_also_sweep(seen) }
        searchLock.lock()
        searchGeneration += 1
        let search = searchGeneration
        searchLock.unlock()
        Thread.detachNewThread { [weak self] in
            for attempt in 1...max(1, attempts) {
                guard let self, self.isCurrent(search) else { return }
                var candidates: [String] = []
                if let remembered { candidates.append(remembered) }
                var out = [CChar](repeating: 0, count: 512)
                cam_find_port(Int32(DJIDatalink.pokePort), &out, Int32(out.count))
                let swept = String(cString: out).split(separator: ",").map(String.init)
                candidates += swept.filter { $0 != remembered && $0 != exclude }
                self.report("Pocket Wi-Fi: try \(attempt), port 7001 open on \(swept.isEmpty ? "nothing" : swept.joined(separator: ", ")) (swept \(String(cString: cam_swept())))")
                for host in candidates where host != exclude {
                    guard self.isCurrent(search) else { return }
                    if self.connectAndWait(host) {
                        UserDefaults.standard.set(host, forKey: Self.hostKey)
                        DispatchQueue.main.async { completion?(true) }
                        return
                    }
                }
                if attempt < attempts {
                    let until = Date().addingTimeInterval(interval)
                    while Date() < until {
                        guard self.isCurrent(search) else { return }
                        Thread.sleep(forTimeInterval: 0.25)
                    }
                }
            }
            guard let self, self.isCurrent(search) else { return }
            DispatchQueue.main.async {
                self.stage = .notFound
                completion?(false)
            }
        }
    }

    private let searchLock = NSLock()
    private var searchGeneration = 0

    private func isCurrent(_ search: Int) -> Bool {
        searchLock.lock()
        defer { searchLock.unlock() }
        return search == searchGeneration
    }

    /// Stops a search under way; it calls no completion. Main thread.
    func cancelSearch() {
        searchLock.lock()
        searchGeneration += 1
        searchLock.unlock()
        if !isConnected { stage = .off }
    }

    private func connectAndWait(_ host: String) -> Bool {
        let done = DispatchSemaphore(value: 0)
        var ok = false
        connect(host) { ok = $0; done.signal() }
        done.wait()
        return ok
    }

    private func report(_ text: String) {
        DispatchQueue.main.async { self.log(text) }
    }

    private func setStage(_ stage: Stage, host: String? = nil) {
        DispatchQueue.main.async {
            self.stage = stage
            if let host { self.host = host }
        }
    }

    // MARK: Session

    private let queue = DispatchQueue(label: "rig.pocket.wifi", qos: .userInteractive)
    private var socket: UDPSocket?
    private var poke: Int32 = -1
    private var destination = sockaddr_in()
    private var currentHost: String?
    private var sessionID = UInt16.random(in: 0...0xFFFF)
    private var commandSeq: UInt16 = 0
    private var videoRx: UInt16 = 0
    private var telemetryRx: UInt16 = 0
    private var message: UInt8 = 1
    private var timers: [DispatchSourceTimer] = []
    private var handshake: ((Bool) -> Void)?
    private var established = false
    private var lastReceive = Date.distantPast
    private var pending: [UInt16: ([UInt8]?) -> Void] = [:]
    private var camera = DUMLCameraState()
    private var lastStateFlags: UInt8?
    private var tick = 0
    private var received = 0
    private var replies = 0
    /// The camera answers the heartbeats several times a second; when it stops while still
    /// sending, its command channel has stalled.
    private var lastReply = Date.distantPast

    /// Opens a session with the Pocket at `host`; `completion` (on an arbitrary thread) says if it answered.
    func connect(_ host: String, completion: @escaping (Bool) -> Void) {
        setStage(.connecting)
        queue.async { [self] in
            closeSession()
            currentHost = host
            // The TCP poke: Mimo-style clients open 7001 first and keep it open for the session.
            poke = cam_tcp_open(host, DJIDatalink.pokePort, 1500)
            if poke >= 0 {
                _ = fcntl(poke, F_SETFL, fcntl(poke, F_GETFL, 0) | O_NONBLOCK)
                let hello = DUML.pair().encode()
                _ = hello.withUnsafeBytes { Darwin.send(poke, $0.baseAddress, hello.count, 0) }
            }
            queue.asyncAfter(deadline: .now() + 0.4) { [self] in
                do {
                    let socket = try UDPSocket()
                    self.socket = socket
                    destination = UDPSocket.address(host, DJIDatalink.port)
                    socket.startReceiving { [weak self] bytes, _ in self?.queue.async { self?.receive(bytes) } }
                } catch {
                    report("Pocket Wi-Fi: no socket: \(error.localizedDescription)")
                    completion(false)
                    return
                }
                let seed = UInt16.random(in: 0...0xFFFF) & 0xFFF8
                videoRx = seed; telemetryRx = seed; commandSeq = seed; message = 1
                handshake = { [self] ok in
                    if ok {
                        established = true
                        lastReceive = Date()
                        lastReply = Date()
                        startTimers()
                        setStage(.connected, host: host)
                        report("Pocket Wi-Fi: connected to \(host)\(poke >= 0 ? "" : " (no TCP 7001 poke)")")
                    } else {
                        closeSession()
                    }
                    completion(ok)
                }
                transmit(DJIDatalink.frame(kind: DJIDatalink.Kind.handshake, session: sessionID, seq: 0,
                                           body: DJIDatalink.handshake(seed: seed)))
                queue.asyncAfter(deadline: .now() + 3) { [weak self] in self?.finishHandshake(false) }
            }
        }
    }

    private func finishHandshake(_ ok: Bool) {
        guard let done = handshake else { return }
        handshake = nil
        done(ok)
    }

    func disconnect() {
        queue.async { [self] in closeSession() }
        stage = .off
    }

    private func closeSession() {
        timers.forEach { $0.cancel() }
        timers = []
        established = false
        socket?.close()
        socket = nil
        if poke >= 0 { Darwin.close(poke) }
        poke = -1
        pending.values.forEach { $0(nil) }
        pending = [:]
    }

    private func startTimers() {
        every(0.02) { [weak self] in self?.sendAck() }
        every(0.2) { [weak self] in self?.heartbeat() }
    }

    private func every(_ interval: TimeInterval, _ work: @escaping () -> Void) {
        let timer = DispatchSource.makeTimerSource(queue: queue)
        timer.schedule(deadline: .now() + interval, repeating: interval, leeway: .milliseconds(2))
        timer.setEventHandler(handler: work)
        timer.resume()
        timers.append(timer)
    }

    // MARK: Receive

    private func receive(_ b: [UInt8]) {
        guard b.count >= 8 else { return }
        let kind = b[6], seq = Bytes.u16(b, 4)
        if handshake != nil {
            guard kind == DJIDatalink.Kind.handshake else { return }
            sessionID = Bytes.u16(b, 2) // the camera's id from here on
            finishHandshake(true)
            return
        }
        guard established else { return }
        lastReceive = Date()
        received += 1
        switch kind {
        case DJIDatalink.Kind.video:
            if DJIDatalink.isAhead(seq, of: videoRx) { videoRx = seq }
        case DJIDatalink.Kind.telemetry, DJIDatalink.Kind.command:
            dispatch(b[8...])
        case DJIDatalink.Kind.ackedTelemetry:
            if DJIDatalink.isAhead(seq, of: telemetryRx) { telemetryRx = seq }
            dispatch(b[8...])
        default:
            break
        }
    }

    private func dispatch(_ body: ArraySlice<UInt8>) {
        for frame in DJIDatalink.frames(in: body) {
            if frame.isResponse {
                replies += 1
                lastReply = Date()
            }
            if frame.isResponse, let reply = pending.removeValue(forKey: frame.id) {
                reply(frame.payload)
            }
            if frame.cmdSet == 0x02, frame.cmdID == 0x80, !frame.isResponse, let flags = frame.payload.first, flags != lastStateFlags {
                lastStateFlags = flags
                report(String(format: "Pocket Wi-Fi: camera state flags %02X", flags))
            }
            if camera.apply(frame), let status = camera.status {
                DispatchQueue.main.async { self.onStatus?(status) }
            }
        }
    }

    // MARK: Transmit

    private func transmit(_ bytes: [UInt8]) {
        socket?.send(bytes, to: destination)
    }

    private func sendAck() {
        transmit(DJIDatalink.frame(kind: DJIDatalink.Kind.ack, session: sessionID, seq: 0,
                                   body: DJIDatalink.ack(videoRx: videoRx, telemetryRx: telemetryRx, commandTx: commandSeq)))
        if poke >= 0 { // drain what the camera pushes on the poke socket
            var sink = [UInt8](repeating: 0, count: 2048)
            while recv(poke, &sink, sink.count, 0) > 0 {}
        }
    }

    @discardableResult
    private func send(_ frame: DUMLFrame) -> UInt16 {
        var frame = frame
        let seq = commandSeq
        commandSeq &+= 8 // Mimo advances the command window by 8 per packet
        frame.id = seq
        let body = DJIDatalink.command(seq: seq, message: message, duml: frame.encode())
        message &+= 1
        transmit(DJIDatalink.frame(kind: DJIDatalink.Kind.command, session: sessionID, seq: seq, body: body))
        return seq
    }

    /// Mimo's camera heartbeats (Nod): 0x8E `00 01 14 00` at 5 Hz, 0xA0 at 1 Hz, 0x61 every 2 s.
    private func heartbeat() {
        defer { tick += 1 }
        // Every 30 s, what came back: a command channel that has stalled shows as no replies.
        if tick % 150 == 0, tick > 0 {
            report("Pocket Wi-Fi: last 30 s, \(received) packets in, \(replies) replies to commands")
            received = 0
            replies = 0
        }
        send(DUMLFrame(target: DUML.wifiCameraTarget, id: 0, type: 0x8E_0240, payload: [0x00, 0x01, 0x14, 0x00]))
        if tick % 5 == 0 { send(DUMLFrame(target: DUML.wifiCameraTarget, id: 0, type: 0xA0_0240, payload: [])) }
        if tick % 10 == 0 { send(DUMLFrame(target: DUML.wifiCameraTarget, id: 0, type: 0x61_0240, payload: [])) }
        if Date().timeIntervalSince(lastReceive) > 5 {
            report("Pocket Wi-Fi: nothing heard for 5 s; the session has dropped")
            closeSession()
            setStage(.off)
        } else if lastReply != .distantPast, Date().timeIntervalSince(lastReply) > 3, handshake == nil,
                  let host = currentHost {
            // Left like this the Pocket ignores record and soon starts its own power-off countdown.
            report("Pocket Wi-Fi: no replies for 3 s though it's still sending; starting a new session")
            lastReply = .distantPast
            connect(host) { [weak self] ok in
                if !ok { self?.report("Pocket Wi-Fi: the new session didn't start") }
            }
        }
    }

    // MARK: Commands

    /// DJI's Do Record to the camera (0x01): 1 starts, 0 stops. `reply` (main thread) gets the
    /// camera's return code, nil if it didn't answer. Reconnects first if the session has gone stale
    /// (the phone may have been asleep).
    func record(start: Bool, reply: @escaping (UInt8?) -> Void) {
        queue.async { [self] in
            if established, Date().timeIntervalSince(lastReceive) < 2 {
                sendRecord(start, retry: true, reply: reply)
            } else if let host = currentHost {
                report("Pocket Wi-Fi: reconnecting to \(host) before recording")
                reconnect(host) { [self] ok in
                    if ok { sendRecord(start, retry: false, reply: reply) } else { DispatchQueue.main.async { reply(nil) } }
                }
            } else {
                DispatchQueue.main.async { reply(nil) }
            }
        }
    }

    /// No answer while the camera's still sending: its command channel has stalled (a lost
    /// command packet is never resent), so start a fresh session and send it once more.
    private func sendRecord(_ start: Bool, retry: Bool, reply: @escaping (UInt8?) -> Void) {
        request(DUML.record(start: start, id: 0, target: DUML.wifiCameraTarget)) { [self] payload in
            if let code = payload?.first {
                DispatchQueue.main.async { reply(code) }
                return
            }
            guard retry, let host = currentHost else {
                DispatchQueue.main.async { reply(nil) }
                return
            }
            report("Pocket Wi-Fi: no answer to \(start ? "start" : "stop"); new session and once more")
            reconnect(host) { [self] ok in
                if ok { sendRecord(start, retry: false, reply: reply) } else { DispatchQueue.main.async { reply(nil) } }
            }
        }
    }

    /// `connect` and then `done` on the session queue.
    private func reconnect(_ host: String, done: @escaping (Bool) -> Void) {
        connect(host) { [self] ok in queue.async { done(ok) } }
    }

    private func request(_ frame: DUMLFrame, timeout: TimeInterval = 1.5, reply: @escaping ([UInt8]?) -> Void) {
        guard established else { reply(nil); return }
        let seq = send(frame)
        pending[seq] = reply
        queue.asyncAfter(deadline: .now() + timeout) { [weak self] in self?.pending.removeValue(forKey: seq)?(nil) }
    }
}
