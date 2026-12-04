import Foundation
import RigKit
import Security

/// The Sony over Wi-Fi: SSH to the camera, then PTP/IP through two forwarded channels, as
/// RemoteCam does (RemingtonWilcox/RemoteCam, MIT). Blocking work runs on its own thread; the
/// published state is updated on the main queue.
///
/// The camera takes one Wi-Fi remote at a time, so disconnect before opening Monitor & Control.
final class SonyWiFi: ObservableObject {
    @Published private(set) var state = "Not connected"
    @Published private(set) var model = ""
    @Published private(set) var properties: [UInt16: SonyProperty] = [:]
    @Published private(set) var connected = false
    @Published var needsLogin = false
    /// Searching the network for the camera, which can go on for a while (see `keepLooking`).
    @Published private(set) var searching = false
    /// The last search came up empty: the settings screen shows what to check.
    @Published private(set) var notFound = false

    /// How long to keep sweeping for a camera that isn't there yet, so switching Remote Shooting
    /// on connects without another tap.
    private static let keepLooking: TimeInterval = 120

    /// Connected last time and not disconnected by hand since: Rig reconnects on its own. Before
    /// the setting exists, a camera that has ever connected counts (builds before it remembered
    /// only the address).
    var wantsConnection: Bool {
        get {
            UserDefaults.standard.object(forKey: "rig.sony.autoConnect") as? Bool
                ?? (UserDefaults.standard.string(forKey: Self.lastHostKey) != nil)
        }
        set { UserDefaults.standard.set(newValue, forKey: "rig.sony.autoConnect") }
    }

    /// Connecting, connected or searching.
    var busy: Bool {
        lock.lock()
        defer { lock.unlock() }
        return running
    }

    var log: (String) -> Void = { _ in }
    var onRecording: ((Bool) -> Void)?

    private let lock = NSLock()
    private var pending: [(SonyPTPSession) throws -> Void] = []
    private var stopping = false
    private var running = false

    /// `host` empty means find the camera: the last address that worked, else a sweep of every
    /// network the phone is on (home Wi-Fi or its Personal Hotspot).
    func connect(host: String, user: String? = nil, password: String? = nil) {
        lock.lock()
        defer { lock.unlock() }
        guard !running else { return }
        running = true
        stopping = false
        let typed = user.flatMap { user in password.map { Login(user: user, password: $0) } }
        Thread.detachNewThread { [weak self] in self?.run(host: host, typed: typed) }
    }

    func disconnect() {
        wantsConnection = false
        lock.lock()
        stopping = true
        lock.unlock()
    }

    func set(_ code: UInt16, _ value: Int64) {
        queue { try $0.set(code, value) }
    }

    func toggleRecord() {
        queue { try $0.toggleRecording() }
    }

    private func queue(_ action: @escaping (SonyPTPSession) throws -> Void) {
        lock.lock()
        pending.append(action)
        lock.unlock()
    }

    private func show(_ text: String) {
        log(text)
        DispatchQueue.main.async { self.state = text }
    }

    // MARK: The camera thread

    private func run(host: String, typed: Login?) {
        defer {
            cam_ssh_close()
            lock.lock()
            running = false
            lock.unlock()
            DispatchQueue.main.async { self.connected = false }
        }
        show("Looking for the camera")
        DispatchQueue.main.async { self.searching = true }
        let started = Date()
        var address = find(host)
        while address == nil, host.isEmpty, Date().timeIntervalSince(started) < Self.keepLooking, !isStopping {
            DispatchQueue.main.async { self.notFound = true }
            show("No Sony on this network yet. Still looking…")
            for _ in 0..<30 where !isStopping { Thread.sleep(forTimeInterval: 0.1) }
            if !isStopping { address = find(host) }
        }
        let gotOne = address != nil
        DispatchQueue.main.async {
            self.searching = false
            self.notFound = !gotOne
        }
        guard let address else {
            show(isStopping ? "Stopped looking" : host.isEmpty ? "No Sony found on this network" : "No camera at \(host)")
            return
        }
        show("Found the camera at \(address)")
        var found = [CChar](repeating: 0, count: 65)
        guard cam_ssh_hello(address, &found, 65) == 0 else {
            show("The camera wouldn't connect. Is Remote Shooting on?")
            return
        }
        let fingerprint = String(cString: found)
        guard let login = typed ?? Logins.load(fingerprint) else {
            show("New camera: enter the user and password from its Access Authen. Info screen")
            DispatchQueue.main.async { self.needsLogin = true }
            return
        }
        switch cam_ssh_login(login.user, login.password) {
        case 0: break
        case CAM_BAD_LOGIN:
            show("The camera turned down that user or password")
            DispatchQueue.main.async { self.needsLogin = true }
            return
        default:
            show("The camera answered but wouldn't log in")
            return
        }
        Logins.save(fingerprint, login)
        UserDefaults.standard.set(address, forKey: Self.lastHostKey)

        let session = SonyPTPSession(channels: SSHChannels())
        session.log = log
        do {
            show("Opening the camera")
            try session.open(clientName: "Rig")
            DispatchQueue.main.async {
                self.model = session.model
                self.connected = true
                self.needsLogin = false
                self.wantsConnection = true
            }
            show("Connected to \(session.model)")
            publish(session)
            var lastRefresh = Date()
            var wasRecording = session.isRecording
            while true {
                lock.lock()
                let actions = pending, done = stopping
                pending = []
                lock.unlock()
                for action in actions { try action(session) }
                if done { break }
                try session.pumpEvents()
                if Date().timeIntervalSince(lastRefresh) > 0.5 {
                    let changed = try session.refresh()
                    if !changed.isEmpty { publish(session) }
                    lastRefresh = Date()
                    if session.isRecording != wasRecording {
                        wasRecording = session.isRecording
                        let recording = wasRecording
                        DispatchQueue.main.async { self.onRecording?(recording) }
                    }
                }
                Thread.sleep(forTimeInterval: 0.1)
            }
            try? session.close()
            show("Disconnected")
        } catch let error as PTPError where error == .busy {
            show("Another remote has the camera (Monitor & Control?)")
        } catch {
            show("Lost the camera: \(error)")
        }
    }

    private var isStopping: Bool {
        lock.lock()
        defer { lock.unlock() }
        return stopping
    }

    private func publish(_ session: SonyPTPSession) {
        let snapshot = session.properties
        DispatchQueue.main.async { self.properties = snapshot }
    }

    #if DEBUG
    /// For screenshots (`--demo`): an a7 V at 24p in XAVC HS 4K.
    func demo() {
        model = "ILCE-7M5"
        connected = true
        state = "Connected to ILCE-7M5"
        properties = [
            SonyCode.frameRate: SonyProperty(code: SonyCode.frameRate, value: 7, choices: [3, 4, 5, 6, 7]),
            SonyCode.movieFormat: SonyProperty(code: SonyCode.movieFormat, value: 0xB),
            SonyCode.batteryPercent: SonyProperty(code: SonyCode.batteryPercent, value: 82),
            SonyCode.cardTime: SonyProperty(code: SonyCode.cardTime, value: 5_400),
        ]
    }
    #endif

    private static let lastHostKey = "rig.sony.lastHost"

    private func find(_ host: String) -> String? {
        if !host.isEmpty { return cam_ssh_open(host, 2000) != 0 ? host : nil }
        if let last = UserDefaults.standard.string(forKey: Self.lastHostKey), cam_is_sony(last) != 0 {
            log("Trying \(last), where the camera was last time")
            return last
        }
        var out = [CChar](repeating: 0, count: 256)
        let count = cam_discover(&out, 256)
        let found = String(cString: out).split(separator: ",").map(String.init)
        let swept = String(cString: cam_swept())
        log("Swept \(swept.isEmpty ? "no networks (is Wi-Fi on?)" : swept): \(count == 0 ? "no Sony" : found.joined(separator: ", "))")
        return found.first
    }
}

/// PTP/IP channels over the SSH session in CamSSH.c.
final class SSHChannels: PTPIPChannels {
    func read(_ channel: Int, count: Int, timeoutMs: Int) throws -> [UInt8] {
        var buffer = [UInt8](repeating: 0, count: count)
        guard count == 0 || cam_ssh_read(Int32(channel), &buffer, Int32(count), Int32(timeoutMs)) == Int32(count) else {
            throw PTPError("the camera stopped answering")
        }
        return buffer
    }

    func readAvailable(_ channel: Int) throws -> [UInt8] {
        var buffer = [UInt8](repeating: 0, count: 4096)
        let n = cam_ssh_read_some(Int32(channel), &buffer, 4096)
        if n < 0 { throw PTPError("channel \(channel) closed") }
        return Array(buffer.prefix(Int(n)))
    }

    func write(_ channel: Int, _ bytes: [UInt8]) throws {
        guard cam_ssh_write(Int32(channel), bytes, Int32(bytes.count)) == Int32(bytes.count) else {
            throw PTPError("the camera stopped answering")
        }
    }
}

struct Login: Codable {
    let user: String
    let password: String
}

/// Saved camera logins in the Keychain, keyed by the camera's SSH key fingerprint, so a password
/// only ever goes to the camera it was saved for.
enum Logins {
    private static let service = "rig.sony.login"

    static func load(_ fingerprint: String) -> Login? {
        let query: [String: Any] = [kSecClass as String: kSecClassGenericPassword, kSecAttrService as String: service,
                                    kSecAttrAccount as String: fingerprint, kSecReturnData as String: true]
        var result: AnyObject?
        guard SecItemCopyMatching(query as CFDictionary, &result) == errSecSuccess, let data = result as? Data else { return nil }
        return try? JSONDecoder().decode(Login.self, from: data)
    }

    static func save(_ fingerprint: String, _ login: Login) {
        guard let data = try? JSONEncoder().encode(login) else { return }
        let match: [String: Any] = [kSecClass as String: kSecClassGenericPassword, kSecAttrService as String: service,
                                    kSecAttrAccount as String: fingerprint]
        SecItemDelete(match as CFDictionary)
        var add = match
        add[kSecValueData as String] = data
        add[kSecAttrAccessible as String] = kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly
        SecItemAdd(add as CFDictionary, nil)
    }
}
