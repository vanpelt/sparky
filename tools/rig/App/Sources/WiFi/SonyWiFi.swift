import Foundation
import ImageCaptureCore
import RigKit
import Security
import UIKit

/// The Sony over Wi-Fi: SSH to the camera, then PTP/IP through two forwarded channels, as
/// RemoteCam does (RemingtonWilcox/RemoteCam, MIT). Blocking work runs on its own thread; the
/// published state is updated on the main queue.
///
/// The camera takes one Wi-Fi remote at a time, so disconnect before opening Monitor & Control.
/// A Sony plugged in over USB-C (USB mode PC Remote) goes over USB instead (`SonyUSB.swift`):
/// same commands, no SSH or network, and a faster picture.
final class SonyWiFi: ObservableObject {
    @Published private(set) var state = "Not connected"
    @Published private(set) var model = ""
    @Published private(set) var properties: [UInt16: SonyProperty] = [:]
    @Published private(set) var connected = false
    /// Where the camera is while connected.
    @Published private(set) var address: String?
    @Published var needsLogin = false
    /// Searching the network for the camera, which can go on for a while (see `keepLooking`).
    @Published private(set) var searching = false
    /// The last search came up empty: the settings screen shows what to check.
    @Published private(set) var notFound = false
    /// Connected over USB rather than Wi-Fi.
    @Published private(set) var overUSB = false

    /// Sonys plugged in over USB; `Rig` starts it and connects when one appears.
    let usb = USBCameras()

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

    /// The camera's picture, while something on screen wants it.
    let feed = LiveFeed()

    private let lock = NSLock()
    private var pending: [(SonyPTPSession) throws -> Void] = []
    private var stopping = false
    private var running = false
    /// Something on screen is showing the picture (`watch`). Off, the camera thread only polls settings.
    private var watching = 0
    /// A touch-focus is on its way or settling; taps in the meantime are dropped.
    private var focusBusy = false

    /// `host` empty means find the camera: the last address that worked, else a sweep of every
    /// network the phone is on (home Wi-Fi or its Personal Hotspot).
    func connect(host: String, user: String? = nil, password: String? = nil) {
        lock.lock()
        defer { lock.unlock() }
        guard !running else { return }
        running = true
        stopping = false
        if let camera = usb.camera {
            Thread.detachNewThread { [weak self] in self?.runUSB(camera) }
            return
        }
        let typed = user.flatMap { user in password.map { Login(user: user, password: $0) } }
        Thread.detachNewThread { [weak self] in self?.run(host: host, typed: typed) }
    }

    func disconnect() {
        wantsConnection = false
        lock.lock()
        stopping = true
        lock.unlock()
    }

    /// Ends a Wi-Fi session or search without forgetting to reconnect later, for a camera just
    /// plugged in over USB.
    func yieldToUSB() {
        log("Sony plugged in over USB: leaving Wi-Fi")
        lock.withLock { stopping = true }
    }

    func set(_ code: UInt16, _ value: Int64) {
        queue { try $0.set(code, value) }
    }

    func toggleRecord() {
        queue { [weak self] session in
            let down = try session.press(SonyCode.movieButton, down: true)
            let up = try session.press(SonyCode.movieButton, down: false)
            self?.log(String(format: "Sony (Wi-Fi) ← record press: down %04X, up %04X (2001 is OK)", down, up))
        }
    }

    /// Live view runs while at least one screen wants it: call with true on appear, false on
    /// disappear. Each frame is a round trip over SSH, so it stops when nothing shows it.
    func watch(_ on: Bool) {
        lock.lock()
        watching = max(0, watching + (on ? 1 : -1))
        let any = watching > 0
        lock.unlock()
        // A monitor shouldn't dim while you're framing.
        DispatchQueue.main.async { UIApplication.shared.isIdleTimerDisabled = any }
    }

    /// Touch autofocus at a point, 0…1 from the picture's top left. In manual focus the camera
    /// won't take a touch point, so this switches to AF-C for the tap and back to MF after (as
    /// RemoteCam does); in autofocus the point stays until `releaseFocus`.
    func focus(x: Double, y: Double) {
        lock.lock()
        let busy = focusBusy
        if !busy { focusBusy = true }
        lock.unlock()
        guard !busy else { return }
        queue { [weak self] session in
            guard let self else { return }
            let manual = session.value(SonyCode.focusMode) == SonyValues.manualFocus
            let photo = !SonyValues.isMovieMode(session.value(SonyCode.mode) ?? 0)
            if manual {
                try session.set(SonyCode.focusMode, SonyValues.continuousFocus)
                Thread.sleep(forTimeInterval: 0.35) // it needs a moment to take a touch after leaving MF
            }
            try session.touchFocus(x: x, y: y)
            if photo { try session.press(SonyCode.halfPress, down: true) }
            // Later, not asleep here, so the picture keeps moving while the lens focuses.
            DispatchQueue.main.asyncAfter(deadline: .now() + 1.3) {
                self.queue { session in
                    defer { self.lock.withLock { self.focusBusy = false } }
                    if photo { try session.press(SonyCode.halfPress, down: false) }
                    if manual {
                        try session.releaseTouch()
                        try session.set(SonyCode.focusMode, SonyValues.manualFocus)
                    }
                    try session.refresh()
                    self.log("Focus state after the touch: \(session.value(SonyCode.focusState).map { String($0) } ?? "?")")
                    self.publish(session)
                }
            }
        }
    }

    /// Drops the touch point: focus goes back to the camera's focus area.
    func releaseFocus() {
        queue { try $0.releaseTouch() }
    }

    /// Manual focus nearer (negative) or further (positive), ±7 at most.
    func focusStep(_ step: Int) {
        queue { try $0.focusStep(step) }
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
            DispatchQueue.main.async {
                self.connected = false
                self.address = nil
            }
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
        // Remembered before the login: a wrong password shouldn't lose where the camera is.
        UserDefaults.standard.set(address, forKey: Self.lastHostKey)
        cam_also_sweep(address)
        var found = [CChar](repeating: 0, count: 65)
        guard cam_ssh_hello(address, &found, 65) == 0 else {
            show("The camera wouldn't connect. Is Remote Shooting on?")
            return
        }
        let fingerprint = String(cString: found)
        guard let login = typed ?? Logins.load(fingerprint) else {
            show("New camera: enter its login, from MENU › Network › Network Option › Access Authen. Settings")
            DispatchQueue.main.async { self.needsLogin = true }
            return
        }
        switch cam_ssh_login(login.user, login.password) {
        case 0: break
        case CAM_BAD_LOGIN:
            show("The camera turned down that login: use the Access Authen. user and password, not the Wi-Fi Direct one")
            DispatchQueue.main.async { self.needsLogin = true }
            return
        default:
            show("The camera answered but wouldn't log in")
            return
        }
        Logins.save(fingerprint, login)
        UserDefaults.standard.set(address, forKey: Self.lastHostKey)

        serve(SonyPTPSession(channels: SSHChannels()), over: "Wi-Fi", address: address)
    }

    private func runUSB(_ camera: ICCameraDevice) {
        defer {
            lock.withLock { running = false }
            DispatchQueue.main.async {
                self.connected = false
                self.overUSB = false
            }
        }
        DispatchQueue.main.async {
            self.searching = false
            self.notFound = false
        }
        show("Found \(camera.name ?? "a camera") on USB")
        serve(SonyPTPSession(transport: USBTransport(camera: camera)), over: "USB", address: "USB-C")
    }

    /// Opens the session and runs it until `disconnect` or the link fails: actions from the UI,
    /// settings, the record state, and live view while something shows it.
    private func serve(_ session: SonyPTPSession, over link: String, address: String) {
        let usb = link == "USB"
        session.log = log
        do {
            show("Opening the camera")
            try session.open(clientName: "Rig")
            DispatchQueue.main.async {
                self.model = session.model
                self.address = address
                self.connected = true
                self.needsLogin = false
                self.overUSB = usb
                if !usb { self.wantsConnection = true }
            }
            show("Connected to \(session.model)\(usb ? " over USB" : "")")
            log(session.value(SonyCode.recording).map { String(format: "Sony (%@) recording property %04X = %lld", link, SonyCode.recording, $0) }
                ?? String(format: "Sony (%@) reports no recording property (%04X): Rig can't see it roll", link, SonyCode.recording))
            publish(session)
            var lastRefresh = Date()
            var wasRecording = session.isRecording
            var live = LiveStats()
            while true {
                // A plain thread has no autorelease pool: without one every frame stays in memory.
                let done: Bool = try autoreleasepool {
                    lock.lock()
                    let actions = pending, done = stopping, watched = watching > 0
                    pending = []
                    lock.unlock()
                    for action in actions { try action(session) }
                    if done { return true }
                    try session.pumpEvents()
                    // Settings every half second; every second while the picture is up, to leave it the link.
                    if Date().timeIntervalSince(lastRefresh) > (watched ? 1 : 0.5) {
                        let changed = try session.refresh()
                        if !changed.isEmpty { publish(session) }
                        // Settings Rig has no name for, as they change: looking for the one that
                        // holds the camera's own focus point (a touch on its screen moves it).
                        for code in changed where SonyCode.names[code] == nil && !Self.noisy.contains(code) {
                            log(String(format: "Sony property %04X → %llX", code, session.value(code) ?? -1))
                        }
                        // The Wi-Fi fallback for the record relay: show what the camera reports.
                        if changed.contains(SonyCode.recording) {
                            log(String(format: "Sony (Wi-Fi) recording property %04X = %lld", SonyCode.recording,
                                       session.value(SonyCode.recording) ?? -1))
                        }
                        lastRefresh = Date()
                        if session.isRecording != wasRecording {
                            wasRecording = session.isRecording
                            let recording = wasRecording
                            DispatchQueue.main.async { self.onRecording?(recording) }
                        }
                    }
                    if watched {
                        try liveFrame(session, &live, wait: usb ? 0.005 : 0.05)
                    } else {
                        live.reset(feed)
                        Thread.sleep(forTimeInterval: 0.1)
                    }
                    return false
                }
                if done { break }
            }
            try? session.close()
            show("Disconnected")
        } catch let error as PTPError where error == .busy {
            show("Another remote has the camera (Monitor & Control?)")
        } catch {
            show("Lost the camera: \(error)")
        }
        lock.withLock { focusBusy = false }
        DispatchQueue.main.async { self.feed.clear() }
    }

    /// Live view bookkeeping for one session.
    private struct LiveStats {
        var started = false
        var frames = 0
        var since = Date()
        var logged = false

        mutating func reset(_ feed: LiveFeed) {
            guard started else { return }
            started = false
            DispatchQueue.main.async { feed.clear() }
        }
    }

    /// One frame, if the screen has drawn the last one; a slow screen drops frames rather than
    /// building a queue.
    /// `wait`: how long to leave the camera when it has no new frame yet. Over USB a poll costs
    /// about a millisecond and the camera makes 30 frames a second; over SSH each poll is a round trip.
    private func liveFrame(_ session: SonyPTPSession, _ live: inout LiveStats, wait: TimeInterval) throws {
        if !live.started {
            try session.startLiveView()
            live.started = true
            live.frames = 0
            live.since = Date()
        }
        guard feed.takeSlot() else {
            Thread.sleep(forTimeInterval: 0.01)
            return
        }
        guard let jpeg = try session.liveViewFrame(), let image = UIImage(data: Data(jpeg))?.preparingForDisplay() else {
            feed.freeSlot()
            Thread.sleep(forTimeInterval: wait) // nothing ready yet
            return
        }
        live.frames += 1
        let seconds = Date().timeIntervalSince(live.since)
        if !live.logged, seconds > 5 {
            live.logged = true
            log(String(format: "Live view: %.0f × %.0f, %.1f frames a second, %d KB a frame", image.size.width,
                       image.size.height, Double(live.frames) / seconds, jpeg.count / 1024))
        }
        let data = Data(jpeg)
        DispatchQueue.main.async { self.feed.show(image, jpeg: data) }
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
            SonyCode.shutter: SonyProperty(code: SonyCode.shutter, kind: 6, value: 1 << 16 | 50,
                                           choices: [1 << 16 | 25, 1 << 16 | 50, 1 << 16 | 100]),
            SonyCode.aperture: SonyProperty(code: SonyCode.aperture, value: 400, choices: [280, 400, 560]),
            SonyCode.iso: SonyProperty(code: SonyCode.iso, kind: 6, value: 800, choices: [0xFF_FFFF, 400, 800, 1600]),
            SonyCode.exposure: SonyProperty(code: SonyCode.exposure, kind: 3, value: 0, choices: [-300, 0, 300]),
            SonyCode.whiteBalance: SonyProperty(code: SonyCode.whiteBalance, value: 0x8012, choices: [2, 4, 0x8012]),
            SonyCode.colorTemp: SonyProperty(code: SonyCode.colorTemp, value: 5600),
            SonyCode.focusMode: SonyProperty(code: SonyCode.focusMode, value: 0x8004, choices: [1, 2, 0x8004]),
        ]
        // A made-up picture: dusk over hills.
        let picture = UIGraphicsImageRenderer(size: CGSize(width: 1024, height: 576)).image { context in
            let c = context.cgContext
            let sky = CGGradient(colorsSpace: nil, colors: [UIColor(red: 0.16, green: 0.22, blue: 0.42, alpha: 1).cgColor,
                                                           UIColor(red: 0.98, green: 0.62, blue: 0.38, alpha: 1).cgColor] as CFArray,
                                 locations: [0, 1])!
            c.drawLinearGradient(sky, start: .zero, end: CGPoint(x: 0, y: 420), options: [.drawsAfterEndLocation])
            UIColor(red: 1, green: 0.86, blue: 0.6, alpha: 1).setFill()
            c.fillEllipse(in: CGRect(x: 600, y: 250, width: 120, height: 120))
            for (y, shade) in [(330.0, 0.28), (390.0, 0.17), (450.0, 0.09)] {
                UIColor(red: shade, green: shade * 0.8, blue: shade * 1.3, alpha: 1).setFill()
                let hill = UIBezierPath()
                hill.move(to: CGPoint(x: 0, y: 576))
                hill.addLine(to: CGPoint(x: 0, y: y + 30))
                hill.addCurve(to: CGPoint(x: 1024, y: y), controlPoint1: CGPoint(x: 300, y: y - 90),
                              controlPoint2: CGPoint(x: 700, y: y + 110))
                hill.addLine(to: CGPoint(x: 1024, y: 576))
                hill.fill()
            }
        }
        if !ProcessInfo.processInfo.arguments.contains("--demo-calm") { feed.demo(picture) }
    }
    #endif

    private static let lastHostKey = "rig.sony.lastHost"
    /// Unnamed properties that change all the time on their own, kept out of the log.
    private static let noisy: Set<UInt16> = [0xD004, 0xD00B, 0xD261, 0xD25D, 0xD1B5]

    private func find(_ host: String) -> String? {
        if !host.isEmpty { return cam_ssh_open(host, 2000) != 0 ? host : nil }
        // Where either camera was last seen, in case that's a network beside the phone's own.
        for key in [Self.lastHostKey, PocketWiFi.hostKey] {
            if let seen = UserDefaults.standard.string(forKey: key) { cam_also_sweep(seen) }
        }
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
