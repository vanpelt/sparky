import Foundation
import RigKit
import UIKit
import UserNotifications

/// The rig: both cameras' links, the record relay, the zoom rocker and the log.
/// Everything here runs on the main queue.
final class Rig: ObservableObject {
    @Published private(set) var bluetooth = "Starting"
    @Published private(set) var sonyReady = false
    @Published private(set) var sonyRecording: Bool?
    @Published private(set) var pocketStage = PocketLink.Stage.idle
    /// The Pocket has hung up this many times in a row right after connecting: another phone has it.
    @Published private(set) var pocketHangUps = 0
    /// The cameras picked over Bluetooth, which Rig reconnects to whenever they're on.
    @Published private(set) var paired: Set<BLEHub.Kind> = []
    @Published private(set) var pocket: OsmoStatus?
    @Published private(set) var pocketBattery: Int?
    @Published private(set) var pocketRecording: Bool?
    /// What the Pocket Wi-Fi setup is doing, while it runs.
    @Published private(set) var pocketWiFiNote: String?
    /// Why the last Pocket Wi-Fi setup didn't work, until the next one starts.
    @Published private(set) var pocketWiFiProblem: String?
    /// Bumped to abandon the setup under way (`cancelPocketWiFi`).
    private var pocketWiFiRun = 0
    /// The record-command probe's current step, while it runs.
    @Published var pocketProbe: String?
    @Published private(set) var found: [BLEHub.Found] = []
    @Published private(set) var alert: String?
    @Published private(set) var lines: [String] = []
    /// When the take started: the first camera to roll, until both have stopped.
    @Published private(set) var rollStarted: Date?
    /// Settings that should match but don't (`RigSync.drift`), by id; drives the haptic and banner.
    @Published private(set) var driftIDs: [String] = []
    @Published var relayOn = true {
        didSet { relay.enabled = relayOn }
    }

    let hub = BLEHub()
    let wifi = SonyWiFi()
    /// The Pocket over Wi-Fi (station mode): where Start/Stop and the relay go when it's up.
    let pocketWiFi = PocketWiFi()
    /// The Pocket's live view, while a screen shows it.
    let pocketPicture = PocketPicture()
    /// The network the phone is on: the Pocket goes to the same one.
    let phoneNetwork = PhoneNetwork()
    private var relay = RecordRelay()
    private var rocker = ZoomRocker()
    private var timer: Timer?
    private var pocketTest = false
    private var pocketProbeOnLaunch = false
    private var pocketScanOnLaunch = false
    private var lastPocketWiFiTry = Date()
    /// Sending the Pocket to the network was asked for (see `connectPocketWiFi`).
    private var joinWanted = false
    private var lastSonyWiFiTry = Date()

    init() {
        hub.log = { [weak self] in self?.log($0) }
        hub.sony.log = hub.log
        hub.pocket.log = hub.log
        wifi.log = { [weak self] text in DispatchQueue.main.async { self?.log(text) } }

        hub.onPower = { [weak self] state in
            guard let self else { return }
            if state != self.bluetooth { self.log(state) }
            self.bluetooth = state
        }
        paired = Set([BLEHub.Kind.sony, .pocket].filter(hub.hasSaved))
        hub.pocket.onHangUp = { [weak self] in
            guard let self else { return }
            self.pocketHangUps += 1
            if self.pocketHangUps == 2 { self.log("Pocket keeps hanging up right after connecting: another phone (Rig or DJI Mimo) may have it") }
        }
        hub.onFound = { [weak self] found in
            guard let self else { return }
            self.found.removeAll { $0.id == found.id }
            self.found.append(found)
        }
        hub.sony.onReady = { [weak self] in
            guard let self else { return }
            self.sonyReady = $0
            if $0 { self.reconnectSonyWiFi() }
        }
        hub.sony.onEvent = { [weak self] event in
            guard let self else { return }
            if case let .recording(on) = event { self.sony(recording: on) }
        }
        hub.pocket.onStage = { [weak self] stage in
            guard let self else { return }
            self.pocketStage = stage
            if stage != .idle, stage != .discovering { self.pocketHangUps = 0 }
            // Bluetooth can't make the Pocket record, so once it's paired, get it on Wi-Fi.
            if stage == .connectedDUML, !self.pocketWiFi.isConnected {
                if !self.pocketWiFi.ssid.isEmpty { self.connectPocketWiFi() }
            }
        }
        pocketWiFi.log = { [weak self] in self?.log($0) }
        pocketPicture.log = { [weak self] in self?.log($0) }
        let picture = pocketPicture
        pocketWiFi.onVideo = { picture.ingest($0) }
        pocketWiFi.onVideoStart = { picture.reset() }
        pocketWiFi.onStatus = { [weak self] status in
            guard let self else { return }
            self.pocket = status
            if let battery = status.battery { self.pocketBattery = battery }
            if self.pocketRecording != status.isRecording { self.log("Pocket (Wi-Fi) \(status.isRecording ? "is recording" : "stopped recording")") }
            self.pocketRecording = status.isRecording
            self.updateRoll()
            self.perform(self.relay.pocket(recording: status.isRecording, at: Date()))
        }
        hub.pocket.onBattery = { [weak self] in self?.pocketBattery = $0 }
        hub.pocket.onRecordAnswer = { [weak self] recording in
            guard let self else { return }
            self.pocketRecording = recording
            self.updateRoll()
            self.perform(self.relay.pocket(recording: recording, at: Date()))
        }
        hub.pocket.onStatus = { [weak self] status in
            guard let self else { return }
            self.pocket = status
            if let battery = status.battery { self.pocketBattery = battery }
            self.pocketRecording = status.isRecording
            self.updateRoll()
            self.perform(self.relay.pocket(recording: status.isRecording, at: Date()))
        }
        // While the Wi-Fi link is up its record state counts too: the fallback if Spike S2 fails.
        wifi.onRecording = { [weak self] in self?.sony(recording: $0) }
        // A Sony plugged in over USB-C takes over from Wi-Fi: drop a Wi-Fi session or search,
        // and `keepWiFiUp` connects over USB once that has wound down.
        wifi.usb.log = { [weak self] text in DispatchQueue.main.async { self?.log(text) } }
        wifi.usb.onChange = { [weak self] plugged in
            guard let self, plugged else { return }
            if self.wifi.busy, !self.wifi.overUSB { self.wifi.yieldToUSB() } else { self.connectSonyUSB() }
        }
        if !Self.isDemo { wifi.usb.start() }

        timer = Timer.scheduledTimer(withTimeInterval: 1, repeats: true) { [weak self] _ in
            guard let self else { return }
            let now = Date()
            self.perform(self.relay.tick(at: now))
            // On Wi-Fi the Pocket goes quiet on Bluetooth and calls itself busy: not a dead link.
            self.hub.pocket.heldElsewhere = self.pocketWiFi.isConnected
            self.hub.pocket.tick(at: now)
            if UIApplication.shared.applicationState == .active { self.hub.watchdog(at: now) }
            self.keepWiFiUp(at: now)
            self.watchPocketPicture()
            self.watchDrift()
            if self.pocketProbeOnLaunch, self.pocketConnected {
                self.pocketProbeOnLaunch = false
                self.runPocketProbe()
            }
            self.runCommandFile()
            if self.pocketScanOnLaunch, self.pocketConnected {
                self.pocketScanOnLaunch = false
                self.runPocketKeyScan()
            }
            if self.pocketTest, self.pocketConnected {
                self.pocketTest = false
                self.log("Pocket test: start, then stop in 3 s")
                self.hub.pocket.record(start: true)
                DispatchQueue.main.asyncAfter(deadline: .now() + 3) { self.hub.pocket.record(start: false) }
            }
        }
        if !Self.isDemo {
            UNUserNotificationCenter.current().requestAuthorization(options: [.alert, .sound]) { _, _ in }
        }
        // The Pocket stays on the network between launches: look for it without waiting for Bluetooth.
        // It goes back to the last network it came up on, whatever the phone is on.
        if let good = pocketWiFi.goodNetwork, pocketWiFi.ssid != good { pocketWiFi.ssid = good }
        if !Self.isDemo {
            DispatchQueue.main.asyncAfter(deadline: .now() + 1) { [weak self] in
                guard let self, !self.pocketWiFi.ssid.isEmpty else { return }
                self.connectPocketWiFi()
            }
        }
        // Back on the Sony's Wi-Fi if it was on it last time (the settings, for the sync check).
        if wifi.wantsConnection {
            DispatchQueue.main.asyncAfter(deadline: .now() + 1.5) { [weak self] in self?.reconnectSonyWiFi() }
        }
        // For testing from the Mac: `devicectl device process launch … --find-sony` runs the Wi-Fi
        // search without anyone tapping Connect; the result lands in the log.
        if ProcessInfo.processInfo.arguments.contains("--find-sony") { wifi.connect(host: "") }
        // `--pocket-test`: once the Pocket connects, record for 3 s, then stop.
        pocketTest = ProcessInfo.processInfo.arguments.contains("--pocket-test")
        // `--pocket-probe`: once the Pocket connects, run the record-command probe.
        pocketProbeOnLaunch = ProcessInfo.processInfo.arguments.contains("--pocket-probe")
        // `--pocket-scan`: once the Pocket connects, read all its 0x8E keys into the log.
        pocketScanOnLaunch = ProcessInfo.processInfo.arguments.contains("--pocket-scan")
        #if DEBUG
        if Self.isDemo { demo() }
        #endif
        let arguments = ProcessInfo.processInfo.arguments.dropFirst().filter { $0.hasPrefix("--") }
        if !arguments.isEmpty { log("Launched with \(arguments.joined(separator: " "))") }
    }

    /// Documents/rig-command, dropped there from the Mac by `rig-command.sh`: one command per file,
    /// run within a second, then the file is deleted. (Launch arguments through devicectl proved
    /// unreliable.)
    static let commandURL = logURL.deletingLastPathComponent().appendingPathComponent("rig-command")

    private func runCommandFile() {
        guard let text = try? String(contentsOf: Self.commandURL, encoding: .utf8) else { return }
        try? FileManager.default.removeItem(at: Self.commandURL)
        let words = text.split(whereSeparator: \.isWhitespace).map(String.init)
        guard let verb = words.first else { return }
        log("Command from the Mac: \(words.joined(separator: " "))")
        switch verb {
        case "scan": runPocketKeyScan()
        case "probe": runPocketProbe(from: words.count > 1 ? Int(words[1]) ?? 1 : 1)
        case "test": pocketTest = true
        case "find-sony": wifi.connect(host: "")
        case "record" where words.count > 1:
            let target = words.count > 2 ? UInt16(words[2], radix: 16) ?? DUML.cameraTarget : DUML.cameraTarget
            hub.pocket.record(start: words[1] == "start", target: target)
        case "wifi": connectPocketWiFi()
        case "wifi-record" where words.count > 1: pocketRecord(words[1] == "start")
        case "keepalive": hub.pocket.mimoKeepAlive = words.count < 2 || words[1] != "off"
        // Live view and focus, for testing from the Mac with the phone on the desk.
        case "live": wifi.watch(words.count < 2 || words[1] != "off")
        case "snap": snapLiveView()
        case "focus" where words.count > 2:
            wifi.focus(x: Double(words[1]) ?? 0.5, y: Double(words[2]) ?? 0.5)
        case "unfocus": wifi.releaseFocus()
        case "focus-step" where words.count > 1: wifi.focusStep(Int(words[1]) ?? 0)
        case "set" where words.count > 2:
            if let code = UInt16(words[1], radix: 16), let value = Int64(words[2], radix: 16) { wifi.set(code, value) }
        case "props":
            for (code, property) in wifi.properties.sorted(by: { $0.key < $1.key }) {
                log(String(format: "%04X kind %X value %llX (%@) choices %@", code, property.kind, property.value,
                           SonyValues.describe(code, property.value),
                           property.choices.map { String(format: "%llX", $0) }.joined(separator: " ")))
            }
        default: log("Unknown command \(verb)")
        }
    }

    /// Saves the last live view frame to Documents/liveview.jpg, for `rig-command.sh snap`.
    private func snapLiveView() {
        guard let jpeg = wifi.feed.jpeg else { return log("Snap: no live view frame") }
        let url = Self.logURL.deletingLastPathComponent().appendingPathComponent("liveview.jpg")
        try? jpeg.write(to: url)
        log("Snap: saved \(jpeg.count / 1024) KB to liveview.jpg")
    }

    /// Over Bluetooth (pairing, battery, station-mode setup).
    var pocketConnected: Bool { pocketStage == .connected || pocketStage == .connectedDUML }

    var issues: [RigCheck.Issue] {
        RigCheck.issues(pocket: pocket)
    }

    /// The two cameras' settings side by side.
    var sync: [RigSync.Row] {
        RigSync.rows(sony: wifi.properties, pocket: pocket)
    }

    /// Either camera rolling.
    var rolling: Bool { sonyRecording == true || pocketRecording == true }

    /// Applies a sync fix: moves the Sony to the Pocket's setting.
    func apply(_ fix: RigSync.Fix) {
        log("Sync: set the Sony's \(SonyCode.names[fix.code] ?? String(format: "%04X", fix.code)) to \(fix.label)")
        wifi.set(fix.code, fix.value)
    }

    /// The one record button: starts (or stops) both cameras itself, rather than leaving the
    /// Pocket to the relay, so one camera that doesn't hear the other still rolls. The Sony goes
    /// over Bluetooth when it's paired, else over Wi-Fi.
    func roll() {
        let start = !rolling
        log("Record button: \(start ? "start" : "stop") both cameras")
        if (sonyRecording ?? false) != start {
            if sonyReady {
                pressSonyRecord()
            } else if wifi.connected {
                wifi.toggleRecord()
            }
        }
        if pocketWiFi.isConnected || pocketConnected, (pocketRecording ?? false) != start {
            pocketRecord(start)
        }
    }

    var canRoll: Bool { sonyReady || wifi.connected || pocketWiFi.isConnected }

    // MARK: Actions

    func scan() {
        found = []
        hub.scan()
    }

    func use(_ found: BLEHub.Found) {
        hub.use(found.id, as: found.kind)
        paired.insert(found.kind)
        if found.kind == .pocket { pocketHangUps = 0 }
    }

    /// Stops using this camera over Bluetooth, so another can be picked.
    func forget(_ kind: BLEHub.Kind) {
        log("Forgot the \(kind == .sony ? "Sony" : "Pocket") over Bluetooth")
        hub.forget(kind)
        paired.remove(kind)
        if kind == .pocket { pocketHangUps = 0 }
        found = []
    }

    func pressSonyRecord() {
        hub.sony.pressRecord()
    }

    /// Over Wi-Fi when the Pocket is on the network; Bluetooth only acknowledges Do Record.
    func pocketRecord(_ start: Bool) {
        guard pocketWiFi.host != nil else {
            log("Pocket isn't on Wi-Fi; sending Do Record over Bluetooth, which the Pocket 4 acknowledges but ignores")
            hub.pocket.record(start: start)
            return
        }
        pocketWiFi.record(start: start) { [weak self] code in
            guard let self else { return }
            let answer = code.map { $0 == 0 ? "OK" : String(format: "error %02X", $0) } ?? "no answer"
            self.log("Pocket (Wi-Fi) \(start ? "start" : "stop"): \(answer)")
            if code == nil { self.alert = "The Pocket didn't answer over Wi-Fi" }
        }
    }

    /// Finds the Pocket on the network; if it isn't there, asks it over Bluetooth to join the
    /// network set in Pocket Wi-Fi settings, then looks again for about a minute.
    ///
    /// `join: false` only looks (the quiet retries). A join asked for while a look is under way
    /// still happens when that look comes up empty.
    func connectPocketWiFi(join: Bool = true) {
        if join { joinWanted = true }
        guard pocketWiFiNote == nil, !pocketWiFi.isConnected else { return }
        lastPocketWiFiTry = Date()
        let run = pocketWiFiRun
        pocketWiFiNote = "Looking for the Pocket on the network…"
        pocketWiFi.find(exclude: sonyHost) { [weak self] found in
            guard let self, run == self.pocketWiFiRun else { return }
            self.pocketWiFiNote = nil
            if found {
                self.joinWanted = false
                return
            }
            let ssid = self.pocketWiFi.ssid
            guard !ssid.isEmpty else {
                self.log("Pocket Wi-Fi: not on the network, and no network set to send it to")
                return
            }
            guard self.joinWanted else { return }
            self.joinWanted = false
            guard self.pocketStage == .connectedDUML else {
                self.log("Pocket Wi-Fi: not on the network; connect it over Bluetooth so Rig can send it there")
                return
            }
            self.joinPocket(ssid)
        }
    }

    /// Sends the Pocket to `ssid` over Bluetooth and looks for it there. If it never shows up,
    /// that network is marked as one it can't use, and the Pocket goes back to the last one that
    /// worked.
    private func joinPocket(_ ssid: String, fallingBack: Bool = false) {
        let run = pocketWiFiRun
        log("Pocket Wi-Fi: asking the Pocket to join \(ssid) (station mode)")
        pocketWiFiNote = "Sending the Pocket to \(ssid). This takes about 20 s…"
        hub.pocket.joinWiFi(ssid: ssid, password: pocketWiFi.password(for: ssid)) { [weak self] problem in
            guard let self, run == self.pocketWiFiRun else { return }
            if let problem {
                self.pocketWiFiNote = nil
                self.log("Pocket Wi-Fi: \(problem)")
                self.pocketWiFiProblem = problem.prefix(1).uppercased() + problem.dropFirst() + "."
                return
            }
            self.pocketWiFiNote = "The Pocket took \(ssid). Looking for it there…"
            self.pocketWiFi.find(exclude: self.sonyHost, attempts: 10, interval: 4) { found in
                guard run == self.pocketWiFiRun else { return }
                self.pocketWiFiNote = nil
                if found {
                    self.pocketWiFi.goodNetwork = ssid
                    self.pocketWiFi.workedNetworks.insert(ssid)
                    self.pocketWiFi.failedNetworks.remove(ssid)
                    self.pocketWiFiProblem = nil
                    return
                }
                self.log("Pocket Wi-Fi: the Pocket took \(ssid) but never showed up on it")
                self.pocketWiFi.failedNetworks.insert(ssid)
                var problem = "The Pocket took \(ssid) but never showed up on it. Pockets can't join WPA3-only networks, and may not like some network names."
                if !fallingBack, let good = self.pocketWiFi.goodNetwork, good != ssid, self.pocketWiFi.hasPassword(for: good),
                   self.pocketStage == .connectedDUML {
                    problem += " Sending it back to \(good)."
                    self.pocketWiFi.ssid = good
                    self.joinPocket(good, fallingBack: true)
                } else {
                    problem += " Try another network."
                    // Next time it goes back to the last one that worked, not this one.
                    if let good = self.pocketWiFi.goodNetwork, good != ssid { self.pocketWiFi.ssid = good }
                }
                self.pocketWiFiProblem = problem
            }
        }
    }

    private var sonyHost: String? { UserDefaults.standard.string(forKey: "rig.sony.lastHost") }

    /// Stops whatever the Pocket Wi-Fi setup is doing: a later step of it does nothing.
    func cancelPocketWiFi() {
        pocketWiFiRun += 1
        hub.pocket.cancelJoin()
        pocketWiFi.cancelSearch()
        pocketWiFiNote = nil
        joinWanted = false
        lastPocketWiFiTry = Date()
    }

    /// Forgets a network: its password, and that it worked or didn't.
    func forgetPocketNetwork(_ network: String) {
        pocketWiFi.forget(network)
        log("Pocket Wi-Fi: forgot \(network)")
    }

    /// Chosen by hand: whatever was under way stops, the network (and password, if given) is
    /// saved, and the Pocket goes there now if it's on Bluetooth, else as soon as it is.
    func sendPocket(to network: String, password: String?) {
        cancelPocketWiFi()
        pocketWiFi.ssid = network
        if let password { pocketWiFi.password = password }
        pocketWiFi.failedNetworks.remove(network)
        pocketWiFiProblem = nil
        log("Pocket Wi-Fi: network set to \(network)")
        guard pocketStage == .connectedDUML else {
            pocketWiFiNote = nil
            log("Pocket Wi-Fi: sending it to \(network) when it connects over Bluetooth")
            return
        }
        // On another network now: a new join moves it. Its Wi-Fi session goes with it.
        if pocketWiFi.isConnected { pocketWiFi.disconnect() }
        joinPocket(network)
    }

    // MARK: The Pocket's picture

    private var pictureFrames = 0
    private var pictureStalled = 0
    private var keyframeAsked = false
    private var pictureRestarts = 0
    /// The picture is being restored: the monitor says so.
    @Published private(set) var pocketPictureLost = false

    /// Once a second. Video arriving with nothing decoding means a lost packet broke the
    /// stream, and the Pocket sends a keyframe only when a session starts (Nod's experience):
    /// ask for one, then start a new session after a growing silence.
    private func watchPocketPicture() {
        let frames = pocketPicture.decodedFrames
        let decoded = frames - pictureFrames
        pictureFrames = frames
        let bytes = pocketWiFi.takeVideoBytes()
        guard pocketWiFi.isWatchingVideo, pocketWiFi.isConnected else {
            pictureStalled = 0
            return
        }
        if decoded > 0 {
            pictureStalled = 0
            keyframeAsked = false
            pictureRestarts = 0
            if pocketPictureLost { pocketPictureLost = false }
            return
        }
        guard bytes > 2000 else { return }
        pictureStalled += 1
        // Right after a session starts the first keyframe can take a few seconds.
        guard pictureStalled >= (pocketPicture.size == nil ? 12 : 4) else { return }
        pictureStalled = 0
        pocketPictureLost = true
        guard pocketRecording != true else {
            log("Pocket picture: lost while recording; leaving the session alone until the take ends")
            return
        }
        if !keyframeAsked {
            keyframeAsked = true
            pocketWiFi.requestKeyframe()
            return
        }
        let silences: [TimeInterval] = [3, 8, 12] // much longer and the Pocket switches its Wi-Fi off (Nod)
        guard pictureRestarts < silences.count else {
            if pictureRestarts == silences.count {
                pictureRestarts += 1
                log("Pocket picture: gave up restoring it; switch to the a7 V and back to try again")
            }
            return
        }
        pocketWiFi.restartForPicture(silence: silences[pictureRestarts])
        pictureRestarts += 1
    }

    /// Switching to the Pocket's picture by hand starts the restoring over.
    func resetPocketPictureWatch() {
        pictureStalled = 0
        keyframeAsked = false
        pictureRestarts = 0
        pocketPictureLost = false
    }

    // MARK: Keeping the links up

    /// Wi-Fi sessions drop when a camera sleeps or powers off. Look again quietly, so they come
    /// back without a tap: the Pocket every 10 s while it's on Bluetooth (30 s if not), the
    /// Sony every 30 s while it was wanted and isn't held by another remote.
    private func keepWiFiUp(at now: Date) {
        if !pocketWiFi.isConnected, pocketWiFiNote == nil, !pocketWiFi.ssid.isEmpty,
           pocketWiFi.stage != .finding, pocketWiFi.stage != .connecting,
           now.timeIntervalSince(lastPocketWiFiTry) > (pocketConnected ? 10 : 30) {
            connectPocketWiFi(join: false)
        }
        if wifi.usb.camera != nil {
            if now.timeIntervalSince(lastSonyWiFiTry) > 5 { connectSonyUSB() }
        } else if wifi.wantsConnection, !wifi.connected, !wifi.busy, now.timeIntervalSince(lastSonyWiFiTry) > 30 {
            reconnectSonyWiFi()
        }
    }

    /// Connect asked for by hand: where the camera was last time, else a sweep.
    func connectSonyWiFi() {
        lastSonyWiFiTry = Date()
        wifi.connect(host: UserDefaults.standard.string(forKey: "rig.sony.host") ?? "")
    }

    /// The Sony on USB-C, if it's plugged in and nothing else is connecting.
    private func connectSonyUSB() {
        guard wifi.usb.camera != nil, !wifi.busy else { return }
        lastSonyWiFiTry = Date()
        wifi.connect(host: "")
    }

    private func reconnectSonyWiFi() {
        guard wifi.wantsConnection, !wifi.connected, !wifi.busy else { return }
        lastSonyWiFiTry = Date()
        wifi.connect(host: UserDefaults.standard.string(forKey: "rig.sony.host") ?? "")
    }

    // MARK: Sync

    private func watchDrift() {
        let ids = RigSync.drift(sync).map(\.id)
        guard ids != driftIDs else { return }
        let fresh = ids.filter { !driftIDs.contains($0) }
        driftIDs = ids
        if !fresh.isEmpty, let row = sync.first(where: { $0.id == fresh[0] }) {
            let text = "\(row.title) differs: a7 V \(row.sony ?? "?"), Pocket \(row.pocket ?? "?")"
            log("Sync: \(text)")
            notify(text)
        }
    }

    private func updateRoll() {
        if rolling {
            if rollStarted == nil { rollStarted = Date() }
        } else {
            rollStarted = nil
        }
    }

    func zoom(_ position: Double) {
        rocker.move(to: position).forEach(hub.sony.send)
    }

    func zoomRelease() {
        rocker.release().forEach(hub.sony.send)
    }

    // MARK: Relay

    private func sony(recording: Bool) {
        sonyRecording = recording
        updateRoll()
        perform(relay.sony(recording: recording, at: Date()))
    }

    private func perform(_ actions: [RecordRelay.Action]) {
        for action in actions {
            switch action {
            case .startPocket:
                log("Relay: start the Pocket")
                pocketRecord(true)
            case .stopPocket:
                log("Relay: stop the Pocket")
                pocketRecord(false)
            case let .alert(text):
                alert = text
                log("Alert: \(text)")
                notify(text)
            case .clearAlert:
                alert = nil
            }
        }
    }

    func dismissAlert() {
        alert = nil
    }

    /// Launched with `--demo…` for screenshots: no hardware, no notifications.
    private static let isDemo = ProcessInfo.processInfo.arguments.contains { $0.hasPrefix("--demo") }

    #if DEBUG
    /// Fills in a rig for screenshots: `--demo` rolling with the Pocket at 30p and the a7 V at 24p,
    /// `--demo-calm` standing by and matched, `--demo-waking` the Pocket just powered on.
    private func demo() {
        let arguments = ProcessInfo.processInfo.arguments
        let calm = arguments.contains("--demo-calm")
        let waking = arguments.contains("--demo-waking")
        bluetooth = "Bluetooth on"
        sonyReady = true
        wifi.demo()
        pocketBattery = 64
        if waking {
            pocketStage = .waking
            sonyRecording = false
            return
        }
        pocketStage = .connectedDUML
        pocketWiFi.demo()
        pocket = OsmoStatus(mode: 0x01, status: calm ? 0x01 : 0x03, resolution: 16, fpsIndex: calm ? 1 : 3,
                            recordSeconds: calm ? 0 : 754, remainingSeconds: 3_480, battery: 64)
        sonyRecording = !calm
        pocketRecording = !calm
        rollStarted = calm ? nil : Date().addingTimeInterval(-754)
    }
    #endif

    /// Shows as a banner while you're in Monitor & Control.
    private func notify(_ text: String) {
        guard !Self.isDemo else { return }
        let content = UNMutableNotificationContent()
        content.title = "Rig"
        content.body = text
        content.sound = .default
        UNUserNotificationCenter.current().add(UNNotificationRequest(identifier: "rig.alert", content: content, trigger: nil))
    }

    func log(_ text: String) {
        let line = "\(Self.clock.string(from: Date())) \(text)"
        lines.append(line)
        if lines.count > 1000 { lines.removeFirst(lines.count - 1000) }
        Self.logFile?.write(Data((line + "\n").utf8))
    }

    /// Documents/rig.log keeps every session's log, including ones iOS ran in the background.
    /// It shows in the Files app under Rig, and `xcrun devicectl device copy from` can pull it.
    static let logURL = FileManager.default.urls(for: .documentDirectory, in: .userDomainMask)[0].appendingPathComponent("rig.log")

    private static let logFile: FileHandle? = {
        let url = logURL
        if let size = try? FileManager.default.attributesOfItem(atPath: url.path)[.size] as? Int, size > 5_000_000 {
            try? FileManager.default.removeItem(at: url)
        }
        if !FileManager.default.fileExists(atPath: url.path) { FileManager.default.createFile(atPath: url.path, contents: nil) }
        let handle = try? FileHandle(forWritingTo: url)
        _ = try? handle?.seekToEnd()
        handle?.write(Data("\n=== Rig started \(Date()) ===\n".utf8))
        return handle
    }()

    private static let clock: DateFormatter = {
        let formatter = DateFormatter()
        formatter.dateFormat = "HH:mm:ss.SSS"
        return formatter
    }()
}
