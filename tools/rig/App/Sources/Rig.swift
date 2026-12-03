import Foundation
import RigKit
import UserNotifications

/// The rig: both cameras' links, the record relay, the zoom rocker and the log.
/// Everything here runs on the main queue.
final class Rig: ObservableObject {
    @Published private(set) var bluetooth = "Starting"
    @Published private(set) var sonyReady = false
    @Published private(set) var sonyRecording: Bool?
    @Published private(set) var pocketStage = PocketLink.Stage.idle
    @Published private(set) var pocket: OsmoStatus?
    @Published private(set) var pocketBattery: Int?
    @Published private(set) var pocketRecording: Bool?
    /// What the Pocket Wi-Fi setup is doing, while it runs.
    @Published private(set) var pocketWiFiNote: String?
    /// The record-command probe's current step, while it runs.
    @Published var pocketProbe: String?
    @Published private(set) var found: [BLEHub.Found] = []
    @Published private(set) var alert: String?
    @Published private(set) var lines: [String] = []
    @Published var relayOn = true {
        didSet { relay.enabled = relayOn }
    }

    let hub = BLEHub()
    let wifi = SonyWiFi()
    /// The Pocket over Wi-Fi (station mode): where Start/Stop and the relay go when it's up.
    let pocketWiFi = PocketWiFi()
    private var relay = RecordRelay()
    private var rocker = ZoomRocker()
    private var timer: Timer?
    private var pocketTest = false
    private var pocketProbeOnLaunch = false
    private var pocketScanOnLaunch = false

    init() {
        hub.log = { [weak self] in self?.log($0) }
        hub.sony.log = hub.log
        hub.pocket.log = hub.log
        wifi.log = { [weak self] text in DispatchQueue.main.async { self?.log(text) } }

        hub.onPower = { [weak self] in self?.bluetooth = $0 }
        hub.onFound = { [weak self] found in
            guard let self else { return }
            self.found.removeAll { $0.id == found.id }
            self.found.append(found)
        }
        hub.sony.onReady = { [weak self] in self?.sonyReady = $0 }
        hub.sony.onEvent = { [weak self] event in
            guard let self else { return }
            if case let .recording(on) = event { self.sony(recording: on) }
        }
        hub.pocket.onStage = { [weak self] stage in
            guard let self else { return }
            self.pocketStage = stage
            // Bluetooth can't make the Pocket record, so once it's paired, get it on Wi-Fi.
            if stage == .connectedDUML, !self.pocketWiFi.ssid.isEmpty, !self.pocketWiFi.isConnected {
                self.connectPocketWiFi()
            }
        }
        pocketWiFi.log = { [weak self] in self?.log($0) }
        pocketWiFi.onStatus = { [weak self] status in
            guard let self else { return }
            self.pocket = status
            if let battery = status.battery { self.pocketBattery = battery }
            if self.pocketRecording != status.isRecording { self.log("Pocket (Wi-Fi) \(status.isRecording ? "is recording" : "stopped recording")") }
            self.pocketRecording = status.isRecording
            self.perform(self.relay.pocket(recording: status.isRecording, at: Date()))
        }
        hub.pocket.onBattery = { [weak self] in self?.pocketBattery = $0 }
        hub.pocket.onRecordAnswer = { [weak self] recording in
            guard let self else { return }
            self.pocketRecording = recording
            self.perform(self.relay.pocket(recording: recording, at: Date()))
        }
        hub.pocket.onStatus = { [weak self] status in
            guard let self else { return }
            self.pocket = status
            if let battery = status.battery { self.pocketBattery = battery }
            self.pocketRecording = status.isRecording
            self.perform(self.relay.pocket(recording: status.isRecording, at: Date()))
        }
        // While the Wi-Fi link is up its record state counts too: the fallback if Spike S2 fails.
        wifi.onRecording = { [weak self] in self?.sony(recording: $0) }

        timer = Timer.scheduledTimer(withTimeInterval: 1, repeats: true) { [weak self] _ in
            guard let self else { return }
            self.perform(self.relay.tick(at: Date()))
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
        UNUserNotificationCenter.current().requestAuthorization(options: [.alert, .sound]) { _, _ in }
        // The Pocket stays on the network between launches: look for it without waiting for Bluetooth.
        if !pocketWiFi.ssid.isEmpty {
            DispatchQueue.main.asyncAfter(deadline: .now() + 1) { [weak self] in self?.connectPocketWiFi() }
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
        default: log("Unknown command \(verb)")
        }
    }

    /// Over Bluetooth (pairing, battery, station-mode setup).
    var pocketConnected: Bool { pocketStage == .connected || pocketStage == .connectedDUML }

    var issues: [RigCheck.Issue] {
        RigCheck.issues(sony: wifi.properties.mapValues(\.value), pocket: pocket)
    }

    // MARK: Actions

    func scan() {
        found = []
        hub.scan()
    }

    func use(_ found: BLEHub.Found) {
        hub.use(found.id, as: found.kind)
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

    /// Finds the Pocket on the phone's network; if it isn't there, asks it over Bluetooth to join
    /// the network set in Pocket Wi-Fi settings, then looks again for up to a minute.
    func connectPocketWiFi() {
        guard pocketWiFiNote == nil, !pocketWiFi.isConnected else { return }
        let sony = UserDefaults.standard.string(forKey: "rig.sony.lastHost")
        pocketWiFiNote = "Looking for the Pocket on the network…"
        pocketWiFi.find(exclude: sony) { [weak self] found in
            guard let self else { return }
            guard !found else {
                self.pocketWiFiNote = nil
                return
            }
            self.pocketWiFiNote = nil
            let ssid = self.pocketWiFi.ssid
            guard !ssid.isEmpty else {
                self.log("Pocket Wi-Fi: not on the network, and no network set to send it to")
                return
            }
            guard self.pocketStage == .connectedDUML else {
                self.log("Pocket Wi-Fi: not on the network; connect it over Bluetooth so Rig can send it there")
                return
            }
            self.log("Pocket Wi-Fi: asking the Pocket to join \(ssid) (station mode)")
            self.pocketWiFiNote = "Sending the Pocket to \(ssid). This takes about 20 s…"
            self.hub.pocket.joinWiFi(ssid: ssid, password: self.pocketWiFi.password) { problem in
                if let problem {
                    self.pocketWiFiNote = nil
                    self.log("Pocket Wi-Fi: \(problem)")
                    self.alert = "Pocket Wi-Fi: \(problem)"
                    return
                }
                self.pocketWiFiNote = "The Pocket joined \(ssid). Looking for it…"
                self.pocketWiFi.find(exclude: sony, attempts: 12, interval: 5) { found in
                    self.pocketWiFiNote = nil
                    if !found { self.alert = "The Pocket joined \(ssid) but Rig can't find it there" }
                }
            }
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

    /// Shows as a banner while you're in Monitor & Control.
    private func notify(_ text: String) {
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
