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
    @Published private(set) var found: [BLEHub.Found] = []
    @Published private(set) var alert: String?
    @Published private(set) var lines: [String] = []
    @Published var relayOn = true {
        didSet { relay.enabled = relayOn }
    }

    let hub = BLEHub()
    let wifi = SonyWiFi()
    private var relay = RecordRelay()
    private var rocker = ZoomRocker()
    private var timer: Timer?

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
        hub.pocket.onStage = { [weak self] in self?.pocketStage = $0 }
        hub.pocket.onBattery = { [weak self] in self?.pocketBattery = $0 }
        hub.pocket.onStatus = { [weak self] status in
            guard let self else { return }
            self.pocket = status
            if let battery = status.battery { self.pocketBattery = battery }
            self.perform(self.relay.pocket(recording: status.isRecording, at: Date()))
        }
        // While the Wi-Fi link is up its record state counts too: the fallback if Spike S2 fails.
        wifi.onRecording = { [weak self] in self?.sony(recording: $0) }

        timer = Timer.scheduledTimer(withTimeInterval: 1, repeats: true) { [weak self] _ in
            guard let self else { return }
            self.perform(self.relay.tick(at: Date()))
        }
        UNUserNotificationCenter.current().requestAuthorization(options: [.alert, .sound]) { _, _ in }
        // For testing from the Mac: `devicectl device process launch … --find-sony` runs the Wi-Fi
        // search without anyone tapping Connect; the result lands in the log.
        if ProcessInfo.processInfo.arguments.contains("--find-sony") { wifi.connect(host: "") }
    }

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

    func pocketRecord(_ start: Bool) {
        hub.pocket.record(start: start)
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
                hub.pocket.record(start: true)
            case .stopPocket:
                log("Relay: stop the Pocket")
                hub.pocket.record(start: false)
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
