import AVFoundation
import AppKit
import NodKit
import Observation
import SwiftUI

/// The app's one model: the connection, what the camera reports, and the
/// operator's hands on the controls.
@MainActor
@Observable
final class Rig {
    enum Phase: Equatable {
        case idle
        case connecting
        case live
        case failed(String)
    }

    enum Step: Int, CaseIterable, Identifiable {
        case wake, join, handshake
        var id: Int { rawValue }
        var title: String {
            switch self {
            case .wake: "Wake the camera"
            case .join: "Join its Wi-Fi"
            case .handshake: "Say hello"
            }
        }
    }

    enum StepState: Equatable { case pending, active, done, skipped }

    // MARK: State the views read

    var phase: Phase = .idle
    var stepStates: [Step: StepState] = [:]
    var stepDetail = ""
    var isDemo = false
    var telemetry = Telemetry()
    var hasVideo = false
    var videoSize: CGSize?
    var fps = 0
    var megabits = 0.0
    /// When the camera itself started rolling, and when Nod's own recording did.
    var recordingSince: Date?
    var macRecordingSince: Date?
    var isRecording: Bool { macRecordingSince != nil || telemetry.recording }
    /// Where the picture comes from: the Wi-Fi live view, or the camera as a USB webcam.
    enum VideoSource { case wifi, usb }
    var videoSource = VideoSource.wifi
    /// True while the camera is plugged in and in its Webcam USB mode.
    var usbAvailable = false
    var usbFormat: String?
    /// What was shot this session, newest first.
    var captures: [Capture] = []

    /// Preview magnification. The camera's own zoom isn't part of the known protocol yet.
    var zoom = 1.0 { didSet { video.zoom = zoom } }
    var showGrid = false
    var chromeVisible = true
    var isLeveling = false
    var shutterBlink = 0
    /// Where focus was last requested, in window fractions, with a counter so repeats animate.
    var focusMark: (point: CGPoint, count: Int)?
    /// A short message shown over the picture for a moment.
    var notice: String?
    /// Set while Nod is asking whether to switch Wi-Fi networks.
    var wifiPrompt: WiFiPrompt?

    struct WiFiPrompt: Equatable {
        var ssid: String
        var needsPassword = false
    }

    /// Stick inputs in -1...1, summed: the on-screen pad, a drag on the picture, the keyboard.
    var padVector = CGVector.zero
    var dragVector = CGVector.zero
    private(set) var keyVector = CGVector.zero
    private(set) var speedFactor = 0.6
    /// What is actually being sent, after shaping and smoothing.
    private(set) var output = CGVector.zero

    // MARK: Settings

    var ssid = UserDefaults.standard.string(forKey: "wifi.ssid") ?? "" {
        didSet { UserDefaults.standard.set(ssid, forKey: "wifi.ssid") }
    }
    /// The camera's Wi-Fi password, for this run only. The camera supplies it over Bluetooth on
    /// every connect, so it is never stored (a Keychain copy made macOS ask for the login
    /// password after every rebuild).
    var password = ""
    var host = UserDefaults.standard.string(forKey: "camera.host") ?? "192.168.2.1" {
        didSet { UserDefaults.standard.set(host, forKey: "camera.host") }
    }
    var captureTarget = CaptureTarget(rawValue: UserDefaults.standard.string(forKey: "capture.target") ?? "") ?? .mac {
        didSet { UserDefaults.standard.set(captureTarget.rawValue, forKey: "capture.target") }
    }
    /// Where Mac captures go instead of Pictures and Movies (the tour uses this).
    var captureFolderOverride: URL?
    /// Whether a clip recorded on the camera is copied to the Mac, full quality, when it ends.
    var copiesOriginals = UserDefaults.standard.object(forKey: "capture.originals") as? Bool ?? true {
        didSet { UserDefaults.standard.set(copiesOriginals, forKey: "capture.originals") }
    }
    /// Whether a copied recording is then deleted from the camera, to free its storage.
    var deletesAfterCopy = UserDefaults.standard.object(forKey: "capture.delete") as? Bool ?? false {
        didSet { UserDefaults.standard.set(deletesAfterCopy, forKey: "capture.delete") }
    }
    /// Whether to take the picture from USB whenever the camera offers it.
    var prefersUSB = UserDefaults.standard.object(forKey: "video.usb") as? Bool ?? true {
        didSet { UserDefaults.standard.set(prefersUSB, forKey: "video.usb") }
    }
    var wakeOverBluetooth = UserDefaults.standard.object(forKey: "wake.ble") as? Bool ?? true {
        didSet { UserDefaults.standard.set(wakeOverBluetooth, forKey: "wake.ble") }
    }

    // MARK: Plumbing

    let video = VideoPipeline()
    private var link: DJILink?
    private var mock: MockCamera?
    private var waker: BLEWaker?
    private var connectTask: Task<Void, Never>?
    private var controlTimer: Timer?
    private var statsTimer: Timer?
    private var chromeTask: Task<Void, Never>?
    private var levelTask: Task<Void, Never>?
    private var noticeTask: Task<Void, Never>?
    private let location = LocationGate()
    private var wifiAnswer: CheckedContinuation<String?, Never>?
    /// The network to go back to after a disconnect, when Nod did the switching.
    private var previousSSID: String?
    private var eventMonitor: Any?
    private var heldKeys: Set<UInt16> = []
    private var lastVideoBytes = 0
    private var lastFrames = 0
    private var recorder: MovieRecorder?
    private let usb = USBCamera()
    /// What the camera said about itself over Bluetooth during this connect.
    private var woken: BLEWaker.Camera?
    private var endpoint: (host: String, port: UInt16, interface: String?)?
    private var restartTask: Task<Void, Never>?
    private var isRestarting = false
    private var stalledSeconds = 0
    private var restartAttempts = 0
    private var gaveUpOnPicture = false
    private var askedForKeyframe = false
    private var listWaiter: CheckedContinuation<[MediaFile], Never>?
    private var lastCopiedOriginal: String?
    private let cameraLog = CameraLog()

    init() {
        video.onFirstFrame = { [weak self] size in
            withAnimation(.easeOut(duration: 0.6)) {
                self?.videoSize = size
                self?.hasVideo = true
            }
            self?.fitWindow(to: size)
            self?.cameraLog.note("first picture \(Int(size.width))x\(Int(size.height)) from \(self?.videoSource == .usb ? "USB" : "Wi-Fi")")
        }
        let log = cameraLog
        video.onEvent = { log.note($0) }
        let video = self.video
        usb.onFrame = { image, _ in video.present(image) }
        for name in [AVCaptureDevice.wasConnectedNotification, AVCaptureDevice.wasDisconnectedNotification] {
            NotificationCenter.default.addObserver(forName: name, object: nil, queue: .main) { [weak self] _ in
                MainActor.assumeIsolated { self?.refreshUSB() }
            }
        }
        installEventMonitor()
        // `Nod --demo` goes straight to the demo camera.
        if let directory = Tour.directory {
            Task { await Tour.run(self, into: directory) }
        } else if CommandLine.arguments.contains("--demo") {
            DispatchQueue.main.async { [weak self] in self?.connect(demo: true) }
        } else if CommandLine.arguments.contains("--connect") {
            DispatchQueue.main.async { [weak self] in self?.connect(demo: false) }
        }
    }

    // MARK: Connecting

    func connect(demo: Bool) {
        disconnect()
        isDemo = demo
        phase = .connecting
        stepStates = Dictionary(uniqueKeysWithValues: Step.allCases.map { ($0, demo ? .skipped : .pending) })
        stepStates[.handshake] = .pending
        stepDetail = ""
        connectTask = Task { [weak self] in await self?.runConnect(demo: demo) }
    }

    /// Tears the session down. `restoreWiFi` also returns the Mac to the network it was on
    /// before Nod switched — for when the user is done, not for retries.
    func disconnect(restoreWiFi: Bool = false) {
        connectTask?.cancel(); connectTask = nil
        answerWiFiPrompt(join: false)
        location.cancel()
        if restoreWiFi, let previous = previousSSID {
            previousSSID = nil
            Task.detached { _ = WiFi.join(ssid: previous, password: "") }
        }
        levelTask?.cancel(); levelTask = nil
        waker?.cancel(); waker = nil
        controlTimer?.invalidate(); controlTimer = nil
        statsTimer?.invalidate(); statsTimer = nil
        restartTask?.cancel(); restartTask = nil
        if videoSource == .usb { usb.stop(); video.useExternalSource(false) }
        videoSource = .wifi
        usbFormat = nil
        isRestarting = false
        restartAttempts = 0
        gaveUpOnPicture = false
        endpoint = nil
        if macRecordingSince != nil { stopMacRecording() }
        cameraLog.reset()
        link?.setGimbalSpeed(yaw: 0, pitch: 0)
        link?.stop(); link = nil
        mock?.stop(); mock = nil
        video.reset()
        releaseWindow()
        hasVideo = false
        notice = nil
        telemetry = Telemetry()
        recordingSince = nil
        padVector = .zero; dragVector = .zero; keyVector = .zero; output = .zero
        heldKeys = []
        zoom = 1
        fps = 0; megabits = 0
        phase = .idle
    }

    private func runConnect(demo: Bool) async {
        do {
            var host = self.host
            var port: UInt16 = 9004
            var interface: String?

            if demo {
                let mock = try MockCamera()
                mock.start()
                self.mock = mock
                host = "127.0.0.1"
                port = mock.port
            } else {
                if LocalNetwork.interface(sharingSubnetWith: host) == nil {
                    try await wakeCamera()
                    try Task.checkCancellation()
                    try await joinWiFi(host: host)
                } else {
                    stepStates[.wake] = .skipped
                }
                stepStates[.join] = .done
                interface = LocalNetwork.interface(sharingSubnetWith: host)?.name
            }

            stepStates[.handshake] = .active
            stepDetail = demo ? "Starting the demo camera…" : "Opening the control link…"
            let link = try await handshake(host: host, port: port, interface: interface)
            try Task.checkCancellation()
            stepStates[.handshake] = .done
            endpoint = (host, port, interface)
            attach(link)
            try await Task.sleep(for: .milliseconds(400))
            link.startVideo()

            startLoops()
            withAnimation(.smooth(duration: 0.5)) { phase = .live }
            runLaunchQuestions()
            refreshUSB()
            pokeChrome()
        } catch is CancellationError {
            // disconnect() already cleaned up
        } catch {
            let message = error.localizedDescription
            disconnect()
            phase = .failed(message)
        }
    }

    /// `Nod --connect --ask 02:43@3 --ask 02:b3@7`: once live, send each command (set:id[:payload hex],
    /// at the given second) to the camera. Replies land in camera.log. For decoding the protocol.
    private func runLaunchQuestions() {
        // Always ask, read-only, how the colour profile is reported ("Digital Effect Get"),
        // so the log shows what a setter would need to send.
        Task { [weak self] in
            try? await Task.sleep(for: .seconds(4))
            guard let self, self.phase == .live, !self.isDemo else { return }
            self.cameraLog.note("ask 02:43 (colour profile)")
            self.link?.request(DUML.Packet(receiverType: DUML.Device.camera, cmdSet: 0x02, cmdID: 0x43)) { _ in }
        }
        let args = CommandLine.arguments
        for (i, arg) in args.enumerated() where arg == "--ask" && i + 1 < args.count {
            let timed = args[i + 1].split(separator: "@").map(String.init)
            let parts = timed[0].split(separator: ":").map(String.init)
            guard parts.count >= 2, let set = UInt8(parts[0], radix: 16), let id = UInt8(parts[1], radix: 16) else { continue }
            let hex = parts.count > 2 ? Array(parts[2]) : []
            let payload = stride(from: 0, to: hex.count - 1, by: 2).compactMap { UInt8(String(hex[$0...$0 + 1]), radix: 16) }
            let delay = timed.count > 1 ? Double(timed[1]) ?? 3 : 3
            Task { [weak self] in
                try? await Task.sleep(for: .seconds(delay))
                guard let self, self.phase == .live else { return }
                self.cameraLog.note("ask \(args[i + 1])")
                self.link?.request(DUML.Packet(receiverType: DUML.Device.camera, cmdSet: set, cmdID: id, payload: payload)) { _ in }
            }
        }
    }

    private func attach(_ link: DJILink) {
        self.link = link
        link.onFileList = { [weak self] bytes in
            Task { @MainActor in
                let waiting = self?.listWaiter
                self?.listWaiter = nil
                waiting?.resume(returning: MediaFile.parse(bytes))
            }
        }
        let video = self.video
        link.onVideo = { video.ingest($0) }
        link.onDUML = { [weak self] packet in
            Task { @MainActor in self?.receive(packet) }
        }
        link.start()
        lastVideoBytes = 0
        stalledSeconds = 0
    }

    /// The Wi-Fi picture has stopped decoding. The camera only sends a keyframe when a
    /// session starts (it refuses DJI's "Request IFrame"), so the cure is a new session —
    /// and it has to be properly new: reconnect too soon and the camera carries on with the
    /// old stream, keyframe-less. Each try therefore stays silent for longer; after three,
    /// fall back to USB if it's there, or say so and stop.
    private func pictureLost() {
        // First the cheap cure: ask for a keyframe, and give it a few seconds.
        if !askedForKeyframe {
            askedForKeyframe = true
            link?.requestKeyframe { [weak self] code in
                Task { @MainActor in self?.cameraLog.note("stalled; keyframe request → \(code.map(String.init) ?? "no reply")") }
            }
            return
        }
        let silences: [Double] = [3, 8, 12]   // much longer and the camera switches its Wi-Fi off
        guard restartAttempts < silences.count else {
            guard !gaveUpOnPicture else { return }
            gaveUpOnPicture = true
            cameraLog.note("gave up restoring the Wi-Fi picture")
            if usbAvailable {
                useUSB(true)
            } else {
                show(notice: "The Wi-Fi picture won't come back. Disconnect and connect again to restore it.")
            }
            return
        }
        let silence = silences[restartAttempts]
        restartAttempts += 1
        restartLink(reason: "video arriving at \(String(format: "%.1f", megabits)) Mb/s but no frames decoding (try \(restartAttempts), \(Int(silence)) s of silence)",
                    silence: silence)
    }

    private func restartLink(reason: String, silence: Double) {
        guard !isRestarting, phase == .live, let endpoint else { return }
        isRestarting = true
        cameraLog.note("restarting the link: \(reason)")
        withAnimation(.snappy) { notice = "Picture lost. Reconnecting…" }
        noticeTask?.cancel()
        link?.setGimbalSpeed(yaw: 0, pitch: 0)
        link?.stop()
        link = nil
        video.reset(keepingPicture: true)
        restartTask = Task { [weak self] in
            try? await Task.sleep(for: .seconds(silence))
            for _ in 0..<3 {
                guard let self, !Task.isCancelled, self.phase == .live else { return }
                guard let link = try? await self.handshake(host: endpoint.host, port: endpoint.port, interface: endpoint.interface) else {
                    try? await Task.sleep(for: .seconds(2))
                    continue
                }
                guard !Task.isCancelled, self.phase == .live else { link.stop(); return }
                self.attach(link)
                try? await Task.sleep(for: .milliseconds(400))
                link.startVideo()
                self.cameraLog.note("link restarted")
                self.isRestarting = false
                self.show(notice: "Reconnected")
                return
            }
            guard let self, !Task.isCancelled else { return }
            self.disconnect()
            self.phase = .failed(ConnectError.lost.localizedDescription)
        }
    }

    private func wakeCamera() async throws {
        woken = nil
        guard wakeOverBluetooth, Bundle.main.bundleIdentifier != nil else {
            stepStates[.wake] = .skipped
            return
        }
        stepStates[.wake] = .active
        stepDetail = "Looking for your camera…"
        let waker = BLEWaker()
        self.waker = waker
        let result: Result<BLEWaker.Camera, Error> = await withCheckedContinuation { continuation in
            waker.wake(progress: { [weak self] text in self?.stepDetail = text },
                       completion: { continuation.resume(returning: $0) })
        }
        self.waker = nil
        switch result {
        case .success(let camera):
            woken = camera
            stepStates[.wake] = .done
        case .failure(let error) where error as? BLEWaker.WakeError == .notFound:
            // Nothing answered for a minute and a half: the camera is off or out of range,
            // and its Wi-Fi won't be there either. Say so rather than wait on the network.
            throw error
        case .failure:
            // Bluetooth itself is unavailable; the Wi-Fi may still be reachable by hand.
            stepStates[.wake] = .skipped
        }
    }

    private func joinWiFi(host: String) async throws {
        stepStates[.join] = .active
        // The camera's own word on its network (from the wake step) beats anything remembered.
        var ssid = self.ssid.trimmingCharacters(in: .whitespaces)
        if let told = woken?.ssid, !ssid.isEmpty, ssid != told { ssid = "" }   // a different camera: ask again
        var password = woken?.password ?? self.password
        var declined = false
        let manual = "Choose your camera's network in the Wi-Fi menu. Nod will take it from there."

        stepDetail = "Looking for your camera's Wi-Fi…"
        let canScan = await location.authorize()
        try Task.checkCancellation()
        let before = canScan ? WiFi.currentSSID() : nil
        if !canScan, ssid.isEmpty, woken?.ssid == nil {
            stepDetail = manual + " (Allow Location access and Nod can find the network for you.)"
        }

        // The access point takes ~20 s to appear after a wake; keep looking for two minutes.
        let deadline = Date().addingTimeInterval(120)
        var attempt = 0
        while LocalNetwork.interface(sharingSubnetWith: host) == nil {
            try Task.checkCancellation()
            guard Date() < deadline else { throw ConnectError.noWiFi(ssid) }
            defer { attempt += 1 }

            if !canScan {
                // No network names without Location access — but the camera may have told us its own.
                let target = ssid.isEmpty ? (woken?.ssid ?? "") : ssid
                if !target.isEmpty, attempt % 3 == 0 {
                    let (name, pass) = (target, password)
                    Task.detached { WiFi.joinBlind(ssid: name, password: pass) }
                }
                try await Task.sleep(for: .seconds(1.5))
                continue
            }

            // No network chosen yet: find the camera's and offer to switch.
            if ssid.isEmpty, !declined {
                var found = woken?.ssid
                if found == nil { found = await Task.detached(operation: { WiFi.cameraNetworks() }).value.first }
                guard let found else {
                    try await Task.sleep(for: .seconds(1.5))
                    continue
                }
                wifiPrompt = WiFiPrompt(ssid: found)
                guard let answer = await waitForWiFiAnswer() else {
                    declined = true
                    stepDetail = manual
                    continue
                }
                ssid = found
                if !answer.isEmpty { password = answer }
            }
            guard !ssid.isEmpty else {
                try await Task.sleep(for: .seconds(1.5))
                continue
            }

            stepDetail = "Joining \(ssid)…"
            let (name, pass) = (ssid, password)
            switch await Task.detached(operation: { WiFi.join(ssid: name, password: pass) }).value {
            case .joined:
                if previousSSID == nil, let before, before != ssid { previousSSID = before }
                self.ssid = ssid
                if !password.isEmpty, password != self.password { self.password = password }
                // Give DHCP a moment to put us on the camera's subnet.
                for _ in 0..<20 where LocalNetwork.interface(sharingSubnetWith: host) == nil {
                    try await Task.sleep(for: .milliseconds(500))
                }
            case .notFound:
                stepDetail = "Waiting for \(ssid) to appear…"
                try await Task.sleep(for: .seconds(2))
            case .needsPassword:
                wifiPrompt = WiFiPrompt(ssid: ssid, needsPassword: true)
                if let answer = await waitForWiFiAnswer() {
                    password = answer
                } else {
                    declined = true
                    ssid = ""
                    stepDetail = manual
                }
            case .failed(let why):
                stepDetail = "Couldn't join \(ssid): \(why) Trying again…"
                try await Task.sleep(for: .seconds(3))
            }
        }
        wifiPrompt = nil
    }

    private func waitForWiFiAnswer() async -> String? {
        let answer: String? = await withCheckedContinuation { wifiAnswer = $0 }
        wifiPrompt = nil
        return answer
    }

    /// The user's reply to `wifiPrompt`: switch (with a password, if one was asked for) or not.
    func answerWiFiPrompt(join: Bool, password: String = "") {
        let waiting = wifiAnswer
        wifiAnswer = nil
        waiting?.resume(returning: join ? password : nil)
    }

    private func handshake(host: String, port: UInt16, interface: String?) async throws -> DJILink {
        var lastError: Error = DJILink.LinkError.handshakeTimeout
        var timeouts = 0
        // Right after joining, the route to the camera can take a moment to exist, so
        // "unreachable" is worth waiting out; a silent camera gets three tries.
        for _ in 0..<10 where timeouts < 3 {
            try Task.checkCancellation()
            let link = DJILink(host: host, port: port, interface: interface)
            let result: Result<Void, Error> = await withCheckedContinuation { continuation in
                link.connect { continuation.resume(returning: $0) }
            }
            switch result {
            case .success:
                return link
            case .failure(let error):
                lastError = error
                if case DJILink.LinkError.unreachable = error {
                    try await Task.sleep(for: .seconds(1))
                } else {
                    timeouts += 1
                }
            }
        }
        throw lastError
    }

    enum ConnectError: LocalizedError {
        case noWiFi(String)
        case lost

        var errorDescription: String? {
            switch self {
            case .noWiFi(let ssid):
                ssid.isEmpty
                    ? "Never made it onto the camera's Wi-Fi. Join it from the Wi-Fi menu and try again."
                    : "Couldn't join “\(ssid)”. Check the network name and password on the camera."
            case .lost:
                "The camera stopped answering."
            }
        }
    }

    // MARK: Live

    private func receive(_ packet: DUML.Packet) {
        cameraLog.observe(packet)
        let wasRecording = telemetry.recording
        guard telemetry.apply(packet) else { return }
        guard telemetry.recording != wasRecording else { return }
        if telemetry.recording {
            withAnimation(.snappy) { recordingSince = Date() }
        } else {
            let length = recordingSince.map { Date().timeIntervalSince($0) }
            withAnimation(.snappy) { recordingSince = nil }
            let capture = Capture(kind: .clip, place: .camera, thumbnail: video.currentFrame(), duration: length)
            add(capture)
            if copiesOriginals { copyNewestOriginal(replacing: capture.id) }
        }
    }

    private func startLoops() {
        let control = Timer(timeInterval: 1.0 / 60, repeats: true) { [weak self] _ in
            MainActor.assumeIsolated { self?.controlTick() }
        }
        RunLoop.main.add(control, forMode: .common)
        controlTimer = control

        lastVideoBytes = 0
        lastFrames = 0
        let stats = Timer(timeInterval: 1, repeats: true) { [weak self] _ in
            MainActor.assumeIsolated { self?.statsTick() }
        }
        RunLoop.main.add(stats, forMode: .common)
        statsTimer = stats
    }

    /// 60 Hz: shape the stick, ease toward it, and hand the result to the link.
    private func controlTick() {
        let x = padVector.dx + dragVector.dx + keyVector.dx
        let y = padVector.dy + dragVector.dy + keyVector.dy
        let userActive = abs(x) > 0.001 || abs(y) > 0.001
        if userActive, isLeveling { cancelLevel() }
        guard !isLeveling else { return }

        // Expo curve for fine control near centre; slower when zoomed in, like a long lens.
        func shape(_ v: Double) -> Double {
            let c = max(-1, min(1, v))
            return c * pow(abs(c), 0.6) * speedFactor / pow(zoom, 0.75)
        }
        let target = CGVector(dx: shape(x), dy: shape(y))
        let ease = 0.22
        var next = CGVector(dx: output.dx + (target.dx - output.dx) * ease,
                            dy: output.dy + (target.dy - output.dy) * ease)
        if abs(next.dx) < 0.002, target.dx == 0 { next.dx = 0 }
        if abs(next.dy) < 0.002, target.dy == 0 { next.dy = 0 }
        guard next != output || userActive else { return }
        output = next
        link?.setGimbalSpeed(yaw: next.dx, pitch: next.dy)
    }

    private func statsTick() {
        guard let link else { fps = 0; megabits = 0; return }
        let s = link.snapshot()
        megabits = Double(max(0, s.videoBytes - lastVideoBytes)) * 8 / 1e6
        lastVideoBytes = s.videoBytes
        let frames = video.frameCount
        fps = max(0, frames - lastFrames)
        lastFrames = frames

        // Video is arriving but nothing is coming out of the decoder: see restartLink.
        // (Right after connecting, the first keyframe can legitimately take a few seconds.)
        if fps > 0 { restartAttempts = 0; gaveUpOnPicture = false; askedForKeyframe = false }
        stalledSeconds = (videoSource == .wifi && megabits > 0.05 && fps == 0) ? stalledSeconds + 1 : 0
        if stalledSeconds >= (hasVideo ? 4 : 12) {
            stalledSeconds = 0
            pictureLost()
            return
        }
        if let last = s.lastReceive, Date().timeIntervalSince(last) > 4 {
            disconnect()
            phase = .failed(ConnectError.lost.localizedDescription)
        }
    }

    // MARK: Actions

    // MARK: Picture source

    /// Notices the camera arriving or leaving as a USB webcam, and follows `prefersUSB`.
    private func refreshUSB() {
        usbAvailable = USBCamera.find() != nil
        guard phase == .live, !isDemo else { return }
        if usbAvailable, prefersUSB, videoSource == .wifi {
            useUSB(true)
        } else if !usbAvailable, videoSource == .usb {
            useUSB(false)
            show(notice: "USB unplugged. Back to the Wi-Fi picture.")
        }
    }

    /// The source button: flips between USB and Wi-Fi and remembers the choice.
    func toggleVideoSource() {
        guard phase == .live, usbAvailable else { return }
        guard macRecordingSince == nil else {
            show(notice: "Stop recording to change the picture source")
            return
        }
        prefersUSB = videoSource == .wifi
        useUSB(prefersUSB)
    }

    private func useUSB(_ on: Bool) {
        guard on else {
            usb.stop()
            video.useExternalSource(false)
            withAnimation(.snappy) { videoSource = .wifi; usbFormat = nil }
            cameraLog.note("picture over Wi-Fi")
            return
        }
        Task { [weak self] in
            guard await USBCamera.allowed() else {
                self?.show(notice: "Allow Nod to use the camera in System Settings › Privacy & Security to get the USB picture")
                return
            }
            guard let self, self.phase == .live, self.videoSource == .wifi, let device = USBCamera.find() else { return }
            do {
                let format = try self.usb.start(device)
                self.video.useExternalSource(true)
                withAnimation(.snappy) { self.videoSource = .usb; self.usbFormat = format }
                self.cameraLog.note("picture over USB: \(format)")
                self.show(notice: "Picture over USB · \(format)")
            } catch {
                self.show(notice: "USB picture unavailable: \(error.localizedDescription)")
            }
        }
    }

    // MARK: Shooting

    func toggleRecording() {
        guard phase == .live else { return }
        if isRecording {
            if macRecordingSince != nil { stopMacRecording() }
            if telemetry.recording { commandCamera(record: false) }
        } else {
            if captureTarget.usesMac { startMacRecording() }
            if captureTarget.usesCamera { commandCamera(record: true) }
        }
    }

    func takePhoto() {
        guard phase == .live else { return }
        if captureTarget.usesMac { saveStill() }
        guard captureTarget.usesCamera else { return }
        link?.takePhoto { [weak self] code in
            Task { @MainActor in
                guard let self else { return }
                self.cameraLog.note("photo → \(code.map(String.init) ?? "no reply")")
                if code == 0 {
                    if !self.captureTarget.usesMac { self.shutterBlink += 1 }
                    self.add(Capture(kind: .photo, place: .camera, thumbnail: self.video.currentFrame()))
                } else if code == 0xD9, !self.telemetry.recording {
                    // "Not in this mode": the camera is set to video. Borrow Photo mode for one shot.
                    self.photoViaModeSwitch()
                } else {
                    self.show(notice: Self.refusal("take the photo", code))
                }
            }
        }
    }

    /// Asks the camera to change resolution and frame rate (DJI's codes; see `Telemetry`).
    func setVideoFormat(resolution: Int, frameRate: Int) {
        guard phase == .live, !telemetry.recording else { return }
        link?.setVideoFormat(resolution: resolution, frameRate: frameRate) { [weak self] code in
            Task { @MainActor in
                guard let self else { return }
                self.cameraLog.note("video format \(resolution)/\(frameRate) → \(code.map(String.init) ?? "no reply")")
                if code != 0 { self.show(notice: Self.refusal("switch to that format", code)) }
            }
        }
    }

    /// Asks the camera to focus on a point of the picture (fractions of the visible frame).
    func focus(at visible: CGPoint) {
        guard phase == .live else { return }
        // The preview may be zoomed: map the click back to the whole frame.
        let x = Float(0.5 + (visible.x - 0.5) / zoom), y = Float(0.5 + (visible.y - 0.5) / zoom)
        focusMark = (visible, (focusMark?.count ?? 0) + 1)
        link?.setFocusPoint(x: x, y: y, padded: false) { [weak self] code in
            Task { @MainActor in
                guard let self else { return }
                self.cameraLog.note(String(format: "focus at %.2f, %.2f → ", x, y) + (code.map(String.init) ?? "no reply"))
                guard code != 0 else { return }
                // Try again in the shape the camera itself reports the focus point in.
                self.link?.setFocusPoint(x: x, y: y, padded: true) { [weak self] code in
                    Task { @MainActor in
                        guard let self else { return }
                        self.cameraLog.note("focus (22-byte form) → " + (code.map(String.init) ?? "no reply"))
                        if code != 0 { self.show(notice: Self.refusal("focus there", code)) }
                    }
                }
            }
        }
    }

    func setColorProfile(_ code: Int) {
        guard phase == .live, !telemetry.recording else { return }
        link?.setColorProfile(code) { [weak self] reply in
            Task { @MainActor in
                guard let self else { return }
                self.cameraLog.note("colour profile \(code) → \(reply.map(String.init) ?? "no reply")")
                if reply != 0 { self.show(notice: Self.refusal("switch colour profile", reply)) }
            }
        }
    }

    // MARK: Originals

    /// The newest files on the camera, or nothing if it doesn't answer within a few seconds.
    private func newestFiles(internalStorage: Bool) async -> [MediaFile] {
        guard let link, listWaiter == nil else { return [] }
        let timeout = Task { [weak self] in
            try? await Task.sleep(for: .seconds(4))
            guard !Task.isCancelled, let waiting = self?.listWaiter else { return }
            self?.listWaiter = nil
            waiting.resume(returning: [])
        }
        defer { timeout.cancel() }
        return await withCheckedContinuation { continuation in
            listWaiter = continuation
            link.requestFileList(internalStorage: internalStorage) { _ in }
        }
    }

    /// After a clip is recorded on the camera: find it in the camera's file list and fetch
    /// the full-quality file from the camera's web server, into Movies › Nod.
    private func copyNewestOriginal(replacing placeholder: UUID) {
        guard let host = endpoint?.host, !isDemo else { return }
        Task { [weak self] in
            try? await Task.sleep(for: .seconds(1.5))   // let the camera finish writing the file
            guard let self, self.phase == .live else { return }
            // Built-in memory first (where a Pocket 4 records by default), then the card.
            var found: (file: MediaFile, storage: Int)?
            var listing: [MediaFile] = []
            for (internalStorage, storage) in [(true, 1), (false, 0)] {
                listing = await self.newestFiles(internalStorage: internalStorage)
                if let newest = listing.filter(\.isVideo).max(by: { $0.name < $1.name }), newest.name != self.lastCopiedOriginal {
                    found = (newest, storage)
                    break   // an empty store never answers; don't wait on it once we have the clip
                }
            }
            guard let found, found.file.name != self.lastCopiedOriginal,
                  let url = found.file.url(host: host, storage: found.storage) else {
                self.cameraLog.note("no new original found to copy")
                return
            }
            self.cameraLog.note("copying \(found.file.name) from storage \(found.storage)")
            self.show(notice: "Copying the original from the camera…")
            do {
                let began = Date()
                let (temporary, response) = try await URLSession.shared.download(from: url)
                guard (response as? HTTPURLResponse)?.statusCode == 200 else { throw URLError(.badServerResponse) }
                let folder = try self.captureURL(in: .moviesDirectory, extension: "mov").deletingLastPathComponent()
                let destination = folder.appendingPathComponent(found.file.name)
                try? FileManager.default.removeItem(at: destination)
                try FileManager.default.moveItem(at: temporary, to: destination)
                try? FileManager.default.setAttributes([.posixPermissions: 0o644], ofItemAtPath: destination.path)
                self.lastCopiedOriginal = found.file.name
                let megabytes = Double((try? destination.resourceValues(forKeys: [.fileSizeKey]).fileSize) ?? 0) / 1e6
                self.cameraLog.note(String(format: "copied %@: %.0f MB in %.1f s", found.file.name, megabytes, Date().timeIntervalSince(began)))
                // The shelf entry for this clip now points at the real file.
                if let index = self.captures.firstIndex(where: { $0.id == placeholder }) {
                    self.captures[index].url = destination
                    self.captures[index].isOriginal = true
                }
                let copied = String(format: "Original copied to %@ (%.0f MB)", self.captureFolderName(.moviesDirectory), megabytes)
                guard self.deletesAfterCopy else {
                    self.show(notice: copied)
                    return
                }
                let bytes = (try? destination.resourceValues(forKeys: [.fileSizeKey]).fileSize) ?? -1
                let removed = await self.deleteFromCamera(found.file, copiedBytes: bytes, listing: listing, internalStorage: found.storage == 1)
                self.show(notice: removed ? copied + " and removed from the camera"
                                          : copied + ". Couldn't confirm it was removed from the camera.")
            } catch {
                self.cameraLog.note("copy failed: \(error.localizedDescription)")
                self.show(notice: "Couldn't copy the original from the camera. It's still on the camera.")
            }
        }
    }

    /// Deletes a just-copied file from the camera — only if everything checks out, because it
    /// can't be undone: the copy on the Mac is byte-for-byte as long as the camera says the
    /// file is; the file's handle fits the pattern of the other files' handles (so it wasn't
    /// misread); the camera explicitly answers "deleted"; and a fresh listing no longer has it.
    private func deleteFromCamera(_ file: MediaFile, copiedBytes: Int, listing: [MediaFile], internalStorage: Bool) async -> Bool {
        guard let link, let handle = file.handle, let size = file.size else {
            cameraLog.note("not deleting \(file.name): no handle or size in its record")
            return false
        }
        guard Int(size) == copiedBytes else {
            cameraLog.note("not deleting \(file.name): copied \(copiedBytes) bytes but the camera lists \(size)")
            return false
        }
        guard MediaFile.handleIsTrustworthy(file, among: listing) else {
            cameraLog.note(String(format: "not deleting %@: handle %08x doesn't fit the other files' handles", file.name, handle))
            return false
        }
        let answered: Bool = await withCheckedContinuation { continuation in
            link.deleteFile(handle: handle) { continuation.resume(returning: $0) }
        }
        cameraLog.note(String(format: "delete %@ (handle %08x) → %@", file.name, handle, answered ? "deleted" : "not confirmed"))
        guard answered else { return false }
        // The camera is slow to answer a listing right after a delete; give it a few tries.
        var after: [MediaFile] = []
        for _ in 0..<3 where after.isEmpty {
            try? await Task.sleep(for: .seconds(2))
            after = await newestFiles(internalStorage: internalStorage)
        }
        let gone = !after.isEmpty && !after.contains { $0.name == file.name }
        let others = listing.filter { $0.name != file.name }.allSatisfy { before in after.contains { $0.name == before.name } }
        cameraLog.note("after delete: \(after.count) files listed (was \(listing.count)); \(file.name) \(gone ? "gone" : "STILL LISTED"); others \(others ? "all present" : "SOME MISSING")")
        return gone
    }

    /// Switches the camera to Photo, takes the shot, and puts the mode back.
    private func photoViaModeSwitch() {
        guard let link else { return }
        let before = telemetry.shootingMode ?? 1
        Task { [weak self] in
            func send(_ work: (@escaping DJILink.Reply) -> Void) async -> UInt8? {
                await withCheckedContinuation { continuation in work { continuation.resume(returning: $0) } }
            }
            let switched = await send { link.setShootingMode(5, reply: $0) }
            self?.cameraLog.note("photo mode → \(switched.map(String.init) ?? "no reply")")
            guard switched == 0 else {
                guard let self else { return }
                self.show(notice: self.captureTarget.usesMac
                    ? "Saved on this Mac. The camera can't take a photo in its current mode."
                    : "The camera can't take a photo in its current mode.")
                return
            }
            try? await Task.sleep(for: .seconds(1.5))   // the mode change takes a moment to land
            let shot = await send { link.takePhoto(reply: $0) }
            self?.cameraLog.note("photo (in photo mode) → \(shot.map(String.init) ?? "no reply")")
            try? await Task.sleep(for: .seconds(1.5))
            let restored = await send { link.setShootingMode(before, reply: $0) }
            self?.cameraLog.note("back to mode \(before) → \(restored.map(String.init) ?? "no reply")")
            guard let self else { return }
            if shot == 0 {
                if !self.captureTarget.usesMac { self.shutterBlink += 1 }
                self.add(Capture(kind: .photo, place: .camera, thumbnail: self.video.currentFrame()))
            } else {
                self.show(notice: Self.refusal("take the photo", shot))
            }
        }
    }

    private func commandCamera(record on: Bool) {
        link?.setRecording(on) { [weak self] code in
            Task { @MainActor in
                guard let self else { return }
                self.cameraLog.note("record \(on ? "start" : "stop") → \(code.map(String.init) ?? "no reply")")
                if code != 0 { self.show(notice: Self.refusal(on ? "start recording" : "stop recording", code)) }
            }
        }
    }

    private static func refusal(_ action: String, _ code: UInt8?) -> String {
        switch code {
        case nil: "The camera didn't answer the request to \(action)"
        case 0xEE?: "The camera doesn't offer that here, so it didn't \(action)"
        case let code?: "The camera wouldn't \(action) (code \(code))"
        }
    }

    private func startMacRecording() {
        guard let size = videoSize, hasVideo else {
            show(notice: "No picture to record yet")
            return
        }
        do {
            let url = try captureURL(in: .moviesDirectory, extension: "mov")
            let recorder = try MovieRecorder(url: url, size: size)
            self.recorder = recorder
            video.recorder = recorder
            withAnimation(.snappy) { macRecordingSince = Date() }
        } catch {
            show(notice: "Couldn't start recording: \(error.localizedDescription)")
        }
    }

    private func stopMacRecording() {
        guard let recorder else { return }
        self.recorder = nil
        video.recorder = nil
        let length = macRecordingSince.map { Date().timeIntervalSince($0) }
        let thumbnail = video.currentFrame()
        withAnimation(.snappy) { macRecordingSince = nil }
        recorder.finish { [weak self] ok in
            MainActor.assumeIsolated {
                guard let self else { return }
                if ok {
                    self.add(Capture(kind: .clip, place: .mac, url: recorder.url, thumbnail: thumbnail, duration: length))
                    if self.phase == .live { self.show(notice: "Clip saved to \(self.captureFolderName(.moviesDirectory))") }
                } else {
                    self.show(notice: "The recording couldn't be saved")
                }
            }
        }
    }

    private func add(_ capture: Capture) {
        withAnimation(.spring(response: 0.4, dampingFraction: 0.8)) {
            captures.insert(capture, at: 0)
            if captures.count > 3 { captures.removeLast(captures.count - 3) }
        }
        pokeChrome()
    }

    /// Shows a saved capture in Finder; for ones on the camera, says where they are.
    func reveal(_ capture: Capture) {
        if let url = capture.url {
            NSWorkspace.shared.activateFileViewerSelecting([url])
        } else {
            show(notice: "That one is on the camera's card")
        }
    }

    private func captureURL(in directory: FileManager.SearchPathDirectory, extension ext: String) throws -> URL {
        let folder = captureFolderOverride
            ?? FileManager.default.urls(for: directory, in: .userDomainMask)[0].appendingPathComponent("Nod")
        try FileManager.default.createDirectory(at: folder, withIntermediateDirectories: true)
        let formatter = DateFormatter()
        formatter.dateFormat = "yyyy-MM-dd 'at' HH.mm.ss"
        return folder.appendingPathComponent("Nod \(formatter.string(from: Date())).\(ext)")
    }

    private func captureFolderName(_ directory: FileManager.SearchPathDirectory) -> String {
        captureFolderOverride?.lastPathComponent ?? (directory == .moviesDirectory ? "Movies › Nod" : "Pictures › Nod")
    }

    func setZoom(_ value: Double, animated: Bool = true) {
        let clamped = max(1, min(4, value))
        video.animatesZoom = animated
        if animated { withAnimation(.snappy(duration: 0.25)) { zoom = clamped } } else { zoom = clamped }
    }

    /// Saves the frame on screen (at the preview zoom) to Pictures › Nod.
    /// Saves the picture on screen as a HEIC. A zoomed still is scaled back up to the full
    /// frame size (see `StillEnhancer`), so zooming never costs resolution.
    func saveStill() {
        guard phase == .live, let full = video.currentFrame(), let framed = video.currentFrame(cropped: true) else { return }
        let size = CGSize(width: full.width, height: full.height)
        let zoomed = framed.width < full.width
        shutterBlink += 1
        if zoomed { show(notice: "Enhancing the zoomed photo…") }
        Task { [weak self] in
            var image = framed
            var method = "none"
            if zoomed { (image, method) = await StillEnhancer.upscale(framed, to: size) }
            guard let self else { return }
            do {
                let url = try StillEnhancer.write(image, to: self.captureURL(in: .picturesDirectory, extension: "heic"))
                self.cameraLog.note("photo \(image.width)x\(image.height) → \(url.lastPathComponent); upscaling: \(method)")
                self.add(Capture(kind: .photo, place: .mac, url: url, thumbnail: framed))
                self.show(notice: "Photo saved to \(self.captureFolderName(.picturesDirectory))")
            } catch {
                self.show(notice: "Couldn't save the photo")
            }
        }
    }

    func show(notice text: String) {
        withAnimation(.snappy) { notice = text }
        noticeTask?.cancel()
        noticeTask = Task { [weak self] in
            try? await Task.sleep(for: .seconds(2.2))
            guard !Task.isCancelled else { return }
            withAnimation(.easeOut(duration: 0.4)) { self?.notice = nil }
        }
    }

    /// Locks the window to the picture's shape so the view is always edge to edge.
    private func fitWindow(to size: CGSize) {
        guard size.width > 0, size.height > 0,
              let window = NSApp.windows.first(where: { $0.isVisible && $0.canBecomeMain }) else { return }
        window.contentAspectRatio = size
        guard !window.styleMask.contains(.fullScreen) else { return }
        var frame = window.frame
        let content = window.contentRect(forFrameRect: frame)
        let height = (content.width * size.height / size.width).rounded()
        frame.origin.y += content.height - height
        frame.size.height += height - content.height
        window.setFrame(frame, display: true, animate: true)
    }

    private func releaseWindow() {
        NSApp.windows.first(where: { $0.isVisible && $0.canBecomeMain })?.resizeIncrements = NSSize(width: 1, height: 1)
    }

    /// Tilts back to the horizon using the gimbal's own attitude feedback.
    func level() {
        guard phase == .live, telemetry.hasAttitude, !isLeveling else { return }
        isLeveling = true
        levelTask = Task { [weak self] in
            let began = Date()
            // Which way the tilt command moves the reported angle isn't certain across
            // cameras, so watch the first moments and turn around once if it's getting worse.
            var direction = 1.0
            var turnedAround = false
            var best = abs(self?.telemetry.pitch ?? 0)
            while let self, !Task.isCancelled, Date().timeIntervalSince(began) < 8 {
                let error = -self.telemetry.pitch
                if abs(error) < 0.6 { break }
                best = min(best, abs(error))
                if abs(error) > best + 3 {
                    if turnedAround { break }   // neither way helps: give up rather than wander
                    turnedAround = true
                    direction = -direction
                    best = abs(error)
                }
                let speed = direction * (max(-0.6, min(0.6, error / 25)) + (error > 0 ? 0.03 : -0.03))
                self.output = CGVector(dx: 0, dy: speed)
                self.link?.setGimbalSpeed(yaw: 0, pitch: speed)
                try? await Task.sleep(for: .milliseconds(33))
            }
            self?.finishLevel()
        }
    }

    private func cancelLevel() {
        levelTask?.cancel()
        finishLevel()
    }

    private func finishLevel() {
        levelTask = nil
        isLeveling = false
        output = .zero
        link?.setGimbalSpeed(yaw: 0, pitch: 0)
    }

    /// Shows the controls and schedules them to melt away once the pointer rests.
    func pokeChrome() {
        if !chromeVisible { withAnimation(.easeOut(duration: 0.2)) { chromeVisible = true } }
        chromeTask?.cancel()
        chromeTask = Task { [weak self] in
            try? await Task.sleep(for: .seconds(4))
            guard !Task.isCancelled, let self, self.phase == .live, self.hasVideo else { return }
            withAnimation(.easeInOut(duration: 0.8)) { self.chromeVisible = false }
        }
    }

    // MARK: Keyboard, scroll and pinch

    private func installEventMonitor() {
        eventMonitor = NSEvent.addLocalMonitorForEvents(matching: [.keyDown, .keyUp, .flagsChanged, .scrollWheel, .magnify]) { [weak self] event in
            nonisolated(unsafe) let event = event
            let swallowed = MainActor.assumeIsolated { self?.handle(event) ?? false }
            return swallowed ? nil : event
        }
    }

    /// Returns true when the event was consumed.
    private func handle(_ event: NSEvent) -> Bool {
        guard phase == .live, !(NSApp.keyWindow?.firstResponder is NSTextView) else { return false }
        switch event.type {
        case .scrollWheel:
            guard event.scrollingDeltaY != 0 else { return false }
            let scale = event.hasPreciseScrollingDeltas ? 0.006 : 0.06
            setZoom(zoom * exp(event.scrollingDeltaY * scale), animated: false)
            pokeChrome()
            return true
        case .magnify:
            setZoom(zoom * (1 + event.magnification), animated: false)
            pokeChrome()
            return true
        case .flagsChanged:
            updateSpeedFactor(event.modifierFlags)
            return false
        case .keyDown, .keyUp:
            guard !event.modifierFlags.contains(.command) else { return false }
            let down = event.type == .keyDown
            if Self.directions[event.keyCode] != nil {
                if down { heldKeys.insert(event.keyCode) } else { heldKeys.remove(event.keyCode) }
                updateSpeedFactor(event.modifierFlags)
                var v = CGVector.zero
                for key in heldKeys { if let d = Self.directions[key] { v.dx += d.dx; v.dy += d.dy } }
                keyVector = CGVector(dx: max(-1, min(1, v.dx)), dy: max(-1, min(1, v.dy)))
                return true
            }
            guard down, !event.isARepeat else { return down }
            switch event.keyCode {
            case 49: toggleRecording()                       // space
            case 36: takePhoto()                             // return
            case 24, 69: setZoom(zoom * 1.5)                 // + / =
            case 27, 78: setZoom(zoom / 1.5)                 // -
            case 29: setZoom(1)                              // 0
            case 5: withAnimation(.easeInOut(duration: 0.25)) { showGrid.toggle() }  // G
            case 37: level()                                 // L
            default: return false
            }
            pokeChrome()
            return true
        default:
            return false
        }
    }

    private func updateSpeedFactor(_ flags: NSEvent.ModifierFlags) {
        speedFactor = flags.contains(.shift) ? 1.0 : flags.contains(.option) ? 0.2 : 0.6
    }

    /// Arrow keys and WASD, by key code so layouts don't matter.
    private static let directions: [UInt16: CGVector] = [
        123: CGVector(dx: -1, dy: 0), 124: CGVector(dx: 1, dy: 0),
        125: CGVector(dx: 0, dy: -1), 126: CGVector(dx: 0, dy: 1),
        0: CGVector(dx: -1, dy: 0), 2: CGVector(dx: 1, dy: 0),
        1: CGVector(dx: 0, dy: -1), 13: CGVector(dx: 0, dy: 1),
    ]
}
