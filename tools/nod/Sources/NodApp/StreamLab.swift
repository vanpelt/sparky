import AppKit
import NodKit
import SwiftUI

/// An experiment, in its own window: put the camera into its 1080p livestream mode and
/// watch the result, to find out how it compares with the 720p live view — how sharp,
/// how delayed, and whether pan and tilt still work over Bluetooth while it runs.
@MainActor
@Observable
final class StreamLab {
    var ssid = UserDefaults.standard.string(forKey: "lab.ssid") ?? "" {
        didSet { UserDefaults.standard.set(ssid, forKey: "lab.ssid") }
    }
    var password = ""          // typed each time; never stored
    var address = StreamLab.wiredAddress() ?? ""
    var megabits = 8.0
    var hevc = true
    var log: [String] = []
    var isRunning = false
    var isBusy = false
    var stick = CGVector.zero

    private let stream = BLELivestream()
    private var viewer: Process?
    private var gimbalTimer: Timer?
    private let port = 1935

    init() {
        stream.onLog = { [weak self] line in self?.note(line) }
    }

    var canStart: Bool { !ssid.isEmpty && !password.isEmpty && !address.isEmpty && !isBusy && !isRunning }

    private func note(_ line: String) {
        log.append(line)
        if log.count > 60 { log.removeFirst(log.count - 60) }
    }

    func start(rig: Rig) {
        guard canStart else { return }
        isBusy = true
        log = []
        rig.disconnect()   // the camera is about to leave its own Wi-Fi
        Task {
            defer { isBusy = false }
            guard startViewer() else { return }
            let connected: Bool = await withCheckedContinuation { continuation in
                stream.connect { continuation.resume(returning: $0) }
            }
            guard connected else {
                note("Couldn't reach the camera over Bluetooth. Is it on?")
                stopViewer()
                return
            }
            var settings = BLELivestream.Settings(ssid: ssid, password: password, url: "rtmp://\(address):\(port)/live/nod")
            settings.bitrateKbps = Int(megabits * 1000)
            settings.hevc = hevc
            if let problem = await stream.start(settings) {
                // Leave the camera as we found it and close the idle viewer.
                note(problem)
                await stream.stop()
                stream.disconnect()
                stopViewer()
                return
            }
            note("Streaming. The viewer window should show the picture within a few seconds.")
            isRunning = true
            startGimbalLoop()
        }
    }

    func stop() {
        guard isRunning, !isBusy else { return }
        isBusy = true
        gimbalTimer?.invalidate(); gimbalTimer = nil
        Task {
            await stream.stop()
            stream.disconnect()
            stopViewer()
            isRunning = false
            isBusy = false
            note("Stopped. Use Connect Camera in the main window to go back to the normal view.")
        }
    }

    // MARK: Viewer

    /// ffplay listens for the camera's RTMP push and shows it with as little buffering as it can.
    private func startViewer() -> Bool {
        let candidates = ["/opt/homebrew/bin/ffplay", "/usr/local/bin/ffplay"]
        guard let path = candidates.first(where: { FileManager.default.isExecutableFile(atPath: $0) }) else {
            note("This experiment needs ffplay (brew install ffmpeg) to show the stream.")
            return false
        }
        let process = Process()
        process.executableURL = URL(fileURLWithPath: path)
        process.arguments = ["-hide_banner", "-loglevel", "info", "-fflags", "nobuffer", "-flags", "low_delay", "-framedrop",
                             "-probesize", "200000", "-analyzeduration", "500000", "-window_title", "Nod · 1080p stream",
                             "-listen", "1", "-i", "rtmp://0.0.0.0:\(port)/live/nod"]
        let logURL = FileManager.default.urls(for: .libraryDirectory, in: .userDomainMask)[0].appendingPathComponent("Logs/Nod/stream.log")
        try? FileManager.default.createDirectory(at: logURL.deletingLastPathComponent(), withIntermediateDirectories: true)
        FileManager.default.createFile(atPath: logURL.path, contents: nil)
        process.standardError = try? FileHandle(forWritingTo: logURL)
        process.standardOutput = FileHandle.nullDevice
        do {
            try process.run()
            viewer = process
            note("viewer waiting on rtmp://\(address):\(port)/live/nod")
            return true
        } catch {
            note("Couldn't start the viewer: \(error.localizedDescription)")
            return false
        }
    }

    private func stopViewer() {
        viewer?.terminate()
        viewer = nil
    }

    // MARK: Gimbal over Bluetooth

    private func startGimbalLoop() {
        var trailing = 0
        let timer = Timer(timeInterval: 0.05, repeats: true) { [weak self] _ in
            MainActor.assumeIsolated {
                guard let self, self.isRunning else { return }
                let moving = abs(self.stick.dx) > 0.01 || abs(self.stick.dy) > 0.01
                if moving { trailing = 6 } else if trailing > 0 { trailing -= 1 } else { return }
                self.stream.gimbal(yaw: moving ? self.stick.dx * 0.5 : 0, pitch: moving ? self.stick.dy * 0.5 : 0)
            }
        }
        RunLoop.main.add(timer, forMode: .common)
        gimbalTimer = timer
    }

    /// The Mac's address on a wired or Wi-Fi network that isn't the camera's own.
    static func wiredAddress() -> String? {
        var list: UnsafeMutablePointer<ifaddrs>?
        guard getifaddrs(&list) == 0 else { return nil }
        defer { freeifaddrs(list) }
        var cursor = list
        while let ifa = cursor {
            defer { cursor = ifa.pointee.ifa_next }
            guard let sa = ifa.pointee.ifa_addr, sa.pointee.sa_family == UInt8(AF_INET),
                  String(cString: ifa.pointee.ifa_name).hasPrefix("en") else { continue }
            var addr = sa.withMemoryRebound(to: sockaddr_in.self, capacity: 1) { $0.pointee.sin_addr }
            var text = [CChar](repeating: 0, count: Int(INET_ADDRSTRLEN))
            inet_ntop(AF_INET, &addr, &text, socklen_t(INET_ADDRSTRLEN))
            let ip = String(cString: text)
            if !ip.hasPrefix("192.168.2.") && !ip.hasPrefix("169.254.") { return ip }
        }
        return nil
    }
}

struct StreamLabView: View {
    @Environment(Rig.self) private var rig
    @Environment(StreamLab.self) private var lab

    var body: some View {
        @Bindable var lab = lab
        VStack(alignment: .leading, spacing: 14) {
            VStack(alignment: .leading, spacing: 4) {
                Text("1080p Livestream Experiment").font(.title3.weight(.semibold))
                Text("The camera leaves its own Wi-Fi, joins the network below, and streams 1080p to this Mac. Nod's normal view disconnects while it runs. Use a network this Mac is also on.")
                    .font(.callout)
                    .foregroundStyle(.secondary)
                    .fixedSize(horizontal: false, vertical: true)
            }

            Form {
                TextField("Wi-Fi network", text: $lab.ssid)
                SecureField("Wi-Fi password", text: $lab.password, prompt: Text("Sent to the camera only; not saved"))
                TextField("This Mac's address", text: $lab.address)
                Picker("Bitrate", selection: $lab.megabits) {
                    ForEach([4.0, 8.0, 12.0, 20.0], id: \.self) { Text("\(Int($0)) Mb/s").tag($0) }
                }
                Toggle("HEVC (off for H.264)", isOn: $lab.hevc)
            }
            .formStyle(.columns)
            .disabled(lab.isRunning || lab.isBusy)

            HStack {
                Button(lab.isRunning ? "Stop" : "Start Stream") { lab.isRunning ? lab.stop() : lab.start(rig: rig) }
                    .buttonStyle(.glassProminent)
                    .tint(lab.isRunning ? .red : Color.nodCoral)
                    .disabled(lab.isRunning ? lab.isBusy : !lab.canStart)
                if lab.isBusy { ProgressView().controlSize(.small) }
                Spacer()
                if lab.isRunning {
                    Text("Pan / tilt over Bluetooth").font(.caption).foregroundStyle(.secondary)
                    HoldPad(stick: $lab.stick)
                }
            }

            ScrollViewReader { proxy in
                ScrollView {
                    VStack(alignment: .leading, spacing: 3) {
                        ForEach(Array(lab.log.enumerated()), id: \.offset) { index, line in
                            Text(line).font(.system(size: 11, design: .monospaced)).textSelection(.enabled).id(index)
                        }
                    }
                    .frame(maxWidth: .infinity, alignment: .leading)
                    .padding(8)
                }
                .frame(height: 150)
                .background(.black.opacity(0.25), in: RoundedRectangle(cornerRadius: 8))
                .onChange(of: lab.log.count) { _, count in proxy.scrollTo(count - 1) }
            }
        }
        .padding(20)
        .frame(width: 520)
    }
}

/// Four press-and-hold arrows.
private struct HoldPad: View {
    @Binding var stick: CGVector

    var body: some View {
        HStack(spacing: 4) {
            arrow("arrow.left", CGVector(dx: -1, dy: 0))
            VStack(spacing: 4) {
                arrow("arrow.up", CGVector(dx: 0, dy: 1))
                arrow("arrow.down", CGVector(dx: 0, dy: -1))
            }
            arrow("arrow.right", CGVector(dx: 1, dy: 0))
        }
    }

    private func arrow(_ symbol: String, _ direction: CGVector) -> some View {
        Image(systemName: symbol)
            .frame(width: 30, height: 24)
            .background(.quaternary, in: RoundedRectangle(cornerRadius: 6))
            .gesture(DragGesture(minimumDistance: 0)
                .onChanged { _ in stick = direction }
                .onEnded { _ in stick = .zero })
    }
}
