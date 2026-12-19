import RigKit
import SwiftUI

/// The rig at a glance: the a7 V's picture, the record button, the two cameras, then what they
/// disagree on, then zoom. Turned sideways, the picture fills the screen.
///
/// On a wide portrait screen (iPhone Duo opened and stood upright on the rig) everything you
/// work with fits in one screen: the picture across the top, then one row with the take,
/// zoom and record, then the two cameras stacked beside what they disagree on.
struct RigView: View {
    @ObservedObject var rig: Rig
    @ObservedObject var wifi: SonyWiFi
    @ObservedObject var pocketWiFi: PocketWiFi
    @State private var finding = false
    @State private var path: [Screen] = []
    /// The full-screen monitor: on when the phone turns sideways on the main screen, or from the
    /// expand button; off from its close button, or when the phone turns upright.
    @State private var monitor = false
    @State private var sideways = false
    @AppStorage("rig.monitor.source") private var source = MonitorSource.sony

    enum Screen: Hashable { case sony, pocket }
    /// The window's size (keyboard and all), for the Duo's two-column layout.
    @State private var size = CGSize.zero
    /// Portrait with room for two columns: the opened Duo (669 pt wide), not a phone (≤ 440).
    private var wide: Bool { !sideways && size.width >= 560 }

    var body: some View {
        ZStack {
            portrait
            if monitor {
                LandscapeMonitor(rig: rig, wifi: wifi, pocketWiFi: pocketWiFi, source: $source) { monitor = false }
                    .transition(.opacity)
            }
        }
        // Sideways is the window's shape, not the size class, and not shrunk by the keyboard: a
        // keyboard on a settings screen, or a foldable's wide inner screen, isn't a turn.
        .background {
            GeometryReader { geo in
                Color.clear.onChange(of: geo.size, initial: true) { _, window in
                    size = window
                    sideways = window.width > window.height * 1.25
                }
            }
            .ignoresSafeArea()
        }
        .onChange(of: sideways) { _, wide in monitor = wide && path.isEmpty && !finding }
        .animation(.easeInOut(duration: 0.25), value: monitor)
        .sensoryFeedback(trigger: rig.rolling) { _, rolling in rolling ? .start : .stop }
        .sensoryFeedback(trigger: rig.driftIDs) { old, new in new.count > old.count ? .warning : nil }
    }

    private var portrait: some View {
        NavigationStack(path: $path) {
            ScrollView {
                Group {
                    if wide { opened } else { phone }
                }
                .padding(.horizontal, wide ? 20 : 16)
                .padding(.bottom, 24)
                .animation(.smooth, value: rig.alert)
                .animation(.smooth, value: rig.sonyReady)
                .animation(.smooth, value: wifi.connected)
            }
            .defaultScrollAnchor(ProcessInfo.processInfo.arguments.contains("--demo-bottom") ? .bottom : .top)
            .background(Ambient(rolling: rig.rolling))
            .navigationTitle("Rig")
            .navigationBarTitleDisplayMode(.inline)
            .navigationDestination(for: Screen.self) { screen in
                switch screen {
                case .sony: SonySettingsView(rig: rig, wifi: wifi)
                case .pocket: PocketWiFiSettingsView(rig: rig, pocketWiFi: pocketWiFi)
                }
            }
            .toolbar {
                ToolbarItem(placement: .topBarTrailing) {
                    Button("Add a camera", systemImage: "plus") {
                        rig.scan()
                        finding = true
                    }
                }
            }
            .sheet(isPresented: $finding, onDismiss: { rig.hub.stopScan() }) {
                FindView(rig: rig)
                    .presentationDetents([.medium, .large])
            }
        }
    }

    /// An iPhone in portrait: one column, scrolled.
    private var phone: some View {
        VStack(spacing: 28) {
            alertBanner
            VStack(spacing: 14) {
                preview
                if wifi.connected { ExposureStrip(wifi: wifi) }
                RollBar(rig: rig)
            }
            .padding(.top, 8)
            GlassEffectContainer(spacing: 12) {
                HStack(alignment: .top, spacing: 12) {
                    sonyCard
                    pocketCard
                }
                .buttonStyle(.plain)
            }
            SyncPanel(rig: rig, wifi: wifi)
            footer
        }
    }

    /// The opened Duo, upright: the picture full width, take · zoom · record in one row within
    /// reach, then the cameras beside what they disagree on. The footer is the only thing below.
    private var opened: some View {
        VStack(spacing: 14) {
            alertBanner
            VStack(spacing: 10) {
                preview
                if wifi.connected { ExposureStrip(wifi: wifi) }
            }
            .padding(.top, 8)
            RollBar(rig: rig, wide: true)
            HStack(alignment: .top, spacing: 12) {
                GlassEffectContainer(spacing: 12) {
                    VStack(spacing: 12) {
                        sonyCard
                        pocketCard
                    }
                    .buttonStyle(.plain)
                }
                .containerRelativeFrame(.horizontal) { width, _ in (width - 52) * 0.42 }
                SyncPanel(rig: rig, wifi: wifi)
                    .fixedSize(horizontal: false, vertical: true)
            }
            footer
        }
    }

    @ViewBuilder private var alertBanner: some View {
        if let alert = rig.alert {
            AlertBanner(text: alert) { withAnimation { rig.dismissAlert() } }
                .transition(.move(edge: .top).combined(with: .opacity))
        }
    }

    /// The picture, with W and T on it and a button to go full screen.
    private var preview: some View {
        Monitor(rig: rig, wifi: wifi, feed: wifi.feed, pocketWiFi: pocketWiFi, source: $source)
            .aspectRatio(16 / 9, contentMode: .fit)
            .overlay(alignment: .topTrailing) {
                Button("Full screen", systemImage: "arrow.up.left.and.arrow.down.right") { monitor = true }
                    .labelStyle(.iconOnly)
                    .font(.subheadline.weight(.semibold))
                    .padding(9)
                    .glassEffect(.regular.interactive(), in: .circle)
                    .padding(10)
            }
    }

    private var sonyCard: some View {
        NavigationLink(value: Screen.sony) {
            CameraCard(camera: .sony(rig: rig, wifi: wifi), compact: wide)
        }
        .contextMenu { sonyMenu }
    }

    private var pocketCard: some View {
        NavigationLink(value: Screen.pocket) {
            CameraCard(camera: .pocket(rig: rig, wifi: pocketWiFi), compact: wide)
        }
        .contextMenu { pocketMenu }
    }

    @ViewBuilder private var sonyMenu: some View {
        Button("Press record on the a7 V only", systemImage: "record.circle") { rig.pressSonyRecord() }
            .disabled(!rig.sonyReady)
    }

    @ViewBuilder private var pocketMenu: some View {
        Button("Start the Pocket only", systemImage: "record.circle") { rig.pocketRecord(true) }
        Button("Stop the Pocket", systemImage: "stop.circle") { rig.pocketRecord(false) }
        Divider()
        Button("Pair again", systemImage: "arrow.triangle.2.circlepath") { rig.hub.pocket.repair() }
    }

    private var footer: some View {
        VStack(spacing: 0) {
            Toggle(isOn: $rig.relayOn) {
                VStack(alignment: .leading, spacing: 2) {
                    Text("Pocket follows the a7 V")
                    Text("Works in the background and with the phone locked.")
                        .font(.footnote).foregroundStyle(.secondary)
                }
            }
            .padding(.vertical, 12)
            Divider()
            NavigationLink { LogView(rig: rig) } label: {
                HStack {
                    Label("Log", systemImage: "text.alignleft")
                    Spacer()
                    Text(rig.bluetooth).foregroundStyle(.secondary).font(.subheadline)
                    Image(systemName: "chevron.right").font(.footnote.weight(.semibold)).foregroundStyle(.tertiary)
                }
                .padding(.vertical, 12)
                .contentShape(Rectangle())
            }
            .buttonStyle(.plain)
        }
        .padding(.horizontal, 16)
        .glassEffect(.regular, in: .rect(cornerRadius: 22))
    }
}

// MARK: - Roll

/// The take clock and what the record button will do, beside the button.
struct RollBar: View {
    @ObservedObject var rig: Rig
    /// The opened Duo: a bigger clock and button, read and hit from behind the rig, with the
    /// zoom rocker between them.
    var wide = false

    var body: some View {
        HStack(alignment: .center, spacing: wide ? 20 : 16) {
            VStack(alignment: .leading, spacing: 4) {
                clock
                caption
            }
            .fixedSize()
            Spacer(minLength: 0)
            RecordButton(rolling: rig.rolling, enabled: rig.canRoll, size: wide ? 96 : 76) { rig.roll() }
                .accessibilityHint(rig.sonyReady ? "Records on the a7 V; the Pocket follows." : "")
        }
        .padding(.horizontal, 6)
    }

    private var clockSize: CGFloat { wide ? 40 : 34 }

    @ViewBuilder private var clock: some View {
        if let started = rig.rollStarted {
            TimelineView(.periodic(from: started, by: 1)) { context in
                Text(Self.clock(context.date.timeIntervalSince(started)))
                    .font(.readout(clockSize))
                    .foregroundStyle(Color.tally)
                    .contentTransition(.numericText())
            }
            .accessibilityLabel("Rolling")
        } else {
            Text("00:00:00")
                .font(.readout(clockSize))
                .foregroundStyle(.quaternary)
                .accessibilityHidden(true)
        }
    }

    private var caption: some View {
        Group {
            if !rig.canRoll {
                Text("Turn on a camera, or add one with +.")
            } else if rig.rolling, rig.sonyRecording != rig.pocketRecording {
                Text(rig.sonyRecording == true ? "Only the a7 V is rolling" : "Only the Pocket is rolling")
                    .foregroundStyle(Color.drift)
            } else if rig.rolling {
                Text("Rolling")
            } else {
                Text(rig.sonyReady && rig.relayOn ? "Rolls the a7 V and the Pocket" : "Ready")
            }
        }
        .font(.subheadline)
        .foregroundStyle(.secondary)
    }

    static func clock(_ seconds: TimeInterval) -> String {
        let s = max(0, Int(seconds))
        return String(format: "%02d:%02d:%02d", s / 3600, s / 60 % 60, s % 60)
    }
}

/// A faint red wash at the top of the screen while anything rolls, so the state reads from
/// across the room.
private struct Ambient: View {
    let rolling: Bool

    var body: some View {
        ZStack {
            Color(.systemGroupedBackground)
            RadialGradient(colors: [Color.tally.opacity(rolling ? 0.22 : 0), .clear],
                           center: .init(x: 0.5, y: 0.12), startRadius: 0, endRadius: 360)
                .animation(.easeInOut(duration: 0.6), value: rolling)
        }
        .ignoresSafeArea()
    }
}

// MARK: - Cameras

/// What a camera card shows, worked out from the links.
struct CameraState {
    enum Shape { case big, small }

    struct Part {
        let text: String
        var differs = false
    }

    let name: String
    let shape: Shape
    let status: String
    let lamp: Color
    /// Frame rate and size; a part that differs from the other camera is called out.
    let readout: [Part]
    let battery: Int?
    let bluetooth: Bool
    let wifi: Bool
    /// Connected over USB-C: shown only then, in place of Wi-Fi's place in the row.
    var usb = false
    /// Something to do, when the camera needs it.
    let note: String?

    static func sony(rig: Rig, wifi: SonyWiFi) -> CameraState {
        let fps = wifi.properties[SonyCode.frameRate].flatMap { SonyValues.framesPerSecond[$0.value] }
        let format = wifi.properties[SonyCode.movieFormat].flatMap { SonyValues.movieFormat[$0.value] }
        let battery = wifi.properties[SonyCode.batteryPercent].map { Int($0.value) }.flatMap { (0...100).contains($0) ? $0 : nil }
        let status: String
        let lamp: Color
        if rig.sonyRecording == true {
            (status, lamp) = ("Rolling", .tally)
        } else if rig.sonyReady || wifi.connected {
            (status, lamp) = ("Standing by", .cue)
        } else if wifi.searching {
            (status, lamp) = ("Looking on Wi-Fi", .secondary)
        } else if wifi.wantsConnection, !wifi.notFound {
            // Known over Wi-Fi: Rig reconnects a moment after launch, Bluetooth pairing or not.
            (status, lamp) = ("Connecting", .secondary)
        } else if !rig.paired.contains(.sony), !wifi.wantsConnection {
            (status, lamp) = ("Not paired: tap to pair", .drift)
        } else {
            (status, lamp) = ("Off or out of range", .secondary)
        }
        let fpsDiffers = rig.driftIDs.contains("fps")
        let readout = [fps.map { Part(text: "\($0)p", differs: fpsDiffers) },
                       format.map { Part(text: $0.contains("4K") ? "4K" : "HD") }].compactMap { $0 }
        return CameraState(name: "a7 V", shape: .big, status: status, lamp: lamp, readout: readout, battery: battery,
                           bluetooth: rig.sonyReady, wifi: wifi.connected && !wifi.overUSB, usb: wifi.overUSB,
                           note: !rig.sonyReady && wifi.connected ? "Pair its Bluetooth so the Pocket follows its button"
                                : rig.sonyReady && !wifi.connected && !wifi.searching ? "Settings need Wi-Fi" : nil)
    }

    static func pocket(rig: Rig, wifi: PocketWiFi) -> CameraState {
        let status: String
        let lamp: Color
        var note: String?
        switch (rig.pocketRecording == true, rig.pocketStage, wifi.isConnected) {
        case (true, _, _): (status, lamp) = ("Rolling", .tally)
        case (_, _, true): (status, lamp) = ("Standing by", .cue)
        case (_, .waking, _): (status, lamp) = ("Reconnecting", .drift)
        case (_, .connectedDUML, _), (_, .connected, _):
            (status, lamp) = ("Joining Wi-Fi", .drift)
            note = rig.pocketWiFiNote == nil ? (wifi.ssid.isEmpty ? "Tap to put it on Wi-Fi" : "Not on Wi-Fi yet") : nil
        case (_, .waitingForApproval, _): (status, lamp) = ("Accept on the Pocket", .drift)
        case (_, .discovering, _), (_, .requesting, _): (status, lamp) = ("Connecting", .secondary)
        case (_, .rejected, _): (status, lamp) = ("Pairing refused", .tally)
        case (_, .idle, _):
            if !rig.paired.contains(.pocket) {
                (status, lamp) = ("Not paired: tap to pair", .drift)
            } else if rig.pocketHangUps >= 2 {
                (status, lamp) = ("Another phone has it", .drift)
            } else {
                (status, lamp) = ("Off or out of range", .secondary)
            }
        }
        let fpsDiffers = rig.driftIDs.contains("fps")
        let readout = rig.pocket.map { pocket in
            [pocket.framesPerSecond.map { Part(text: "\($0)p", differs: fpsDiffers) },
             RigSync.pocketResolution[pocket.resolution].map { Part(text: $0) }].compactMap { $0 }
        } ?? []
        return CameraState(name: "Pocket 4", shape: .small, status: status, lamp: lamp, readout: readout,
                           battery: rig.pocketBattery, bluetooth: rig.pocketConnected, wifi: wifi.isConnected, note: note)
    }
}

struct CameraCard: View {
    let camera: CameraState
    /// Short, for the opened Duo where two cards stack: the links and battery share the
    /// readout's row instead of a row of their own.
    var compact = false

    var body: some View {
        VStack(alignment: .leading, spacing: compact ? 8 : 10) {
            HStack(spacing: 8) {
                Text(camera.name).font(.headline)
                Spacer(minLength: 0)
                Image(systemName: "chevron.right").font(.caption.weight(.semibold)).foregroundStyle(.tertiary)
            }
            Tally(text: camera.status, color: camera.lamp)
            if compact {
                HStack(alignment: .lastTextBaseline, spacing: 10) {
                    readout
                    Spacer(minLength: 0)
                    links
                }
            } else {
                readout
            }
            if let note = camera.note {
                Text(note).font(.footnote).foregroundStyle(.secondary).fixedSize(horizontal: false, vertical: true)
            }
            if !compact {
                Spacer(minLength: 0)
                links
            }
        }
        .padding(14)
        .frame(maxWidth: .infinity, minHeight: compact ? 0 : 168, alignment: .topLeading)
        .glassEffect(.regular.interactive(), in: .rect(cornerRadius: 22))
        .accessibilityElement(children: .combine)
    }

    private var readout: some View {
        HStack(spacing: 10) {
            if camera.readout.isEmpty { Text("--").foregroundStyle(.quaternary) }
            ForEach(camera.readout, id: \.text) { part in
                Text(part.text).foregroundStyle(part.differs ? Color.drift : .primary)
            }
        }
        .font(.readout(22))
        .lineLimit(1)
        .minimumScaleFactor(0.7)
    }

    /// Bluetooth, Wi-Fi, then the battery: on their own row, or after the readout when compact.
    private var links: some View {
        HStack(spacing: 10) {
            link("dot.radiowaves.left.and.right", on: camera.bluetooth, label: "Bluetooth")
            if camera.usb {
                link("cable.connector", on: true, label: "USB")
            } else {
                link("wifi", on: camera.wifi, label: "Wi-Fi")
            }
            if !compact { Spacer(minLength: 0) }
            if let battery = camera.battery {
                Label("\(battery)%", systemImage: Self.battery(battery))
                    .labelStyle(.titleAndIcon)
                    .foregroundStyle(battery < 15 ? Color.tally : .secondary)
                    .accessibilityLabel("Battery \(battery) percent")
            }
        }
        .font(.footnote)
        .fixedSize()
    }

    private func link(_ symbol: String, on: Bool, label: String) -> some View {
        Image(systemName: symbol)
            .foregroundStyle(on ? AnyShapeStyle(.primary) : AnyShapeStyle(.quaternary))
            .accessibilityLabel("\(label) \(on ? "connected" : "not connected")")
    }

    static func battery(_ percent: Int) -> String {
        switch percent {
        case ..<13: "battery.0percent"
        case ..<38: "battery.25percent"
        case ..<63: "battery.50percent"
        case ..<88: "battery.75percent"
        default: "battery.100percent"
        }
    }
}

/// One lens of the mark, for a camera's name: the big one is the a7 V, the small one the Pocket.
struct LensGlyph: View {
    let shape: CameraState.Shape

    var body: some View {
        let size: CGFloat = shape == .big ? 16 : 11
        ZStack {
            Circle().fill(.primary)
            Circle().fill(.secondary).padding(size * 0.18)
        }
        .frame(width: size, height: size)
        .frame(width: 16, height: 16)
        .accessibilityHidden(true)
    }
}

// MARK: - Alert

struct AlertBanner: View {
    let text: String
    let dismiss: () -> Void

    var body: some View {
        HStack(alignment: .top, spacing: 12) {
            Image(systemName: "exclamationmark.triangle.fill").foregroundStyle(Color.tally)
            Text(text).font(.subheadline.weight(.medium)).frame(maxWidth: .infinity, alignment: .leading)
            Button("Dismiss", systemImage: "xmark", action: dismiss)
                .labelStyle(.iconOnly)
                .font(.footnote.weight(.bold))
                .foregroundStyle(.secondary)
        }
        .padding(14)
        .glassEffect(.regular.tint(.tally.opacity(0.18)), in: .rect(cornerRadius: 18))
    }
}

// MARK: - Finding cameras

/// Cameras seen over Bluetooth. Pick one as the a7 V and one as the Pocket; Rig reconnects to
/// them from then on.
struct FindView: View {
    @ObservedObject var rig: Rig
    @Environment(\.dismiss) private var dismiss

    var body: some View {
        NavigationStack {
            List {
                Section {
                    if rig.found.isEmpty {
                        HStack(spacing: 12) {
                            ProgressView()
                            Text("Looking for cameras nearby").foregroundStyle(.secondary)
                        }
                    }
                    ForEach(rig.found) { found in
                        Button {
                            rig.use(found)
                            dismiss()
                        } label: {
                            HStack(spacing: 14) {
                                LensGlyph(shape: found.kind == .sony ? .big : .small)
                                VStack(alignment: .leading, spacing: 2) {
                                    Text(found.name).font(.body.weight(.medium))
                                    Text(found.detail).font(.footnote).foregroundStyle(.secondary)
                                }
                                Spacer()
                                Image(systemName: "cellularbars", variableValue: Self.signal(found.rssi))
                                    .foregroundStyle(.secondary)
                                    .accessibilityLabel("Signal \(found.rssi) dBm")
                            }
                        }
                        .tint(.primary)
                    }
                } footer: {
                    Text("""
                    a7 V: Menu › Network › Bluetooth, turn on Bluetooth Function and Bluetooth Rmt Ctrl, \
                    then Pairing. Pocket 4: accept the request on its screen the first time.
                    """)
                }
            }
            .navigationTitle("Add a camera")
            .navigationBarTitleDisplayMode(.inline)
            .toolbar { Button("Done") { dismiss() } }
        }
    }

    /// −90 dBm is the edge of range, −50 right beside it.
    static func signal(_ rssi: Int) -> Double {
        min(1, max(0, Double(rssi + 90) / 40))
    }
}
