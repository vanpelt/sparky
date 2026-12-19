import RigKit
import SwiftUI

/// Which camera the monitor shows.
enum MonitorSource: String {
    case sony, pocket
}

/// A camera's picture, like a field monitor: always black, with a red frame while it rolls.
/// The a7 V's: tap to focus there, touch and hold then slide to zoom. The Pocket's: drag to turn
/// the gimbal. With no picture it shows the mark instead, and what would bring the picture.
struct Monitor: View {
    @ObservedObject var rig: Rig
    @ObservedObject var wifi: SonyWiFi
    @ObservedObject var feed: LiveFeed
    @ObservedObject var pocketWiFi: PocketWiFi
    @Binding var source: MonitorSource
    /// Landscape: the picture fills the screen and the corners round off with it.
    var fullScreen = false

    /// Where the last tap focused, 0…1 across the picture, so it survives rotating.
    @State private var focusPoint: CGPoint?
    /// The camera is holding a touch point (autofocus), until it's let go.
    @State private var pinned = false
    @State private var lastTap = Date.distantPast

    private var cameraTracking: [Int64?] {
        [wifi.properties[0xD285]?.value, wifi.properties[0xD19F]?.value]
    }
    @State private var tapCount = 0

    var body: some View {
        ZStack(alignment: .topLeading) {
            switch source {
            case .sony: sony
            case .pocket: PocketMonitor(rig: rig, pocketWiFi: pocketWiFi, picture: rig.pocketPicture)
            }
            // In full screen the close button has the corner: the picker goes top centre.
            SourcePicker(source: $source)
                .padding(fullScreen ? 12 : 10)
                .frame(maxWidth: .infinity, alignment: fullScreen ? .top : .leading)
        }
        .environment(\.colorScheme, .dark)
        .clipShape(.rect(cornerRadius: fullScreen ? 0 : 22))
        .overlay {
            RoundedRectangle(cornerRadius: fullScreen ? 0 : 22)
                .strokeBorder(Color.tally, lineWidth: shownRolling ? 3 : 0)
                .ignoresSafeArea()
                .animation(.easeOut(duration: 0.2), value: shownRolling)
        }
        .modifier(WatchesFeed(active: source == .sony) { wifi.watch($0) })
        .modifier(WatchesFeed(active: source == .pocket) { on in
            if on { rig.resetPocketPictureWatch() }
            pocketWiFi.watchVideo(on)
        })
    }

    private var shownRolling: Bool { (source == .sony ? rig.sonyRecording : rig.pocketRecording) == true }

    private var sony: some View {
        GeometryReader { box in
            let area = pictureArea(in: box.size)
            ZStack(alignment: .topLeading) {
                Color.black
                if let frame = feed.frame {
                    Image(uiImage: frame)
                        .resizable()
                        .frame(width: area.width, height: area.height)
                        .position(x: area.midX, y: area.midY)
                        .accessibilityLabel("The a7 V's picture")
                        .accessibilityHint("Double-tap to focus in the middle.")
                } else {
                    IdleScreen(rig: rig, wifi: wifi, pocketWiFi: pocketWiFi)
                        .frame(width: box.size.width, height: box.size.height)
                }
                if let focusPoint, feed.frame != nil {
                    FocusMark(pinned: pinned, tap: tapCount) { release() }
                        .position(x: area.minX + focusPoint.x * area.width, y: area.minY + focusPoint.y * area.height)
                }
                if feed.frame != nil {
                    if wifi.properties[SonyCode.focusMode]?.value == SonyValues.manualFocus {
                        FocusNudges(wifi: wifi).frame(width: area.width, height: area.height).offset(x: area.minX, y: area.minY)
                    }
                    Stalled(arrived: feed.arrived).frame(width: box.size.width, height: box.size.height)
                }
            }
            .contentShape(Rectangle())
            .onTapGesture { location in tapped(location, area: area) }
            .overlay(alignment: .bottom) {
                // Full screen: above the exposure strip, and clear of the record button.
                if rig.sonyReady {
                    ZoomButtons(rig: rig)
                        .padding(.horizontal, fullScreen ? 24 : 12)
                        .padding(.leading, fullScreen ? 8 : 0)
                        .padding(.trailing, fullScreen ? 84 : 0)
                        .padding(.bottom, fullScreen ? 64 : 12)
                }
            }
            .accessibilityAction(named: "Focus in the middle") { focus(at: CGPoint(x: 0.5, y: 0.5)) }
        }
        .onChange(of: wifi.connected) { _, connected in
            if !connected { focusPoint = nil }
        }
        // The camera doesn't say where its own touch-tracking point is, only that tracking
        // changed (D285, D19F). Changed well after Rig's own tap means a touch on the camera
        // moved it: the mark here would be stale, so it goes.
        .onChange(of: cameraTracking) {
            guard focusPoint != nil, Date().timeIntervalSince(lastTap) > 1.5 else { return }
            withAnimation { focusPoint = nil }
        }
    }

    /// The frame, fitted inside the box. Before the first frame, assume 16:9.
    private func pictureArea(in size: CGSize) -> CGRect {
        let picture = feed.frame?.size ?? CGSize(width: 16, height: 9)
        guard picture.width > 0, picture.height > 0 else { return CGRect(origin: .zero, size: size) }
        let scale = min(size.width / picture.width, size.height / picture.height)
        let width = picture.width * scale, height = picture.height * scale
        return CGRect(x: (size.width - width) / 2, y: (size.height - height) / 2, width: width, height: height)
    }

    private func tapped(_ location: CGPoint, area: CGRect) {
        guard feed.frame != nil, area.contains(location) else { return }
        focus(at: CGPoint(x: (location.x - area.minX) / area.width, y: (location.y - area.minY) / area.height))
    }

    private func focus(at point: CGPoint) {
        guard feed.frame != nil else { return }
        let manual = wifi.properties[SonyCode.focusMode]?.value == SonyValues.manualFocus
        withAnimation(.snappy) {
            focusPoint = point
            lastTap = Date()
            pinned = !manual
            tapCount += 1
        }
        wifi.focus(x: point.x, y: point.y)
        // In manual focus the camera goes back to MF after the tap, so the mark goes too.
        if manual {
            let tap = tapCount
            DispatchQueue.main.asyncAfter(deadline: .now() + 1.6) {
                if tapCount == tap { withAnimation { focusPoint = nil } }
            }
        }
    }

    private func release() {
        wifi.releaseFocus()
        withAnimation { focusPoint = nil }
    }
}

/// Where a tap focused: square brackets that settle onto the point, like the Camera app's. A
/// point the camera holds stays, with a button to let it go.
private struct FocusMark: View {
    let pinned: Bool
    let tap: Int
    let release: () -> Void
    @State private var settled = false

    var body: some View {
        ZStack(alignment: .topTrailing) {
            Brackets()
                .stroke(.white, style: StrokeStyle(lineWidth: 1.5, lineCap: .round))
                .frame(width: 64, height: 64)
                .shadow(color: .black.opacity(0.5), radius: 2)
                .scaleEffect(settled ? 1 : 1.35)
                .opacity(settled && pinned ? 0.85 : 1)
            if pinned {
                Button("Let go of the focus point", systemImage: "xmark", action: release)
                    .labelStyle(.iconOnly)
                    .font(.caption2.weight(.bold))
                    .foregroundStyle(.white)
                    .frame(width: 22, height: 22)
                    .glassEffect(.regular.interactive(), in: .circle)
                    .offset(x: 16, y: -16)
            }
        }
        .onAppear(perform: settle)
        .onChange(of: tap) { settle() }
        .sensoryFeedback(.impact(weight: .light), trigger: tap)
    }

    private func settle() {
        settled = false
        withAnimation(.spring(response: 0.3, dampingFraction: 0.6)) { settled = true }
    }

    struct Brackets: Shape {
        func path(in rect: CGRect) -> Path {
            let arm = rect.width * 0.28
            var path = Path()
            for (corner, dx, dy) in [(CGPoint(x: rect.minX, y: rect.minY), 1.0, 1.0), (CGPoint(x: rect.maxX, y: rect.minY), -1.0, 1.0),
                                     (CGPoint(x: rect.minX, y: rect.maxY), 1.0, -1.0), (CGPoint(x: rect.maxX, y: rect.maxY), -1.0, -1.0)] {
                path.move(to: CGPoint(x: corner.x + dx * arm, y: corner.y))
                path.addLine(to: corner)
                path.addLine(to: CGPoint(x: corner.x, y: corner.y + dy * arm))
            }
            return path
        }
    }
}

/// A picture that has stopped moving looks just like a live one, so say so.
private struct Stalled: View {
    let arrived: Date
    var waitingFor = "the a7 V"

    var body: some View {
        TimelineView(.periodic(from: .now, by: 1)) { context in
            if context.date.timeIntervalSince(arrived) > 2.5 {
                Label("Waiting for \(waitingFor)", systemImage: "hourglass")
                    .font(.footnote.weight(.semibold))
                    .padding(.horizontal, 12)
                    .padding(.vertical, 7)
                    .glassEffect(.regular, in: .capsule)
                    .frame(maxWidth: .infinity, maxHeight: .infinity)
            }
        }
        .allowsHitTesting(false)
    }
}

/// The monitor with no picture: the mark, lit by what's rolling, and what would bring the picture.
private struct IdleScreen: View {
    @ObservedObject var rig: Rig
    @ObservedObject var wifi: SonyWiFi
    @ObservedObject var pocketWiFi: PocketWiFi

    var body: some View {
        VStack(spacing: 14) {
            RigMark(sony: sonyLamp, pocket: pocketLamp)
                .frame(maxWidth: 136)
            Group {
                if wifi.connected {
                    Label("Starting the picture", systemImage: "camera.aperture")
                } else if wifi.searching {
                    Label("Looking for the a7 V on Wi-Fi", systemImage: "wifi")
                } else {
                    Button("Show the a7 V's picture", systemImage: "wifi") { rig.connectSonyWiFi() }
                        .buttonStyle(.glass)
                }
            }
            .font(.footnote.weight(.medium))
            .foregroundStyle(.white.opacity(0.75))
        }
        .padding()
    }

    private var sonyLamp: RigMark.Lamp {
        rig.sonyRecording == true ? .rolling : (rig.sonyReady || wifi.connected) ? .standby : .off
    }

    private var pocketLamp: RigMark.Lamp {
        rig.pocketRecording == true ? .rolling : (pocketWiFi.isConnected || rig.pocketConnected) ? .standby : .off
    }
}

/// Live view runs while a monitor is on screen and the app is in front.
private struct WatchesFeed: ViewModifier {
    /// Whether this monitor is showing that camera.
    let active: Bool
    let watch: (Bool) -> Void
    @Environment(\.scenePhase) private var phase
    @State private var on = false
    @State private var shown = false

    func body(content: Content) -> some View {
        content
            .onAppear {
                shown = true
                set()
            }
            .onDisappear {
                shown = false
                set()
            }
            .onChange(of: phase) { set() }
            .onChange(of: active) { set() }
    }

    private func set() {
        let want = shown && active && phase == .active
        guard want != on else { return }
        on = want
        watch(want)
    }
}

/// The a7 V's power zoom, over the bottom corners of its picture: hold W to go wide, T to zoom
/// in. Slow to start for small moves, faster after a second. Faint until touched; a tap
/// anywhere else still focuses.
private struct ZoomButtons: View {
    let rig: Rig

    var body: some View {
        HStack {
            ZoomButton(label: "W", direction: -1, rig: rig)
            Spacer()
            ZoomButton(label: "T", direction: 1, rig: rig)
        }
    }
}

private struct ZoomButton: View {
    let label: String
    let direction: Double
    let rig: Rig
    @State private var held = false
    @State private var pull: CGFloat = 0

    /// How far a finger slides off the button for full speed (the fastest the camera takes).
    private let reach: CGFloat = 90
    /// Where the zoom starts: slowish.
    private let gentle = 0.3

    var body: some View {
        Text(label)
            .font(.readout(17))
            .foregroundStyle(.white.opacity(held ? 1 : 0.5))
            .frame(width: 52, height: 52)
            .background(.black.opacity(held ? 0.45 : 0.15), in: .circle)
            .overlay(Circle().strokeBorder(.white.opacity(held ? 0.8 : 0.25), lineWidth: 1))
            .overlay {
                // How fast: a ring that fills as the finger slides away.
                if held {
                    Circle()
                        .trim(from: 0, to: speed(for: pull))
                        .stroke(.white, style: StrokeStyle(lineWidth: 3, lineCap: .round))
                        .rotationEffect(.degrees(-90))
                        .padding(-5)
                }
            }
            .contentShape(.circle)
            .highPriorityGesture(
                DragGesture(minimumDistance: 0)
                    .onChanged { value in
                        if !held { held = true }
                        pull = hypot(value.translation.width, value.translation.height)
                        rig.zoom(direction * speed(for: pull))
                    }
                    .onEnded { _ in
                        held = false
                        pull = 0
                        rig.zoomRelease()
                    }
            )
            .sensoryFeedback(.impact(weight: .light), trigger: held)
            .accessibilityElement()
            .accessibilityLabel(direction > 0 ? "Zoom in" : "Zoom out")
            .accessibilityAddTraits(.isButton)
            .accessibilityAction {
                rig.zoom(direction * gentle)
                DispatchQueue.main.asyncAfter(deadline: .now() + 0.4) { rig.zoomRelease() }
            }
    }

    /// Slow on the button; faster the further the finger slides off it, in any direction.
    private func speed(for pull: CGFloat) -> Double {
        gentle + (1 - gentle) * Double(min(max(pull - 10, 0) / reach, 1))
    }
}

// MARK: - Choosing the camera

/// a7 V | Pocket, over the picture's corner.
private struct SourcePicker: View {
    @Binding var source: MonitorSource

    var body: some View {
        HStack(spacing: 2) {
            chip("a7 V", .sony)
            chip("Pocket", .pocket)
        }
        .padding(3)
        .glassEffect(.regular, in: .capsule)
        .sensoryFeedback(.selection, trigger: source)
    }

    private func chip(_ title: String, _ value: MonitorSource) -> some View {
        Button {
            withAnimation(.snappy(duration: 0.2)) { source = value }
        } label: {
            Text(title)
                .font(.footnote.weight(.semibold))
                .padding(.horizontal, 10)
                .padding(.vertical, 5)
                .foregroundStyle(source == value ? Color.black : .white)
                .background(source == value ? Color.white : .clear, in: .capsule)
        }
        .buttonStyle(.plain)
        .accessibilityAddTraits(source == value ? .isSelected : [])
    }
}

// MARK: - The Pocket's picture

/// The Pocket's live view over Wi-Fi. Drag anywhere and a stick appears under the finger: pull
/// it the way the gimbal should turn, further for faster (Nod's look-around).
private struct PocketMonitor: View {
    @ObservedObject var rig: Rig
    @ObservedObject var pocketWiFi: PocketWiFi
    @ObservedObject var picture: PocketPicture
    @State private var anchor: CGPoint?
    @State private var pull = CGSize.zero
    private let reach: CGFloat = 110

    var body: some View {
        ZStack {
            Color.black
            // Live view starts the Pocket a new session: "Connecting" for a moment is expected.
            if pocketWiFi.isConnected || pocketWiFi.stage == .connecting {
                PocketPictureView(picture: picture)
                if picture.size == nil || !pocketWiFi.isConnected {
                    VStack(spacing: 10) {
                        ProgressView()
                        Text("Starting the Pocket's picture…").font(.footnote)
                    }
                    .foregroundStyle(.white.opacity(0.8))
                } else if rig.pocketPictureLost {
                    Label(rig.pocketRecording == true ? "Picture lost; it comes back after the take" : "Picture lost. Getting it back…",
                          systemImage: "arrow.triangle.2.circlepath")
                        .font(.footnote.weight(.semibold))
                        .padding(.horizontal, 12)
                        .padding(.vertical, 7)
                        .glassEffect(.regular, in: .capsule)
                } else {
                    Stalled(arrived: picture.arrived, waitingFor: "the Pocket")
                }
                lookAround
            } else {
                VStack(spacing: 8) {
                    Image(systemName: "wifi.exclamationmark").font(.title2)
                    Text(rig.pocketConnected ? "The Pocket isn't on Wi-Fi yet" : "The Pocket is off or out of range")
                        .font(.footnote)
                }
                .foregroundStyle(.white.opacity(0.7))
            }
        }
    }

    private var lookAround: some View {
        ZStack {
            Color.clear
                .contentShape(Rectangle())
                .gesture(
                    DragGesture(minimumDistance: 3)
                        .onChanged { value in
                            if anchor == nil { withAnimation(.snappy(duration: 0.18)) { anchor = value.startLocation } }
                            var t = value.translation
                            let length = hypot(t.width, t.height)
                            if length > reach { t = CGSize(width: t.width / length * reach, height: t.height / length * reach) }
                            pull = t
                            // Fine near the middle, faster towards the edge (Nod's expo curve).
                            // Fine near the middle; the outer fifth of the ring is the gimbal's
                            // top speed.
                            func shape(_ v: Double) -> Double {
                                let c = max(-1, min(1, v / 0.8))
                                return c * pow(abs(c), 0.6)
                            }
                            pocketWiFi.setGimbalSpeed(yaw: shape(t.width / reach), pitch: shape(-t.height / reach))
                        }
                        .onEnded { _ in
                            pocketWiFi.setGimbalSpeed(yaw: 0, pitch: 0)
                            withAnimation(.spring(response: 0.3, dampingFraction: 0.6)) { pull = .zero }
                            withAnimation(.easeOut(duration: 0.25).delay(0.1)) { anchor = nil }
                        }
                )
            if let anchor {
                ZStack {
                    Circle()
                        .strokeBorder(.white.opacity(0.35), lineWidth: 1)
                        .frame(width: reach * 2, height: reach * 2)
                    Path { p in
                        p.move(to: CGPoint(x: reach, y: reach))
                        p.addLine(to: CGPoint(x: reach + pull.width, y: reach + pull.height))
                    }
                    .stroke(.white.opacity(0.5), lineWidth: 2)
                    .frame(width: reach * 2, height: reach * 2)
                    Circle()
                        .fill(.white.opacity(0.9))
                        .frame(width: 26, height: 26)
                        .offset(pull)
                }
                .position(anchor)
                .allowsHitTesting(false)
                .transition(.opacity)
            }
        }
        .accessibilityElement()
        .accessibilityLabel("The Pocket's picture")
        .accessibilityHint("Drag to turn the gimbal.")
    }
}

// MARK: - Exposure

/// The a7 V's exposure and focus, each a menu of what the camera offers right now.
struct ExposureStrip: View {
    @ObservedObject var wifi: SonyWiFi
    /// A column, for the side of the landscape monitor.
    var vertical = false

    private static let shown: [(code: UInt16, title: String)] = [
        (SonyCode.shutter, "Shutter"), (SonyCode.aperture, "Iris"), (SonyCode.iso, "ISO"), (SonyCode.exposure, "EV"),
        (SonyCode.whiteBalance, "WB"), (SonyCode.focusMode, "Focus"),
    ]

    var body: some View {
        let layout = vertical ? AnyLayout(VStackLayout(spacing: 6)) : AnyLayout(HStackLayout(spacing: 6))
        GlassEffectContainer(spacing: 6) {
            layout {
                ForEach(Self.shown, id: \.code) { item in
                    if let property = wifi.properties[item.code] {
                        chip(item.title, property)
                    }
                }
            }
        }
    }

    private func chip(_ title: String, _ property: SonyProperty) -> some View {
        let choices = property.code == SonyCode.exposure ? property.choices.sorted() : property.choices
        return Menu {
            Picker(title, selection: Binding(get: { property.value }, set: { wifi.set(property.code, $0) })) {
                ForEach(choices, id: \.self) { Text(text(property.code, $0)).tag($0) }
            }
        } label: {
            VStack(spacing: 1) {
                Text(title).font(.caption2).foregroundStyle(.secondary)
                Text(text(property.code, property.value))
                    .font(.system(size: vertical ? 14 : 15, weight: .semibold).monospacedDigit())
                    .foregroundStyle(.primary)
                    .lineLimit(1)
                    .minimumScaleFactor(0.7)
            }
            .padding(.horizontal, 4)
            .padding(.vertical, vertical ? 5 : 6)
            .frame(width: vertical ? 68 : nil)
            .frame(maxWidth: vertical ? nil : .infinity)
            .glassEffect(.regular.interactive(), in: .capsule)
        }
        .tint(.primary)
        .disabled(choices.count < 2)
        .accessibilityLabel("\(title) \(text(property.code, property.value))")
    }

    private func text(_ code: UInt16, _ value: Int64) -> String {
        if code == SonyCode.whiteBalance, value == 0x8012, let kelvin = wifi.properties[SonyCode.colorTemp]?.value {
            return "\(kelvin)K"
        }
        return SonyValues.describe(code, value)
    }
}

/// Manual focus, nearer and further, at the top of the picture. Hold to keep turning.
private struct FocusNudges: View {
    let wifi: SonyWiFi

    var body: some View {
        GlassEffectContainer(spacing: 4) {
            HStack(spacing: 4) {
                nudge("Focus nearer", "chevron.left", step: -3)
                Text("MF").font(.caption.weight(.semibold)).foregroundStyle(.white.opacity(0.8)).padding(.horizontal, 4)
                nudge("Focus further", "chevron.right", step: 3)
            }
        }
        .padding(10)
        .frame(maxWidth: .infinity, maxHeight: .infinity, alignment: .top)
    }

    private func nudge(_ label: String, _ symbol: String, step: Int) -> some View {
        Button(label, systemImage: symbol) { wifi.focusStep(step) }
            .labelStyle(.iconOnly)
            .font(.body.weight(.semibold))
            .frame(width: 44, height: 44)
            .glassEffect(.regular.interactive(), in: .circle)
            .buttonRepeatBehavior(.enabled)
    }

}

// MARK: - Record

/// A record button that reads as one at a glance: a ring with a red dot, which squares off
/// while rolling.
struct RecordButton: View {
    let rolling: Bool
    let enabled: Bool
    var size: CGFloat = 76
    let action: () -> Void

    var body: some View {
        Button(action: action) {
            ZStack {
                Circle().strokeBorder(.primary.opacity(enabled ? 0.9 : 0.25), lineWidth: size * 0.055)
                RoundedRectangle(cornerRadius: rolling ? size * 0.09 : size * 0.4)
                    .fill(Color.tally.opacity(enabled ? 1 : 0.35))
                    .frame(width: rolling ? size * 0.38 : size * 0.8, height: rolling ? size * 0.38 : size * 0.8)
            }
            .frame(width: size, height: size)
            .contentShape(Circle())
            .animation(.spring(response: 0.3, dampingFraction: 0.75), value: rolling)
        }
        .buttonStyle(PressStyle())
        .disabled(!enabled)
        .accessibilityLabel(rolling ? "Cut" : "Roll")
    }

    private struct PressStyle: ButtonStyle {
        func makeBody(configuration: Configuration) -> some View {
            configuration.label
                .scaleEffect(configuration.isPressed ? 0.92 : 1)
                .animation(.spring(response: 0.2, dampingFraction: 0.6), value: configuration.isPressed)
        }
    }
}

// MARK: - Landscape

/// Turned sideways, the phone is a monitor: the picture fills the screen, the record button
/// sits under the right thumb, exposure along the bottom, both cameras' state along the top.
struct LandscapeMonitor: View {
    @ObservedObject var rig: Rig
    @ObservedObject var wifi: SonyWiFi
    @ObservedObject var pocketWiFi: PocketWiFi
    @Binding var source: MonitorSource
    /// Back to the rig screen.
    var close: () -> Void

    /// Which side the Dynamic Island is on, turned sideways: controls on that side stay inside
    /// the safe area; on the other they sit in the black beside the picture.
    @State private var islandLeading = true

    var body: some View {
        ZStack {
            Color.black.ignoresSafeArea()
            Monitor(rig: rig, wifi: wifi, feed: wifi.feed, pocketWiFi: pocketWiFi, source: $source, fullScreen: true)
                .ignoresSafeArea()
            VStack(spacing: 0) {
                HStack(alignment: .top) {
                    Button("Close", systemImage: "xmark", action: close)
                        .labelStyle(.iconOnly)
                        .font(.body.weight(.semibold))
                        .frame(width: 40, height: 40)
                        .glassEffect(.regular.interactive(), in: .circle)
                    take
                    Spacer()
                    cameras
                }
                Spacer()
                if rig.sonyReady {
                    ZoomRockerView { rig.zoom($0) } onRelease: { rig.zoomRelease() }
                        .frame(width: 320, height: 56)
                        .transition(.opacity)
                }
            }
            .padding(.vertical, 12)
            .animation(.smooth, value: rig.sonyReady)
            HStack {
                if wifi.connected {
                    ExposureStrip(wifi: wifi, vertical: true)
                        .padding(.leading, islandLeading ? 0 : 10)
                        .ignoresSafeArea(edges: islandLeading ? [] : .leading)
                        .transition(.opacity)
                }
                Spacer()
                RecordButton(rolling: rig.rolling, enabled: rig.canRoll, size: 70) { rig.roll() }
                    .padding(.trailing, islandLeading ? 14 : 0)
                    .ignoresSafeArea(edges: islandLeading ? .trailing : [])
            }
            .padding(.top, 36) // under the take clock
            .animation(.smooth, value: wifi.connected)
        }
        .environment(\.colorScheme, .dark)
        .statusBarHidden()
        .persistentSystemOverlays(.hidden)
        .onGeometryChange(for: CGSize.self) { $0.size } action: { _ in findIsland() }
        .onAppear(perform: findIsland)
    }

    private func findIsland() {
        let scene = UIApplication.shared.connectedScenes.first as? UIWindowScene
        // Turned to the right (home button side right, in old terms), the top of the phone is on the left.
        islandLeading = scene?.effectiveGeometry.interfaceOrientation != .landscapeLeft
    }

    /// The take clock, red while rolling.
    @ViewBuilder private var take: some View {
        if let started = rig.rollStarted {
            TimelineView(.periodic(from: started, by: 1)) { context in
                HStack(spacing: 8) {
                    Circle().fill(Color.tally).frame(width: 9, height: 9).shadow(color: .tally, radius: 4)
                    Text(RollBar.clock(context.date.timeIntervalSince(started))).font(.readout(17))
                }
            }
            .padding(.horizontal, 12)
            .padding(.vertical, 7)
            .glassEffect(.regular.tint(.tally.opacity(0.3)), in: .capsule)
            .accessibilityLabel("Rolling")
        }
    }

    private var cameras: some View {
        HStack(spacing: 14) {
            let sony = CameraState.sony(rig: rig, wifi: wifi), pocket = CameraState.pocket(rig: rig, wifi: pocketWiFi)
            summary(sony)
            summary(pocket)
        }
        .font(.footnote.weight(.medium))
        .padding(.horizontal, 12)
        .padding(.vertical, 7)
        .glassEffect(.regular, in: .capsule)
    }

    /// One camera, briefly: its lamp, name, frame rate and battery.
    private func summary(_ camera: CameraState) -> some View {
        HStack(spacing: 6) {
            Circle().fill(camera.lamp).frame(width: 7, height: 7)
            Text(camera.name)
            if let fps = camera.readout.first {
                Text(fps.text).font(.readout(13)).foregroundStyle(fps.differs ? Color.drift : .secondary)
            }
            if let battery = camera.battery {
                Image(systemName: CameraCard.battery(battery))
                    .foregroundStyle(battery < 15 ? Color.tally : .secondary)
                    .accessibilityLabel("Battery \(battery) percent")
            }
        }
        .accessibilityElement(children: .combine)
        .accessibilityValue(camera.status)
    }
}
