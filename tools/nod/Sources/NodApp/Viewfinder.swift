import SwiftUI

/// The live view: the picture edge to edge, and controls that float on glass
/// and melt away when your hands are still.
struct Viewfinder: View {
    @Environment(Rig.self) private var rig
    @State private var showHint = true
    @State private var zoomToast = false
    @State private var zoomToastTask: Task<Void, Never>?

    var body: some View {
        ZStack {
            VideoSurface(pipeline: rig.video)
                .opacity(rig.hasVideo ? 1 : 0)

            if !rig.hasVideo {
                VStack(spacing: 14) {
                    GimbalGlyph(nodding: true, size: 84)
                    Text("Waiting for the picture…")
                        .font(.system(size: 15, weight: .medium, design: .rounded))
                        .foregroundStyle(.white.opacity(0.6))
                }
                .transition(.opacity)
            }

            if rig.showGrid { ThirdsGrid().transition(.opacity) }

            LookAroundLayer()

            ShutterBlink(trigger: rig.shutterBlink)

            if zoomToast {
                Text(zoomLabel(rig.zoom))
                    .font(.system(size: 30, weight: .semibold, design: .rounded))
                    .monospacedDigit()
                    .foregroundStyle(.white)
                    .contentTransition(.numericText(value: rig.zoom))
                    .padding(.horizontal, 20)
                    .padding(.vertical, 10)
                    .glassEffect(.regular, in: .capsule)
                    .transition(.scale(scale: 0.85).combined(with: .opacity))
                    .allowsHitTesting(false)
            }

            chrome
                .opacity(rig.chromeVisible ? 1 : 0)
                .allowsHitTesting(rig.chromeVisible)
        }
        .onContinuousHover { phase in
            if case .active = phase { rig.pokeChrome() }
        }
        .onChange(of: rig.chromeVisible) { _, visible in
            if !visible { NSCursor.setHiddenUntilMouseMoves(true) }
        }
        .onChange(of: rig.zoom) { _, _ in
            withAnimation(.snappy(duration: 0.2)) { zoomToast = true }
            zoomToastTask?.cancel()
            zoomToastTask = Task {
                try? await Task.sleep(for: .seconds(0.9))
                guard !Task.isCancelled else { return }
                withAnimation(.easeOut(duration: 0.35)) { zoomToast = false }
            }
        }
        .task {
            try? await Task.sleep(for: .seconds(7))
            withAnimation(.easeOut(duration: 0.6)) { showHint = false }
        }
    }

    private var chrome: some View {
        VStack(spacing: 0) {
            ZStack(alignment: .top) {
                StatusPill()
                HStack {
                    Spacer()
                    if let since = rig.macRecordingSince ?? rig.recordingSince {
                        RecordingBadge(since: since, place: recordingPlace)
                            .transition(.scale(scale: 0.8).combined(with: .opacity))
                    }
                }
            }
            .padding(.horizontal, 20)
            .padding(.top, 14)

            if let notice = rig.notice {
                Text(notice)
                    .font(.system(size: 12.5, weight: .medium, design: .rounded))
                    .foregroundStyle(.white)
                    .padding(.horizontal, 14)
                    .padding(.vertical, 7)
                    .glassEffect(.regular, in: .capsule)
                    .padding(.top, 10)
                    .transition(.opacity.combined(with: .offset(y: -6)))
            }

            Spacer()

            if showHint, rig.hasVideo {
                Text("Drag to look around  ·  Click to focus  ·  Scroll to zoom  ·  Space to record")
                    .font(.system(size: 12.5, weight: .medium, design: .rounded))
                    .foregroundStyle(.white.opacity(0.85))
                    .padding(.horizontal, 16)
                    .padding(.vertical, 8)
                    .glassEffect(.regular, in: .capsule)
                    .padding(.bottom, 16)
                    .transition(.opacity.combined(with: .offset(y: 8)))
            }

            HStack(alignment: .bottom) {
                JoystickPad()
                Spacer(minLength: 12)
                ControlDock()
                Spacer(minLength: 12)
                VStack(alignment: .trailing, spacing: 14) {
                    CapturesShelf()
                    AttitudeDial()
                }
            }
            .padding(.horizontal, 22)
            .padding(.bottom, 20)
        }
    }
}

extension Viewfinder {
    /// Where the recording in progress is being kept.
    fileprivate var recordingPlace: String {
        switch (rig.macRecordingSince != nil, rig.telemetry.recording) {
        case (true, true): "Mac + Camera"
        case (true, false): "Mac"
        default: "Camera"
        }
    }
}

func zoomLabel(_ zoom: Double) -> String {
    let rounded = (zoom * 10).rounded() / 10
    return rounded == rounded.rounded() ? "\(Int(rounded))×" : String(format: "%.1f×", rounded)
}

// MARK: - Looking around by dragging the picture

/// Press anywhere and a stick appears under the pointer; pull it the way you
/// want the camera to turn, further for faster.
private struct LookAroundLayer: View {
    @Environment(Rig.self) private var rig
    @State private var anchor: CGPoint?
    @State private var pull = CGSize.zero
    private let reach: CGFloat = 130

    var body: some View {
        GeometryReader { geo in
            layer(size: geo.size)
        }
    }

    private func layer(size: CGSize) -> some View {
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
                            rig.dragVector = CGVector(dx: t.width / reach, dy: -t.height / reach)
                            rig.pokeChrome()
                        }
                        .onEnded { _ in
                            rig.dragVector = .zero
                            withAnimation(.spring(response: 0.3, dampingFraction: 0.6)) { pull = .zero }
                            withAnimation(.easeOut(duration: 0.25).delay(0.1)) { anchor = nil }
                        }
                )
                .onTapGesture(count: 2) { rig.setZoom(rig.zoom > 1.05 ? 1 : 2) }
                .onTapGesture(count: 1, coordinateSpace: .local) { point in
                    rig.focus(at: CGPoint(x: point.x / max(size.width, 1), y: point.y / max(size.height, 1)))
                }

            if let mark = rig.focusMark {
                FocusReticle()
                    .id(mark.count)
                    .position(x: mark.point.x * size.width, y: mark.point.y * size.height)
                    .allowsHitTesting(false)
            }

            if let anchor {
                ZStack {
                    Circle()
                        .strokeBorder(.white.opacity(0.35), lineWidth: 1)
                        .frame(width: reach * 2, height: reach * 2)
                    Circle()
                        .fill(.white.opacity(0.5))
                        .frame(width: 5, height: 5)
                    Path { p in
                        p.move(to: CGPoint(x: reach, y: reach))
                        p.addLine(to: CGPoint(x: reach + pull.width, y: reach + pull.height))
                    }
                    .stroke(.white.opacity(0.45), style: StrokeStyle(lineWidth: 1.5, lineCap: .round))
                    .frame(width: reach * 2, height: reach * 2)
                    Circle()
                        .fill(.clear)
                        .frame(width: 34, height: 34)
                        .glassEffect(.regular, in: .circle)
                        .offset(pull)
                }
                .position(anchor)
                .transition(.scale(scale: 0.6).combined(with: .opacity))
                .allowsHitTesting(false)
            }
        }
    }
}

/// The square that snaps in where you clicked to focus, then fades.
private struct FocusReticle: View {
    @State private var settled = false
    @State private var gone = false

    var body: some View {
        RoundedRectangle(cornerRadius: 6, style: .continuous)
            .strokeBorder(Color.nodAmber, lineWidth: 1.5)
            .frame(width: 74, height: 74)
            .scaleEffect(settled ? 1 : 1.5)
            .opacity(gone ? 0 : 1)
            .shadow(color: .black.opacity(0.4), radius: 3)
            .onAppear {
                withAnimation(.spring(response: 0.28, dampingFraction: 0.6)) { settled = true }
                withAnimation(.easeOut(duration: 0.5).delay(1.1)) { gone = true }
            }
    }
}

private struct ThirdsGrid: View {
    var body: some View {
        Canvas { context, size in
            var path = Path()
            for i in 1...2 {
                let x = size.width * CGFloat(i) / 3, y = size.height * CGFloat(i) / 3
                path.move(to: CGPoint(x: x, y: 0)); path.addLine(to: CGPoint(x: x, y: size.height))
                path.move(to: CGPoint(x: 0, y: y)); path.addLine(to: CGPoint(x: size.width, y: y))
            }
            context.stroke(path, with: .color(.white.opacity(0.28)), lineWidth: 0.75)
        }
        .allowsHitTesting(false)
    }
}

/// A blink of black, like a shutter, whenever a photo is taken.
private struct ShutterBlink: View {
    let trigger: Int
    @State private var opacity = 0.0

    var body: some View {
        Color.black
            .opacity(opacity)
            .allowsHitTesting(false)
            .onChange(of: trigger) { _, _ in
                opacity = 0.85
                withAnimation(.easeOut(duration: 0.3)) { opacity = 0 }
            }
    }
}

// MARK: - Status

private struct StatusPill: View {
    @Environment(Rig.self) private var rig
    @State private var showFormats = false

    var body: some View {
        HStack(spacing: 12) {
            HStack(spacing: 7) {
                Circle()
                    .fill(rig.fps > 0 ? Color.green : Color.nodAmber)
                    .frame(width: 7, height: 7)
                    .shadow(color: (rig.fps > 0 ? Color.green : Color.nodAmber).opacity(0.8), radius: 4)
                Text(rig.isDemo ? "Demo Camera" : "Pocket")
                    .fontWeight(.semibold)
                    .foregroundStyle(.white)
            }

            if let mode = rig.telemetry.modeName {
                if let format = rig.telemetry.videoFormatName {
                    Button {
                        showFormats = true
                    } label: {
                        HStack(spacing: 4) {
                            Text(([mode, format] + (rig.telemetry.colorProfileName.map { $0 == "Normal" ? [] : [$0] } ?? [])).joined(separator: " · "))
                            Image(systemName: "chevron.down").font(.system(size: 8, weight: .bold))
                        }
                        .foregroundStyle(.white.opacity(0.8))
                        .contentShape(Rectangle())
                    }
                    .buttonStyle(.plain)
                    .help("Change resolution, frame rate and colour")
                    .popover(isPresented: $showFormats, arrowEdge: .bottom) { FormatPicker() }
                } else {
                    Text(mode).foregroundStyle(.white.opacity(0.6))
                }
            }

            if rig.usbAvailable {
                // The picture's source. USB (webcam mode) is far sharper; Wi-Fi needs no cable.
                Button {
                    rig.toggleVideoSource()
                } label: {
                    Label(rig.videoSource == .usb ? "USB \(rig.usbFormat ?? "")" : "Wi-Fi 720p",
                          systemImage: rig.videoSource == .usb ? "cable.connector" : "wifi")
                        .labelStyle(.titleAndIcon)
                        .foregroundStyle(rig.videoSource == .usb ? Color.nodAmber : .white.opacity(0.8))
                        .contentShape(Rectangle())
                }
                .buttonStyle(.plain)
                .help(rig.videoSource == .usb ? "Picture over USB. Click for the Wi-Fi live view." : "Click to take the picture over USB (sharper)")
            }

            if rig.fps > 0 {
                Group {
                    if rig.videoSource == .usb {
                        Text("\(rig.fps) fps")
                    } else {
                        Text("\(rig.fps) fps  ·  \(rig.megabits, format: .number.precision(.fractionLength(1))) Mb/s")
                    }
                }
                .monospacedDigit()
                .foregroundStyle(.white.opacity(0.6))
                .contentTransition(.numericText())
            }

            if let battery = rig.telemetry.battery {
                HStack(spacing: 4) {
                    Image(systemName: batterySymbol(battery))
                        .foregroundStyle(battery <= 15 ? Color.nodCoral : .white.opacity(0.85))
                    Text("\(battery)%").monospacedDigit().foregroundStyle(.white.opacity(0.85))
                }
            }
        }
        .font(.system(size: 12.5, weight: .medium, design: .rounded))
        .padding(.horizontal, 15)
        .padding(.vertical, 8)
        .glassEffect(.regular, in: .capsule)
        .animation(.snappy, value: rig.fps > 0)
    }

    private func batterySymbol(_ level: Int) -> String {
        switch level {
        case ..<13: "battery.0percent"
        case ..<38: "battery.25percent"
        case ..<63: "battery.50percent"
        case ..<88: "battery.75percent"
        default: "battery.100percent"
        }
    }
}

/// Resolution and frame rate, laid out like the camera's own menu: a row of each, the
/// current choice lit. The camera has the last word — combinations it doesn't offer
/// are refused, and Nod says so.
struct FormatPicker: View {
    @Environment(Rig.self) private var rig
    private let resolutions = [(10, "1080p"), (16, "4K")]
    private let profiles = [(0x3F, "Normal"), (0x17, "D-Log"), (0x3C, "HDR")]
    private let rates = [(1, "24"), (2, "25"), (3, "30"), (4, "48"), (5, "50"), (6, "60"), (7, "120")]

    var body: some View {
        let t = rig.telemetry
        VStack(alignment: .leading, spacing: 14) {
            row("Resolution", resolutions, selected: t.videoFormatCode) { code in
                rig.setVideoFormat(resolution: code, frameRate: t.videoFpsCode ?? 3)
            }
            row("Frame Rate", rates, selected: t.videoFpsCode) { code in
                rig.setVideoFormat(resolution: t.videoFormatCode ?? 16, frameRate: code)
            }
            if t.colorProfileCode != nil {
                row("Colour", profiles, selected: t.colorProfileCode) { rig.setColorProfile($0) }
            }
            Text(t.recording ? "Stop recording to change the format."
                             : "The picture pauses for a few seconds while the camera switches.")
                .font(.system(size: 11))
                .foregroundStyle(.secondary)
        }
        .padding(16)
        .disabled(t.recording)
    }

    private func row(_ title: String, _ options: [(Int, String)], selected: Int?, pick: @escaping (Int) -> Void) -> some View {
        VStack(alignment: .leading, spacing: 6) {
            Text(title.uppercased())
                .font(.system(size: 10, weight: .semibold, design: .rounded))
                .kerning(0.8)
                .foregroundStyle(.secondary)
            HStack(spacing: 6) {
                ForEach(options, id: \.0) { code, name in
                    let on = code == selected
                    Button {
                        pick(code)
                    } label: {
                        Text(name)
                            .font(.system(size: 13, weight: .semibold, design: .rounded))
                            .monospacedDigit()
                            .foregroundStyle(on ? Color.black : Color.primary)
                            .frame(minWidth: 34)
                            .padding(.horizontal, 8)
                            .padding(.vertical, 6)
                            .background(on ? Color.nodAmber : Color.primary.opacity(0.1), in: Capsule())
                            .contentShape(Capsule())
                    }
                    .buttonStyle(.plain)
                    .accessibilityAddTraits(on ? .isSelected : [])
                }
            }
        }
    }
}

private struct RecordingBadge: View {
    let since: Date
    let place: String
    @State private var pulse = false

    var body: some View {
        TimelineView(.periodic(from: since, by: 1)) { timeline in
            let elapsed = max(0, Int(timeline.date.timeIntervalSince(since)))
            HStack(spacing: 7) {
                Circle()
                    .fill(Color.red)
                    .frame(width: 9, height: 9)
                    .opacity(pulse ? 0.35 : 1)
                Text(String(format: "%02d:%02d", elapsed / 60, elapsed % 60))
                    .font(.system(size: 13, weight: .semibold, design: .rounded))
                    .monospacedDigit()
                    .foregroundStyle(.white)
                Text(place)
                    .font(.system(size: 11.5, weight: .medium, design: .rounded))
                    .foregroundStyle(.white.opacity(0.65))
            }
            .padding(.horizontal, 13)
            .padding(.vertical, 8)
            .glassEffect(.regular, in: .capsule)
        }
        .onAppear {
            withAnimation(.easeInOut(duration: 0.8).repeatForever(autoreverses: true)) { pulse = true }
        }
        .accessibilityLabel("Recording")
    }
}
