import SwiftUI

// MARK: - Joystick

/// A thumbstick for the pointer: pan and tilt, proportional to how far you pull.
struct JoystickPad: View {
    @Environment(Rig.self) private var rig
    @State private var thumb = CGSize.zero
    private let diameter: CGFloat = 112
    private var reach: CGFloat { diameter / 2 - 22 }

    var body: some View {
        ZStack {
            ForEach(0..<4) { i in
                Image(systemName: "chevron.up")
                    .font(.system(size: 9, weight: .bold))
                    .foregroundStyle(.white.opacity(0.4))
                    .offset(y: -diameter / 2 + 11)
                    .rotationEffect(.degrees(Double(i) * 90))
            }
            Circle()
                .fill(.white.opacity(0.92))
                .frame(width: 40, height: 40)
                .shadow(color: .black.opacity(0.35), radius: 6, y: 3)
                .offset(thumb)
        }
        .frame(width: diameter, height: diameter)
        .contentShape(Circle())
        .glassEffect(.regular, in: .circle)
        .gesture(
            DragGesture(minimumDistance: 0)
                .onChanged { value in
                    var t = value.translation
                    let length = hypot(t.width, t.height)
                    if length > reach { t = CGSize(width: t.width / length * reach, height: t.height / length * reach) }
                    thumb = t
                    rig.padVector = CGVector(dx: t.width / reach, dy: -t.height / reach)
                    rig.pokeChrome()
                }
                .onEnded { _ in
                    rig.padVector = .zero
                    withAnimation(.spring(response: 0.28, dampingFraction: 0.55)) { thumb = .zero }
                }
        )
        .help("Pan and tilt. Arrow keys work too — hold Shift for fast, Option for fine.")
        .accessibilityLabel("Pan and tilt joystick")
    }
}

// MARK: - Dock

struct ControlDock: View {
    @Environment(Rig.self) private var rig

    var body: some View {
        GlassEffectContainer(spacing: 16) {
            HStack(spacing: 16) {
                ZoomChips()

                HStack(spacing: 14) {
                    CaptureTargetMenu()
                    DockButton(symbol: "camera.fill", help: "Take a photo (Return)") { rig.takePhoto() }
                    RecordButton()
                    DockButton(symbol: "grid", active: rig.showGrid, help: "Rule-of-thirds grid (G)") {
                        withAnimation(.easeInOut(duration: 0.25)) { rig.showGrid.toggle() }
                    }
                }

                DockButton(symbol: "xmark", help: "Disconnect (⇧⌘K)") { rig.disconnect(restoreWiFi: true) }
            }
        }
    }
}

/// Chooses whether photos and clips are kept on the Mac, on the camera's card, or both.
private struct CaptureTargetMenu: View {
    @Environment(Rig.self) private var rig

    var body: some View {
        @Bindable var rig = rig
        Menu {
            Picker("Save Photos and Clips", selection: $rig.captureTarget) {
                ForEach(CaptureTarget.allCases) { target in
                    Label(target.title, systemImage: target.symbol).tag(target)
                }
            }
            .pickerStyle(.inline)
            Divider()
            Toggle("Copy Camera Recordings to This Mac", isOn: $rig.copiesOriginals)
            Toggle("Then Delete Them from the Camera", isOn: $rig.deletesAfterCopy)
                .disabled(!rig.copiesOriginals)
            Divider()
            Text(rig.captureTarget.detail)
        } label: {
            Image(systemName: rig.captureTarget.symbol)
                .font(.system(size: 14, weight: .semibold))
                .foregroundStyle(.white)
                .frame(width: 44, height: 44)
                .contentShape(Circle())
        }
        .menuStyle(.button)
        .buttonStyle(.plain)
        .menuIndicator(.hidden)
        .tint(.white)
        .glassEffect(.regular.interactive(), in: .circle)
        .disabled(rig.isRecording)
        .help("Where photos and clips are saved: \(rig.captureTarget.title.lowercased())")
        .accessibilityLabel("Save to")
    }
}

/// The last few things shot, newest at the bottom. Click one to find it.
struct CapturesShelf: View {
    @Environment(Rig.self) private var rig

    var body: some View {
        VStack(alignment: .trailing, spacing: 8) {
            ForEach(rig.captures.reversed()) { capture in
                Button {
                    rig.reveal(capture)
                } label: {
                    ZStack(alignment: .bottomLeading) {
                        if let thumbnail = capture.thumbnail {
                            Image(decorative: thumbnail, scale: 1)
                                .resizable()
                                .aspectRatio(contentMode: .fill)
                        } else {
                            Color.black.opacity(0.5)
                        }
                        HStack(spacing: 3) {
                            Image(systemName: capture.isOriginal ? "film.fill" : capture.kind == .photo ? "camera.fill" : "video.fill")
                            if let duration = capture.duration {
                                Text(String(format: "%d:%02d", Int(duration) / 60, Int(duration) % 60)).monospacedDigit()
                            }
                            Spacer(minLength: 0)
                            Image(systemName: capture.place == .mac || capture.isOriginal ? "laptopcomputer" : "sdcard.fill")
                        }
                        .font(.system(size: 9, weight: .bold, design: .rounded))
                        .foregroundStyle(.white)
                        .padding(.horizontal, 5)
                        .padding(.vertical, 3)
                        .background(LinearGradient(colors: [.clear, .black.opacity(0.65)], startPoint: .top, endPoint: .bottom))
                    }
                    .frame(width: 96, height: 54)
                    .clipShape(RoundedRectangle(cornerRadius: 10, style: .continuous))
                    .overlay { RoundedRectangle(cornerRadius: 10, style: .continuous).strokeBorder(.white.opacity(0.7), lineWidth: 1.5) }
                    .shadow(color: .black.opacity(0.4), radius: 6, y: 3)
                    .contentShape(Rectangle())
                }
                .buttonStyle(.plain)
                .help(capture.label)
                .accessibilityLabel(capture.label)
                .transition(.asymmetric(insertion: .scale(scale: 0.4, anchor: .bottomTrailing).combined(with: .opacity),
                                        removal: .opacity))
            }
        }
    }
}

private struct DockButton: View {
    let symbol: String
    var active = false
    let help: String
    let action: () -> Void

    var body: some View {
        Button(action: action) {
            Image(systemName: symbol)
                .font(.system(size: 15, weight: .semibold))
                .foregroundStyle(active ? Color.nodAmber : .white)
                .frame(width: 44, height: 44)
                .contentShape(Circle())
        }
        .buttonStyle(.plain)
        .glassEffect(.regular.interactive(), in: .circle)
        .help(help)
    }
}

/// The one control with weight: a ring and a red heart that squares off while rolling.
private struct RecordButton: View {
    @Environment(Rig.self) private var rig

    var body: some View {
        let recording = rig.isRecording
        Button {
            rig.toggleRecording()
        } label: {
            ZStack {
                Circle().strokeBorder(.white, lineWidth: 3.5)
                RoundedRectangle(cornerRadius: recording ? 7 : 26, style: .continuous)
                    .fill(Color.red)
                    .frame(width: recording ? 26 : 50, height: recording ? 26 : 50)
            }
            .frame(width: 64, height: 64)
            .contentShape(Circle())
            .animation(.spring(response: 0.3, dampingFraction: 0.7), value: recording)
        }
        .buttonStyle(.plain)
        .shadow(color: .black.opacity(0.3), radius: 8, y: 3)
        .help(recording ? "Stop recording (Space)" : "Record (Space)")
        .accessibilityLabel(recording ? "Stop recording" : "Record")
    }
}

private struct ZoomChips: View {
    @Environment(Rig.self) private var rig
    private let stops: [Double] = [1, 2, 4]

    var body: some View {
        // The stop nearest the current zoom lights up and shows the exact figure.
        let nearest = stops.min { abs(log($0 / rig.zoom)) < abs(log($1 / rig.zoom)) } ?? 1
        HStack(spacing: 2) {
            ForEach(stops, id: \.self) { stop in
                let selected = stop == nearest
                Button {
                    rig.setZoom(stop)
                } label: {
                    Text(selected ? zoomLabel(rig.zoom) : "\(Int(stop))")
                        .font(.system(size: selected ? 13 : 12, weight: .semibold, design: .rounded))
                        .monospacedDigit()
                        .foregroundStyle(selected ? Color.nodAmber : .white.opacity(0.8))
                        .frame(width: selected ? 46 : 32, height: 36)
                        .background {
                            if selected { Capsule().fill(.black.opacity(0.35)).frame(width: 46, height: 32) }
                        }
                        .contentShape(Rectangle())
                }
                .buttonStyle(.plain)
            }
        }
        .padding(.horizontal, 4)
        .frame(height: 44)
        .glassEffect(.regular, in: .capsule)
        .animation(.snappy(duration: 0.25), value: nearest)
        .help("Preview zoom. Scroll or pinch for anything in between.")
    }
}

// MARK: - Attitude

/// Where the camera is pointing: a compass card for pan, an artificial horizon for tilt.
/// Click to level.
struct AttitudeDial: View {
    @Environment(Rig.self) private var rig
    private let diameter: CGFloat = 112

    var body: some View {
        let t = rig.telemetry
        Button {
            rig.level()
        } label: {
            ZStack {
                Canvas { context, size in
                    draw(&context, size: size, yaw: t.yaw, pitch: t.pitch, roll: t.roll)
                }
                VStack(spacing: 1) {
                    Spacer()
                    Text(t.hasAttitude ? "\(Int(t.yaw.rounded()))°  \(Int(t.pitch.rounded()))°" : "—")
                        .font(.system(size: 10.5, weight: .semibold, design: .rounded))
                        .monospacedDigit()
                        .foregroundStyle(.white.opacity(0.75))
                        .padding(.bottom, 17)
                }
                if rig.isLeveling {
                    Circle().strokeBorder(Color.nodAmber.opacity(0.8), lineWidth: 2).padding(3)
                        .transition(.opacity)
                }
            }
            .frame(width: diameter, height: diameter)
            .contentShape(Circle())
        }
        .buttonStyle(.plain)
        .glassEffect(.regular.interactive(), in: .circle)
        .animation(.linear(duration: 0.1), value: t.yaw)
        .animation(.easeInOut(duration: 0.2), value: rig.isLeveling)
        .help("Pan and tilt. Click to level the horizon (L).")
        .accessibilityLabel("Camera direction")
        .accessibilityValue("Pan \(Int(t.yaw)) degrees, tilt \(Int(t.pitch)) degrees")
    }

    private func draw(_ context: inout GraphicsContext, size: CGSize, yaw: Double, pitch: Double, roll: Double) {
        let center = CGPoint(x: size.width / 2, y: size.height / 2)
        let radius = size.width / 2

        // Compass card: turns against the pan so the top is always "ahead".
        for degrees in stride(from: 0, to: 360, by: 15) {
            let major = degrees % 90 == 0
            let angle = Angle.degrees(Double(degrees) - yaw - 90).radians
            let outer = radius - 7, inner = outer - (major ? 7 : 3.5)
            var tick = Path()
            tick.move(to: CGPoint(x: center.x + cos(angle) * inner, y: center.y + sin(angle) * inner))
            tick.addLine(to: CGPoint(x: center.x + cos(angle) * outer, y: center.y + sin(angle) * outer))
            context.stroke(tick, with: .color(degrees == 0 ? Color.nodAmber : .white.opacity(major ? 0.7 : 0.3)),
                           lineWidth: degrees == 0 ? 2.5 : 1)
        }

        // Fixed lubber mark at the top.
        var mark = Path()
        mark.move(to: CGPoint(x: center.x, y: 3.5))
        mark.addLine(to: CGPoint(x: center.x - 3.5, y: -1))
        mark.addLine(to: CGPoint(x: center.x + 3.5, y: -1))
        mark.closeSubpath()
        context.fill(mark, with: .color(.white.opacity(0.9)))

        // Horizon: drops as the camera tilts up, banks with roll.
        let inner = radius - 19
        var horizon = context
        horizon.clip(to: Path(ellipseIn: CGRect(x: center.x - inner, y: center.y - inner, width: inner * 2, height: inner * 2)))
        horizon.translateBy(x: center.x, y: center.y)
        horizon.rotate(by: .degrees(-roll))
        let drop = max(-inner, min(inner, pitch * inner / 60))
        horizon.fill(Path(CGRect(x: -inner, y: drop, width: inner * 2, height: inner * 2)),
                     with: .color(.white.opacity(0.10)))
        var line = Path()
        line.move(to: CGPoint(x: -inner, y: drop))
        line.addLine(to: CGPoint(x: inner, y: drop))
        horizon.stroke(line, with: .color(.white.opacity(0.75)), lineWidth: 1.25)

        // The camera's own reference: a small winged dot.
        var wings = Path()
        wings.move(to: CGPoint(x: center.x - 13, y: center.y)); wings.addLine(to: CGPoint(x: center.x - 5, y: center.y))
        wings.move(to: CGPoint(x: center.x + 5, y: center.y)); wings.addLine(to: CGPoint(x: center.x + 13, y: center.y))
        context.stroke(wings, with: .color(Color.nodAmber), style: StrokeStyle(lineWidth: 2, lineCap: .round))
        context.fill(Path(ellipseIn: CGRect(x: center.x - 2, y: center.y - 2, width: 4, height: 4)), with: .color(Color.nodAmber))
    }
}
