import SwiftUI

/// Everything before the picture: the invitation, the connection steps, and
/// what to do when it didn't work.
struct WelcomeView: View {
    @Environment(Rig.self) private var rig
    @State private var gaze = CGPoint.zero
    @State private var showSettings = false

    var body: some View {
        GeometryReader { geo in
            ZStack {
                DuskBackdrop()

                VStack(spacing: 0) {
                    Spacer(minLength: 40)

                    GimbalGlyph(gaze: gaze, nodding: rig.phase == .connecting, size: 128)
                        .padding(.bottom, 18)

                    Text("Nod")
                        .font(.system(size: 64, weight: .bold, design: .rounded))
                        .foregroundStyle(LinearGradient(colors: [.white, Color.nodAmber.opacity(0.9)], startPoint: .top, endPoint: .bottom))
                    Text("Your Pocket, at arm's length.")
                        .font(.system(size: 19, weight: .medium, design: .rounded))
                        .foregroundStyle(.white.opacity(0.62))
                        .padding(.top, 2)

                    Group {
                        if rig.phase == .connecting {
                            ConnectingCard()
                                .transition(.blurReplace)
                        } else {
                            idleControls
                                .transition(.blurReplace)
                        }
                    }
                    .padding(.top, 34)
                    .frame(minHeight: 190, alignment: .top)

                    Spacer(minLength: 30)
                }
                .frame(maxWidth: .infinity)
            }
            .onContinuousHover(coordinateSpace: .local) { hover in
                guard case .active(let p) = hover else { gaze = .zero; return }
                // The glyph sits a little above centre; look from there.
                let dx = (p.x - geo.size.width / 2) / (geo.size.width / 2)
                let dy = (p.y - geo.size.height * 0.3) / (geo.size.height / 2)
                gaze = CGPoint(x: max(-1, min(1, dx)), y: max(-1, min(1, dy)))
            }
        }
        .animation(.smooth(duration: 0.45), value: rig.phase)
    }

    private var idleControls: some View {
        VStack(spacing: 16) {
            if case .failed(let message) = rig.phase {
                Label(message, systemImage: "exclamationmark.triangle.fill")
                    .font(.system(size: 13, weight: .medium))
                    .foregroundStyle(.white.opacity(0.9))
                    .symbolRenderingMode(.multicolor)
                    .multilineTextAlignment(.leading)
                    .padding(.horizontal, 16)
                    .padding(.vertical, 10)
                    .frame(maxWidth: 460)
                    .glassEffect(.regular, in: .rect(cornerRadius: 16))
            }

            GlassEffectContainer(spacing: 14) {
                HStack(spacing: 14) {
                    Button {
                        rig.connect(demo: false)
                    } label: {
                        Label("Connect Camera", systemImage: "dot.radiowaves.left.and.right")
                            .font(.system(size: 15, weight: .semibold, design: .rounded))
                            .padding(.horizontal, 10)
                            .padding(.vertical, 6)
                    }
                    .buttonStyle(.glassProminent)
                    .tint(Color.nodCoral)
                    .keyboardShortcut(.defaultAction)

                    Button {
                        rig.connect(demo: true)
                    } label: {
                        Text("Try the Demo")
                            .font(.system(size: 15, weight: .semibold, design: .rounded))
                            .padding(.horizontal, 10)
                            .padding(.vertical, 6)
                    }
                    .buttonStyle(.glass)
                }
            }

            Button {
                showSettings = true
            } label: {
                Label(rig.ssid.isEmpty ? "Camera Wi-Fi" : rig.ssid, systemImage: "wifi")
                    .font(.system(size: 12.5, weight: .medium))
                    .foregroundStyle(.white.opacity(0.55))
            }
            .buttonStyle(.plain)
            .popover(isPresented: $showSettings, arrowEdge: .bottom) { CameraSettings() }
        }
    }
}

private struct ConnectingCard: View {
    @Environment(Rig.self) private var rig

    var body: some View {
        VStack(alignment: .leading, spacing: 12) {
            ForEach(Rig.Step.allCases) { step in
                let state = rig.stepStates[step] ?? .pending
                if state != .skipped {
                    HStack(spacing: 11) {
                        ZStack {
                            switch state {
                            case .done:
                                Image(systemName: "checkmark.circle.fill")
                                    .foregroundStyle(Color.nodAmber)
                                    .transition(.scale.combined(with: .opacity))
                            case .active:
                                ProgressView().controlSize(.small)
                            default:
                                Circle().strokeBorder(.white.opacity(0.25), lineWidth: 1.5).frame(width: 14, height: 14)
                            }
                        }
                        .frame(width: 18, height: 18)
                        Text(step.title)
                            .font(.system(size: 14, weight: .medium, design: .rounded))
                            .foregroundStyle(.white.opacity(state == .pending ? 0.45 : 0.95))
                    }
                }
            }

            if let prompt = rig.wifiPrompt {
                WiFiPromptView(prompt: prompt)
                    .transition(.opacity.combined(with: .scale(scale: 0.97)))
            } else if !rig.stepDetail.isEmpty {
                Text(rig.stepDetail)
                    .font(.system(size: 12))
                    .foregroundStyle(.white.opacity(0.55))
                    .fixedSize(horizontal: false, vertical: true)
                    .contentTransition(.opacity)
            }

            Button("Cancel") { rig.disconnect() }
                .buttonStyle(.plain)
                .font(.system(size: 12.5, weight: .medium))
                .foregroundStyle(.white.opacity(0.5))
                .keyboardShortcut(.cancelAction)
                .frame(maxWidth: .infinity, alignment: .trailing)
        }
        .padding(18)
        .frame(width: 320, alignment: .leading)
        .glassEffect(.regular, in: .rect(cornerRadius: 22))
        .animation(.snappy, value: rig.stepStates)
        .animation(.snappy, value: rig.stepDetail)
        .animation(.snappy, value: rig.wifiPrompt)
    }
}

/// "Switch Wi-Fi to your Pocket?" — one click, plus a password field the first time if macOS doesn't know it.
private struct WiFiPromptView: View {
    @Environment(Rig.self) private var rig
    let prompt: Rig.WiFiPrompt
    @State private var password = ""
    @FocusState private var passwordFocused: Bool

    var body: some View {
        VStack(alignment: .leading, spacing: 10) {
            VStack(alignment: .leading, spacing: 3) {
                Text("Switch Wi-Fi to \(prompt.ssid)?")
                    .font(.system(size: 13.5, weight: .semibold, design: .rounded))
                    .foregroundStyle(.white)
                Text(prompt.needsPassword
                     ? "Enter the password shown on the camera. Nod remembers it."
                     : "Your Mac leaves its current network while Nod is connected.")
                    .font(.system(size: 12))
                    .foregroundStyle(.white.opacity(0.6))
                    .fixedSize(horizontal: false, vertical: true)
            }
            if prompt.needsPassword {
                SecureField("Camera Wi-Fi password", text: $password)
                    .textFieldStyle(.roundedBorder)
                    .focused($passwordFocused)
                    .onSubmit(submit)
                    .onAppear { passwordFocused = true }
            }
            HStack {
                Spacer()
                Button("Not Now") { rig.answerWiFiPrompt(join: false) }
                    .buttonStyle(.glass)
                Button("Switch", action: submit)
                    .buttonStyle(.glassProminent)
                    .tint(Color.nodCoral)
                    .disabled(prompt.needsPassword && password.isEmpty)
            }
            .controlSize(.small)
        }
        .padding(.top, 2)
    }

    private func submit() {
        guard !prompt.needsPassword || !password.isEmpty else { return }
        rig.answerWiFiPrompt(join: true, password: password)
    }
}

struct CameraSettings: View {
    @Environment(Rig.self) private var rig

    var body: some View {
        @Bindable var rig = rig
        VStack(alignment: .leading, spacing: 14) {
            VStack(alignment: .leading, spacing: 3) {
                Text("Camera Wi-Fi").font(.headline)
                Text("Nod asks the camera for its network name and password over Bluetooth, so these are normally left alone. A password typed here is used for this session only.")
                    .font(.caption)
                    .foregroundStyle(.secondary)
                    .fixedSize(horizontal: false, vertical: true)
            }
            Form {
                TextField("Network", text: $rig.ssid, prompt: Text("OsmoPocket4-XXXX"))
                SecureField("Password", text: $rig.password)
                TextField("Address", text: $rig.host, prompt: Text("192.168.2.1"))
                Toggle("Wake the camera over Bluetooth", isOn: $rig.wakeOverBluetooth)
            }
            .formStyle(.columns)
            Text("While connected, your Mac is on the camera's network and offline.")
                .font(.caption)
                .foregroundStyle(.tertiary)
        }
        .padding(18)
        .frame(width: 340)
    }
}

/// The sky the demo camera looks at, as wallpaper.
struct DuskBackdrop: View {
    var body: some View {
        ZStack {
            LinearGradient(stops: [
                .init(color: .nodNight, location: 0),
                .init(color: Color(red: 0.10, green: 0.07, blue: 0.24), location: 0.45),
                .init(color: Color(red: 0.33, green: 0.15, blue: 0.36), location: 0.82),
                .init(color: Color(red: 0.62, green: 0.26, blue: 0.32), location: 1),
            ], startPoint: .top, endPoint: .bottom)

            RadialGradient(colors: [Color.nodAmber.opacity(0.42), Color.nodCoral.opacity(0.12), .clear],
                           center: UnitPoint(x: 0.5, y: 1.08), startRadius: 0, endRadius: 560)

            Canvas { context, size in
                // A fixed scatter of stars, thinning toward the horizon.
                var seed: UInt64 = 0x5EED_CAFE
                func next() -> Double {
                    seed = seed &* 6364136223846793005 &+ 1442695040888963407
                    return Double(seed >> 33) / Double(1 << 31)
                }
                for _ in 0..<170 {
                    let x = next() * size.width, y = pow(next(), 1.7) * size.height * 0.75
                    let r = 0.4 + next() * 0.9
                    let alpha = (0.25 + next() * 0.55) * (1 - y / (size.height * 0.8))
                    context.fill(Path(ellipseIn: CGRect(x: x, y: y, width: r * 2, height: r * 2)),
                                 with: .color(.white.opacity(alpha)))
                }
            }
        }
    }
}
