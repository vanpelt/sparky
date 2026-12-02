import SwiftUI

@main
struct NodApp: App {
    @State private var rig = Rig()
    @State private var lab = StreamLab()
    @Environment(\.openWindow) private var openWindow

    var body: some Scene {
        Window("Nod", id: "main") {
            RootView()
                .environment(rig)
                .frame(minWidth: 860, minHeight: 520)
                .preferredColorScheme(.dark)
        }
        .windowStyle(.hiddenTitleBar)
        .defaultSize(width: 1200, height: 675)
        .commands {
            CommandGroup(replacing: .newItem) {}
            CommandMenu("Camera") {
                Button("Connect") { rig.connect(demo: false) }
                    .keyboardShortcut("k")
                    .disabled(rig.phase == .live || rig.phase == .connecting)
                Button("Try the Demo Camera") { rig.connect(demo: true) }
                    .keyboardShortcut("d")
                    .disabled(rig.phase == .live || rig.phase == .connecting)
                Button("Disconnect") { rig.disconnect(restoreWiFi: true) }
                    .keyboardShortcut("k", modifiers: [.command, .shift])
                    .disabled(rig.phase == .idle)
                Divider()
                // Single-key shortcuts (space, return, +, −, G, L) are handled by Rig while live.
                Button(rig.isRecording ? "Stop Recording" : "Record") { rig.toggleRecording() }
                    .disabled(rig.phase != .live)
                Button("Take Photo") { rig.takePhoto() }
                    .disabled(rig.phase != .live)
                Button("Save Still to This Mac") { rig.saveStill() }
                    .keyboardShortcut("s")
                    .disabled(rig.phase != .live || !rig.hasVideo)
                Picker("Save Photos and Clips", selection: Bindable(rig).captureTarget) {
                    ForEach(CaptureTarget.allCases) { Text($0.title).tag($0) }
                }
                .disabled(rig.isRecording)
                Button("Level Horizon") { rig.level() }
                    .disabled(rig.phase != .live || !rig.telemetry.hasAttitude)
                Divider()
                Button("Zoom In") { rig.setZoom(rig.zoom * 1.5) }
                    .keyboardShortcut("+")
                    .disabled(rig.phase != .live)
                Button("Zoom Out") { rig.setZoom(rig.zoom / 1.5) }
                    .keyboardShortcut("-")
                    .disabled(rig.phase != .live)
                Button("Actual Size") { rig.setZoom(1) }
                    .keyboardShortcut("0")
                    .disabled(rig.phase != .live)
                Toggle("Show Grid", isOn: Bindable(rig).showGrid)
                Divider()
                Button("1080p Livestream Experiment…") { openWindow(id: "lab") }
            }
        }

        Window("Stream Lab", id: "lab") {
            StreamLabView()
                .environment(rig)
                .environment(lab)
                .preferredColorScheme(.dark)
        }
        .windowResizability(.contentSize)
    }
}

struct RootView: View {
    @Environment(Rig.self) private var rig

    var body: some View {
        ZStack {
            Color.black
            switch rig.phase {
            case .live:
                Viewfinder()
                    .transition(.opacity)
            default:
                WelcomeView()
                    .transition(.opacity.combined(with: .scale(scale: 1.03)))
            }
        }
        .ignoresSafeArea()
    }
}
