import AppKit
import SwiftUI

/// `Nod --tour <directory>`: a self-driving walk through the demo camera that
/// saves a PNG of the window at each stop. Handy for screenshots and for
/// checking the interface without a camera (or a hand on the mouse).
@MainActor
enum Tour {
    static var directory: String? {
        let args = CommandLine.arguments
        guard let i = args.firstIndex(of: "--tour"), i + 1 < args.count else { return nil }
        return args[i + 1]
    }

    static func run(_ rig: Rig, into directory: String) async {
        try? FileManager.default.createDirectory(atPath: directory, withIntermediateDirectories: true)
        rig.captureFolderOverride = URL(fileURLWithPath: directory).appendingPathComponent("captures")
        rig.captureTarget = .both
        func pause(_ seconds: Double) async { try? await Task.sleep(for: .seconds(seconds)) }
        func shot(_ name: String) async {
            rig.pokeChrome()
            await pause(0.35)
            snapshot(rig, to: "\(directory)/\(name).png")
        }

        await pause(1.2)
        await shot("1-welcome")

        // The Wi-Fi switch prompt, staged (there's no camera network to find here).
        rig.phase = .connecting
        rig.stepStates = [.wake: .done, .join: .active, .handshake: .pending]
        rig.wifiPrompt = Rig.WiFiPrompt(ssid: "OsmoPocket4-1A2B")
        await pause(0.8)
        await shot("1b-wifi-prompt")
        rig.wifiPrompt = Rig.WiFiPrompt(ssid: "OsmoPocket4-1A2B", needsPassword: true)
        await pause(0.8)
        await shot("1c-wifi-password")
        rig.wifiPrompt = nil
        rig.connect(demo: true)
        await pause(0.15)
        await shot("2-connecting")
        await pause(3)
        await shot("3-live")

        rig.padVector = CGVector(dx: 0.9, dy: -0.25)
        await pause(1.2)
        await shot("4-panning")
        rig.padVector = .zero
        await pause(0.6)

        rig.setVideoFormat(resolution: 10, frameRate: 3)   // 1080p 30
        rig.takePhoto()
        await pause(0.6)
        rig.toggleRecording()
        rig.showGrid = true
        rig.setZoom(2)
        await pause(2.2)
        rig.saveStill()   // at 2×: should come out at the full frame size
        await pause(3.5)
        await shot("5-recording-zoomed")

        rig.showGrid = false
        rig.setZoom(1)
        rig.toggleRecording()
        rig.level()
        await pause(2.5)
        await shot("6-leveled")
        NSApp.terminate(nil)
    }

    /// Renders the window's content offscreen (no Screen Recording permission
    /// needed), standing a still in for the live video layer.
    private static func snapshot(_ rig: Rig, to path: String) {
        guard let view = NSApp.windows.first(where: { $0.isVisible && $0.contentView != nil })?.contentView,
              let rep = view.bitmapImageRepForCachingDisplay(in: view.bounds) else { return }
        let host = find(VideoSurface.HostView.self, in: view)
        host?.still = rig.video.currentFrame(cropped: true)
        view.cacheDisplay(in: view.bounds, to: rep)
        host?.still = nil
        try? rep.representation(using: .png, properties: [:])?.write(to: URL(fileURLWithPath: path))
    }

    private static func find<V: NSView>(_ type: V.Type, in view: NSView) -> V? {
        if let match = view as? V { return match }
        for sub in view.subviews { if let match = find(type, in: sub) { return match } }
        return nil
    }
}
