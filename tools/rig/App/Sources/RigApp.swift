import SwiftUI

@main
struct RigApp: App {
    // Created at launch, so a relaunch by iOS for Bluetooth restoration finds the central again.
    @StateObject private var rig = Rig()

    var body: some Scene {
        WindowGroup {
            RigView(rig: rig, wifi: rig.wifi, pocketWiFi: rig.pocketWiFi)
                #if DEBUG
                .onAppear {
                    // `--demo-landscape`: turn sideways for screenshots, the simulator having no hands.
                    guard ProcessInfo.processInfo.arguments.contains("--demo-landscape"),
                          let scene = UIApplication.shared.connectedScenes.first as? UIWindowScene else { return }
                    scene.requestGeometryUpdate(.iOS(interfaceOrientations: .landscapeRight))
                }
                #endif
        }
    }
}
