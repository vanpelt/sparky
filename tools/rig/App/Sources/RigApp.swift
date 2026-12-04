import SwiftUI

@main
struct RigApp: App {
    // Created at launch, so a relaunch by iOS for Bluetooth restoration finds the central again.
    @StateObject private var rig = Rig()

    var body: some Scene {
        WindowGroup {
            RigView(rig: rig, wifi: rig.wifi, pocketWiFi: rig.pocketWiFi)
        }
    }
}
