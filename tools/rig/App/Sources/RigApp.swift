import SwiftUI

@main
struct RigApp: App {
    // Created at launch, so a relaunch by iOS for Bluetooth restoration finds the central again.
    @StateObject private var rig = Rig()

    var body: some Scene {
        WindowGroup {
            RigView(rig: rig, wifi: rig.wifi, pocketWiFi: rig.pocketWiFi)
                #if DEBUG
                .demoFrame()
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

#if DEBUG
extension View {
    /// `--demo-size=669x951`: lay Rig out in a screen of that size, centred in a bigger simulator,
    /// for screens the simulator can't show by itself (the iPhone Duo opened, from an iPad).
    @ViewBuilder func demoFrame() -> some View {
        let argument = ProcessInfo.processInfo.arguments.first { $0.hasPrefix("--demo-size=") }
        let parts = argument?.dropFirst("--demo-size=".count).split(separator: "x").compactMap { Double($0) } ?? []
        if parts.count == 2 {
            // Room for a phone's status bar and home indicator, which the iPad's frame lacks.
            self.padding(.top, 44)
                .padding(.bottom, 24)
                .frame(width: parts[0], height: parts[1])
                .clipShape(.rect(cornerRadius: 40))
                .overlay { RoundedRectangle(cornerRadius: 40).stroke(.gray, lineWidth: 2) }
                .frame(maxWidth: .infinity, maxHeight: .infinity)
                .background(.black)
        } else {
            self
        }
    }
}
#endif
