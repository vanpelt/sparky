import SwiftUI

/// The top of a camera's screen: its Bluetooth link. Not paired, it looks for the camera nearby
/// and pairs with a tap, so there's no separate "Add a camera" step to find.
struct PairingSection: View {
    @ObservedObject var rig: Rig
    let kind: BLEHub.Kind

    private var name: String { kind == .sony ? "a7 V" : "Pocket" }
    private var isPaired: Bool { rig.paired.contains(kind) }
    private var nearby: [BLEHub.Found] { rig.found.filter { $0.kind == kind } }

    var body: some View {
        Section {
            if isPaired { paired } else { unpaired }
        } header: {
            Text("Bluetooth")
        } footer: {
            footer
        }
        // Look while this screen is up and nothing's paired; picking one, or forgetting, flips it.
        .task(id: isPaired) {
            if isPaired { rig.hub.stopScan() } else { rig.scan() }
        }
        .onDisappear { rig.hub.stopScan() }
    }

    @ViewBuilder private var paired: some View {
        HStack {
            Text("Status")
            Spacer()
            Text(status).foregroundStyle(.secondary)
        }
        if kind == .pocket, rig.pocketHangUps >= 2 {
            Label("""
                  The Pocket keeps hanging up as soon as Rig connects. Another phone probably has it: \
                  swipe Rig (or DJI Mimo) away on that phone and Rig here will get it.
                  """, systemImage: "exclamationmark.triangle.fill")
                .foregroundStyle(.orange)
        }
        if kind == .pocket, rig.pocketStage != .idle, rig.pocketStage != .discovering {
            Button("Pair again", systemImage: "arrow.triangle.2.circlepath") { rig.hub.pocket.repair() }
        }
        Button("Forget this \(name)", systemImage: "xmark.circle", role: .destructive) { rig.forget(kind) }
    }

    @ViewBuilder private var unpaired: some View {
        Label("Not paired", systemImage: "link.badge.plus")
            .foregroundStyle(.orange)
        if nearby.isEmpty {
            HStack(spacing: 12) {
                ProgressView()
                Text(rig.bluetooth == "Bluetooth on" ? "Looking for the \(name) nearby" : rig.bluetooth)
                    .foregroundStyle(.secondary)
            }
        }
        ForEach(nearby) { found in
            Button {
                rig.use(found)
            } label: {
                HStack {
                    VStack(alignment: .leading, spacing: 2) {
                        Text("Pair with \(found.name)").font(.body.weight(.medium))
                        Text(found.detail).font(.footnote).foregroundStyle(.secondary)
                    }
                    Spacer()
                    Image(systemName: "cellularbars", variableValue: FindView.signal(found.rssi))
                        .foregroundStyle(.secondary)
                }
            }
            .tint(.primary)
        }
    }

    private var footer: Text {
        if isPaired {
            return Text("Rig connects to the \(name) by itself whenever it's on and in range.")
        }
        switch kind {
        case .sony:
            return Text("On the a7 V: Menu › Network › Bluetooth, turn on Bluetooth Function and Bluetooth Rmt Ctrl, then Pairing. iOS asks to pair once you tap it here.")
        case .pocket:
            return Text("Turn the Pocket on and keep it close. The first time, accept the request on its screen. A Pocket that another phone is using won't show up or won't stay connected.")
        }
    }

    private var status: String {
        switch kind {
        case .sony:
            return rig.sonyReady ? "Connected" : "Not connected (off or out of range)"
        case .pocket:
            if rig.pocketHangUps >= 2 { return "Hung up: another phone has it?" }
            return rig.pocketStage == .idle ? "Not connected (off or out of range)" : rig.pocketStage.rawValue
        }
    }
}
