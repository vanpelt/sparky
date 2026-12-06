import SwiftUI

/// The network the Pocket joins in station mode, and the Bluetooth experiments that showed why.
struct PocketWiFiSettingsView: View {
    @ObservedObject var rig: Rig
    @ObservedObject var pocketWiFi: PocketWiFi
    @State private var ssid = ""
    @State private var password = ""

    var body: some View {
        List {
            Section {
                TextField("Network name", text: $ssid)
                    .textInputAutocapitalization(.never)
                    .autocorrectionDisabled()
                SecureField("Password", text: $password)
                Button("Save and send the Pocket there") {
                    pocketWiFi.ssid = ssid
                    pocketWiFi.password = password
                    rig.connectPocketWiFi()
                }
                .disabled(ssid.isEmpty || !rig.pocketConnected || rig.pocketWiFiNote != nil || pocketWiFi.isConnected)
                if let note = rig.pocketWiFiNote {
                    HStack {
                        ProgressView()
                        Text(note).foregroundStyle(.secondary)
                    }
                } else if pocketWiFi.isConnected {
                    Label("The Pocket is on Wi-Fi at \(pocketWiFi.host ?? "")", systemImage: "checkmark.circle.fill")
                        .foregroundStyle(.green)
                }
            } header: {
                Text("Network for the Pocket")
            } footer: {
                Text("""
                The Pocket 4 acknowledges record commands over Bluetooth but ignores them; over Wi-Fi \
                it records. Rig asks it over Bluetooth to join this network, then talks to it there. \
                Use the network the phone and the Sony are on: at home your Wi-Fi, in the field the \
                phone's Personal Hotspot. WPA2 works; WPA3-only networks may not.
                """)
            }

            Section("Status") {
                row("Bluetooth", rig.pocketStage.rawValue)
                row("Wi-Fi", pocketWiFi.stage.rawValue)
                if let host = pocketWiFi.host { row("Address", host) }
                Button("Look for it on the network") { rig.connectPocketWiFi() }
                    .disabled(rig.pocketWiFiNote != nil || pocketWiFi.isConnected)
            }

            Section {
                if let step = rig.pocketProbe {
                    Text(step).foregroundStyle(.orange)
                } else {
                    Button("Record-command probe over Bluetooth (\(PocketProbe.duration) s)") { rig.runPocketProbe() }
                        .disabled(!rig.pocketConnected)
                    Button("Read the Pocket's settings (\(PocketKeyScan.duration) s)") { rig.runPocketKeyScan() }
                        .disabled(!rig.pocketConnected)
                }
            } header: {
                Text("Bluetooth experiments")
            } footer: {
                Text("Kept for the record: none of these made the Pocket 4 record. See DESIGN.md.")
            }
        }
        .navigationTitle("Pocket Wi-Fi")
        .onAppear {
            ssid = pocketWiFi.ssid
            password = pocketWiFi.password
        }
    }

    private func row(_ title: String, _ value: String) -> some View {
        HStack {
            Text(title)
            Spacer()
            Text(value).foregroundStyle(.secondary)
        }
    }
}
