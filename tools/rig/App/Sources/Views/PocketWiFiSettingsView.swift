import SwiftUI

/// The network the Pocket joins in station mode, and the Bluetooth experiments that showed why.
struct PocketWiFiSettingsView: View {
    @ObservedObject var rig: Rig
    @ObservedObject var pocketWiFi: PocketWiFi
    @ObservedObject var phone: PhoneNetwork
    @State private var password = ""
    @State private var otherName = ""
    @State private var otherPassword = ""
    @State private var other = false
    @FocusState private var typing: Bool

    init(rig: Rig, pocketWiFi: PocketWiFi) {
        self.rig = rig
        self.pocketWiFi = pocketWiFi
        phone = rig.phoneNetwork
    }

    private var busy: Bool { rig.pocketWiFiNote != nil }

    var body: some View {
        List {
            Section {
                if pocketWiFi.isConnected {
                    Label("On \(pocketWiFi.ssid.isEmpty ? "Wi-Fi" : pocketWiFi.ssid) at \(pocketWiFi.host ?? "")",
                          systemImage: "checkmark.circle.fill")
                        .foregroundStyle(.green)
                } else if let network = phone.ssid {
                    LabeledContent("Your phone is on", value: network)
                    SecureField("Password for \(network)", text: $password)
                        .focused($typing)
                        .submitLabel(.go)
                        .onSubmit { send(network, password) }
                    Button("Send the Pocket to \(network)") { send(network, password) }
                        .disabled(busy)
                } else if phone.locationRefused {
                    Text("Rig can't see which network the phone is on: iOS only tells apps that are allowed your location.")
                        .foregroundStyle(.secondary)
                    Button("Allow location in Settings") {
                        UIApplication.shared.open(URL(string: UIApplication.openSettingsURLString)!)
                    }
                } else {
                    Text("The phone isn't on Wi-Fi. Join the network the Sony is on, or turn on Personal Hotspot.")
                        .foregroundStyle(.secondary)
                }
                if let note = rig.pocketWiFiNote {
                    HStack {
                        ProgressView()
                        Text(note).foregroundStyle(.secondary)
                    }
                } else if !pocketWiFi.isConnected, !rig.pocketConnected {
                    Text("Turn the Pocket on: Rig sends it to the network over Bluetooth.")
                        .font(.footnote).foregroundStyle(.secondary)
                }
            } header: {
                Text("Wi-Fi for the Pocket")
            } footer: {
                Text("""
                The Pocket only records over Wi-Fi, on the same network as the phone and the Sony. \
                Rig remembers each network's password and moves the Pocket when the phone moves \
                (home Wi-Fi, Personal Hotspot). WPA2 works; WPA3-only networks may not.
                """)
            }

            Section {
                DisclosureGroup("Another network", isExpanded: $other) {
                    TextField("Network name", text: $otherName)
                        .textInputAutocapitalization(.never)
                        .autocorrectionDisabled()
                    SecureField("Password", text: $otherPassword)
                    Button("Send the Pocket there") { send(otherName, otherPassword) }
                        .disabled(otherName.isEmpty || busy)
                }
            }

            Section("Status") {
                row("Bluetooth", rig.pocketStage.rawValue)
                row("Wi-Fi", pocketWiFi.stage.rawValue)
                if let host = pocketWiFi.host { row("Address", host) }
                if !pocketWiFi.ssid.isEmpty { row("Network", pocketWiFi.ssid) }
                Button("Look for it on the network") { rig.connectPocketWiFi() }
                    .disabled(busy || pocketWiFi.isConnected)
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
            otherName = pocketWiFi.ssid
            phone.refresh { network in
                guard let network else { return }
                if pocketWiFi.hasPassword(for: network) {
                    password = pocketWiFi.password(for: network)
                } else if !pocketWiFi.isConnected {
                    typing = true
                }
            }
        }
    }

    private func send(_ network: String, _ password: String) {
        typing = false
        rig.sendPocket(to: network, password: password)
    }

    private func row(_ title: String, _ value: String) -> some View {
        HStack {
            Text(title)
            Spacer()
            Text(value).foregroundStyle(.secondary)
        }
    }
}
