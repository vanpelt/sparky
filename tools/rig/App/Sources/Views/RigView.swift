import RigKit
import SwiftUI

/// One screen for the spikes: both cameras' state, the relay, the zoom rocker, and the log.
struct RigView: View {
    @ObservedObject var rig: Rig
    @ObservedObject var wifi: SonyWiFi
    @ObservedObject var pocketWiFi: PocketWiFi
    @State private var finding = false

    var body: some View {
        NavigationStack {
            List {
                if let alert = rig.alert {
                    Section {
                        Label(alert, systemImage: "exclamationmark.triangle.fill").foregroundStyle(.red)
                    }
                }

                Section("Sony a7 V · Bluetooth remote") {
                    row("Link", rig.sonyReady ? "Ready" : "Not connected")
                    row("Recording", rig.sonyRecording.map { $0 ? "Yes" : "No" } ?? "Not reported yet")
                    Button("Press Record") { rig.pressSonyRecord() }.disabled(!rig.sonyReady)
                }

                Section {
                    row("Bluetooth", rig.pocketStage.rawValue)
                    row("Wi-Fi", pocketWiFi.stage == .connected ? "Connected, \(pocketWiFi.host ?? "")" : pocketWiFi.stage.rawValue)
                    if let pocket = rig.pocket {
                        row("Mode", "\(pocket.modeName), \(pocket.resolutionName), \(pocket.framesPerSecond.map { "\($0)p" } ?? "?")")
                        row("Recording", pocket.isRecording ? "Yes, \(pocket.recordSeconds) s" : "No")
                    }
                    if rig.pocket == nil, let recording = rig.pocketRecording {
                        row("Recording", recording ? "Yes (it said OK)" : "No")
                    }
                    if let battery = rig.pocketBattery { row("Battery", "\(battery)%") }
                    HStack {
                        Button("Start") { rig.pocketRecord(true) }
                        Spacer()
                        Button("Stop") { rig.pocketRecord(false) }
                    }
                    .buttonStyle(.borderless)
                    .disabled(!rig.pocketConnected && !pocketWiFi.isConnected)
                    if let note = rig.pocketWiFiNote {
                        HStack {
                            ProgressView()
                            Text(note).foregroundStyle(.secondary)
                        }
                    } else if !pocketWiFi.isConnected, !pocketWiFi.ssid.isEmpty {
                        Button("Put the Pocket on Wi-Fi") { rig.connectPocketWiFi() }
                    }
                    NavigationLink(pocketWiFi.ssid.isEmpty ? "Set up Pocket Wi-Fi" : "Pocket Wi-Fi settings") {
                        PocketWiFiSettingsView(rig: rig, pocketWiFi: pocketWiFi)
                    }
                    Button("Pair again") { rig.hub.pocket.repair() }
                } header: {
                    Text("Pocket 4")
                } footer: {
                    if pocketWiFi.ssid.isEmpty {
                        Text("The Pocket 4 only records when told over Wi-Fi. Set up Pocket Wi-Fi so it joins the same network as the Sony.")
                    }
                }

                Section {
                    Toggle("Pocket follows the Sony", isOn: $rig.relayOn)
                } footer: {
                    Text("Keeps working with Rig in the background or the phone locked, as long as Rig isn't swiped away.")
                }

                Section("Zoom (PZ lens, over Bluetooth)") {
                    ZoomRockerView { rig.zoom($0) } onRelease: { rig.zoomRelease() }
                        .frame(height: 64)
                        .listRowInsets(EdgeInsets(top: 8, leading: 16, bottom: 8, trailing: 16))
                        .disabled(!rig.sonyReady)
                }

                let issues = rig.issues
                if !issues.isEmpty {
                    Section("Check") {
                        ForEach(issues) { Text($0.text) }
                    }
                }

                Section {
                    NavigationLink("Sony settings over Wi-Fi") { SonySettingsView(wifi: wifi) }
                    NavigationLink("Log") { LogView(rig: rig) }
                    row("Bluetooth", rig.bluetooth)
                }
            }
            .navigationTitle("Rig")
            .toolbar {
                Button("Cameras") {
                    rig.scan()
                    finding = true
                }
            }
            .sheet(isPresented: $finding, onDismiss: { rig.hub.stopScan() }) {
                FindView(rig: rig)
            }
        }
    }

    private func row(_ label: String, _ value: String) -> some View {
        LabeledContent(label, value: value)
    }
}

/// Cameras seen over Bluetooth. Pick one as the Sony and one as the Pocket; Rig reconnects to
/// them from then on.
struct FindView: View {
    @ObservedObject var rig: Rig
    @Environment(\.dismiss) private var dismiss

    var body: some View {
        NavigationStack {
            List {
                Section {
                    ForEach(rig.found) { found in
                        Button {
                            rig.use(found)
                            dismiss()
                        } label: {
                            VStack(alignment: .leading) {
                                Text("\(found.name) · \(found.kind == .sony ? "use as the Sony" : "use as the Pocket")")
                                Text("\(found.detail) · \(found.rssi) dBm").font(.caption).foregroundStyle(.secondary)
                            }
                        }
                    }
                } footer: {
                    Text("Sony: Menu › Network › Bluetooth: Bluetooth Function on, Bluetooth Rmt Ctrl on, then Pairing. The first press asks to pair. Pocket: the first connection asks you to accept on its screen.")
                }
            }
            .navigationTitle("Cameras")
            .toolbar { Button("Done") { dismiss() } }
        }
    }
}
