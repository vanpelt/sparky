import SwiftUI

/// The Pocket: its Bluetooth pairing, then which network it joins in station mode (what it's
/// doing now, the networks to send it to, the details).
struct PocketWiFiSettingsView: View {
    @ObservedObject var rig: Rig
    @ObservedObject var pocketWiFi: PocketWiFi
    @ObservedObject var phone: PhoneNetwork
    /// The network whose password is being typed, if any.
    @State private var asking: String?
    @State private var password = ""
    @State private var other = false
    @State private var otherName = ""
    @State private var showPassword = false
    @FocusState private var focus: Field?

    private enum Field { case password, otherName }

    init(rig: Rig, pocketWiFi: PocketWiFi) {
        self.rig = rig
        self.pocketWiFi = pocketWiFi
        phone = rig.phoneNetwork
    }

    var body: some View {
        List {
            PairingSection(rig: rig, kind: .pocket)

            Section { now }

            Section {
                ForEach(networks, id: \.self) { network in
                    networkRow(network)
                    if asking == network { passwordEntry(for: network) }
                }
                if other {
                    TextField("Network name", text: $otherName)
                        .textInputAutocapitalization(.never)
                        .autocorrectionDisabled()
                        .focused($focus, equals: .otherName)
                        .submitLabel(.next)
                        .onSubmit { focus = .password }
                    passwordEntry(for: otherName)
                } else {
                    Button("Other network…", systemImage: "plus") {
                        asking = nil
                        password = ""
                        other = true
                        focus = .otherName
                    }
                }
            } header: {
                Text("Send the Pocket to")
            } footer: {
                Text("""
                The Pocket records only over Wi-Fi. Any network that reaches the phone and the Sony \
                works, other VLANs included. Each time it powers on, Rig sends it back to the last \
                network it came up on (the checkmark). Swipe left on a network to forget it. \
                Pockets can't join WPA3-only networks.
                """)
            }

            Section("Details") {
                row("Wi-Fi", pocketWiFi.stage.rawValue)
                if let host = pocketWiFi.host, pocketWiFi.isConnected { row("Address", host) }
                Button("Look for it again", systemImage: "arrow.clockwise") {
                    rig.cancelPocketWiFi()
                    rig.connectPocketWiFi(join: false)
                }
                .disabled(pocketWiFi.isConnected)
            }

            Section {
                DisclosureGroup("Bluetooth experiments") {
                    if let step = rig.pocketProbe {
                        Text(step).foregroundStyle(.orange)
                    } else {
                        Button("Record-command probe over Bluetooth (\(PocketProbe.duration) s)") { rig.runPocketProbe() }
                            .disabled(!rig.pocketConnected)
                        Button("Read the Pocket's settings (\(PocketKeyScan.duration) s)") { rig.runPocketKeyScan() }
                            .disabled(!rig.pocketConnected)
                    }
                    Text("Kept for the record: none of these made the Pocket 4 record. See DESIGN.md.")
                        .font(.footnote).foregroundStyle(.secondary)
                }
            }
        }
        .navigationTitle("Pocket")
        .onAppear { phone.refresh() }
    }

    // MARK: What it's doing

    @ViewBuilder private var now: some View {
        if let note = rig.pocketWiFiNote {
            HStack(spacing: 12) {
                ProgressView()
                Text(note)
                Spacer(minLength: 8)
                Button("Cancel") { rig.cancelPocketWiFi() }
                    .buttonStyle(.bordered)
            }
        } else if pocketWiFi.isConnected {
            Label {
                VStack(alignment: .leading, spacing: 2) {
                    Text("On Wi-Fi, ready to record")
                    Text(pocketWiFi.host ?? "").font(.footnote).foregroundStyle(.secondary)
                }
            } icon: {
                Image(systemName: "checkmark.circle.fill").foregroundStyle(.green)
            }
        } else if !rig.pocketConnected {
            Label("Turn the Pocket on. Rig reaches it over Bluetooth first, then sends it to the network below.",
                  systemImage: "power")
        } else {
            Label(pocketWiFi.ssid.isEmpty ? "Pick a network below to put the Pocket on Wi-Fi." : "Not on Wi-Fi yet. Pick a network below.",
                  systemImage: "wifi.exclamationmark")
        }
        if let problem = rig.pocketWiFiProblem {
            Label(problem, systemImage: "exclamationmark.triangle.fill")
                .foregroundStyle(.orange)
        }
    }

    // MARK: Networks

    /// The phone's network first, then the saved ones.
    private var networks: [String] {
        var list: [String] = []
        if let current = phone.ssid { list.append(current) }
        for saved in pocketWiFi.savedNetworks where !list.contains(saved) { list.append(saved) }
        return list
    }

    private func networkRow(_ network: String) -> some View {
        let chosen = network == pocketWiFi.ssid
        let failed = pocketWiFi.failedNetworks.contains(network)
        var notes: [String] = []
        if network == pocketWiFi.goodNetwork { notes.append("Worked last time") }
        if network == phone.ssid { notes.append("The phone is on it") }
        if failed { notes.append("Couldn't join") }
        if !pocketWiFi.hasPassword(for: network) { notes.append("Needs its password") }
        return Button {
            choose(network)
        } label: {
            HStack {
                VStack(alignment: .leading, spacing: 2) {
                    Text(network).foregroundStyle(.primary)
                    if !notes.isEmpty {
                        Text(notes.joined(separator: " · "))
                            .font(.footnote)
                            .foregroundStyle(failed ? Color.orange : .secondary)
                    }
                }
                Spacer()
                if chosen { Image(systemName: "checkmark").foregroundStyle(.tint) }
            }
            .contentShape(.rect)
        }
        .buttonStyle(.plain)
        .swipeActions {
            if pocketWiFi.hasPassword(for: network) {
                Button("Forget", role: .destructive) {
                    if asking == network { asking = nil }
                    rig.forgetPocketNetwork(network)
                }
                Button("Password") { ask(network) }.tint(.blue)
            }
        }
    }

    /// A network with a saved password goes now; one without asks for it first.
    private func choose(_ network: String) {
        other = false
        if pocketWiFi.hasPassword(for: network), asking != network {
            asking = nil
            rig.sendPocket(to: network, password: nil)
        } else {
            ask(network)
        }
    }

    private func ask(_ network: String) {
        other = false
        password = ""
        asking = network
        focus = .password
    }

    @ViewBuilder private func passwordEntry(for network: String) -> some View {
        HStack {
            Group {
                if showPassword {
                    TextField(network.isEmpty ? "Password" : "Password for \(network)", text: $password)
                } else {
                    SecureField(network.isEmpty ? "Password" : "Password for \(network)", text: $password)
                }
            }
            .textInputAutocapitalization(.never)
            .autocorrectionDisabled()
            .focused($focus, equals: .password)
            .submitLabel(.join)
            .onSubmit { send(network) }
            Button(showPassword ? "Hide password" : "Show password", systemImage: showPassword ? "eye.slash" : "eye") {
                showPassword.toggle()
            }
            .labelStyle(.iconOnly)
            .buttonStyle(.borderless)
            .foregroundStyle(.secondary)
        }
        HStack {
            Button(rig.pocketConnected ? "Send the Pocket there" : "Save, and send it when it's on") { send(network) }
                .disabled(network.isEmpty)
            Spacer()
            Button("Cancel", role: .cancel) {
                asking = nil
                other = false
                password = ""
                focus = nil
            }
            .foregroundStyle(.secondary)
        }
        .buttonStyle(.borderless)
    }

    private func send(_ network: String) {
        guard !network.isEmpty else { return }
        rig.sendPocket(to: network, password: password)
        asking = nil
        other = false
        otherName = ""
        password = ""
        focus = nil
    }

    private func row(_ title: String, _ value: String) -> some View {
        LabeledContent(title, value: value)
    }
}
