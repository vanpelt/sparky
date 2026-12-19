import RigKit
import SwiftUI

/// The Sony's settings over Wi-Fi PTP/IP (Spike S3): read them, set the ones the camera offers.
/// Also lists every property code the camera reports, to find the a7 V's picture profile,
/// timecode and focus/zoom position codes.
struct SonySettingsView: View {
    @ObservedObject var rig: Rig
    @ObservedObject var wifi: SonyWiFi
    @AppStorage("rig.sony.host") private var host = ""
    @State private var user = ""
    @State private var password = ""
    @State private var showAll = false
    @State private var loginHelp = false

    var body: some View {
        List {
            PairingSection(rig: rig, kind: .sony)

            if wifi.overUSB {
                Section {
                    Label("Connected to the \(wifi.model) over USB-C", systemImage: "cable.connector")
                } header: {
                    Text("USB")
                } footer: {
                    Text("Settings, focus and the picture go over the cable while it's plugged in; Wi-Fi takes over again when you unplug it.")
                }
            }

            Section {
                if wifi.connected {
                    LabeledContent("Address", value: wifi.address ?? "")
                } else {
                    LabeledContent("Address") {
                        TextField("Find it", text: $host)
                            .keyboardType(.numbersAndPunctuation)
                            .autocorrectionDisabled()
                            .textInputAutocapitalization(.never)
                            .multilineTextAlignment(.trailing)
                    }
                }
                if !wifi.connected {
                    LabeledContent("User") {
                        TextField(wifi.needsLogin ? "Required" : "Saved, or type it", text: $user)
                            .autocorrectionDisabled()
                            .textInputAutocapitalization(.never)
                            .multilineTextAlignment(.trailing)
                    }
                    LabeledContent("Password") {
                        SecureField(wifi.needsLogin ? "Required" : "Saved, or type it", text: $password)
                            .multilineTextAlignment(.trailing)
                    }
                }
                if wifi.searching {
                    Button("Stop looking") { wifi.disconnect() }
                } else if wifi.connected {
                    Button("Disconnect") { wifi.disconnect() }
                    Button("Press Record (Wi-Fi)") { wifi.toggleRecord() }
                } else {
                    Button("Connect") {
                        let typed = !user.isEmpty && !password.isEmpty
                        wifi.connect(host: host, user: typed ? user : nil, password: typed ? password : nil)
                    }
                }
            } header: {
                Text("Connect over Wi-Fi")
            } footer: {
                Text(wifi.state + ". Rig reconnects on its own until you tap Disconnect. The camera takes one Wi-Fi remote at a time, so disconnect here before opening Monitor & Control.")
            }

            if !wifi.connected {
                Section {
                    DisclosureGroup(isExpanded: $loginHelp) {
                        Label("On the camera: MENU › Network › Network Option › Access Authen. Settings.", systemImage: "1.circle")
                        Label("Access Authen. is On. Access Authen. Info shows the User and Password, set at the factory. Or set your own under User and Password.",
                              systemImage: "2.circle")
                        Label("Type them above exactly, capitals included, and tap Connect. Rig keeps them for this camera.",
                              systemImage: "3.circle")
                        Text("Not the Wi-Fi Direct password (the DIRECT-… network's): that one joins the camera's own hotspot.")
                            .font(.footnote).foregroundStyle(.secondary)
                    } label: {
                        Label("Where's the login?", systemImage: "key")
                    }
                }
            }

            if wifi.notFound, !wifi.connected {
                Section {
                    Label("Remote Shooting is on: Menu › Network › Transfer/Remote › Remote Shoot Function › Remote Shooting.",
                          systemImage: "1.circle")
                    Label("The camera is on the same Wi-Fi as this iPhone (Network › Wi-Fi › Access Point Set), not a guest network, or on this iPhone's Personal Hotspot.",
                          systemImage: "2.circle")
                    Label("The camera is awake. Its Wi-Fi drops when it powers off or sleeps.", systemImage: "3.circle")
                } header: {
                    Text("Can't find the camera")
                } footer: {
                    Text(wifi.searching ? "Rig keeps looking for two minutes and connects as soon as the camera shows up." :
                        "Tap Connect to look again. Or type the camera's address, from Network › Wi-Fi › IP Address on the camera.")
                }
            }

            if wifi.connected {
                Section(wifi.model) {
                    ForEach(SonyCode.names.keys.sorted(), id: \.self) { code in
                        if let property = wifi.properties[code] {
                            setting(SonyCode.names[code] ?? "", property)
                        }
                    }
                }
                Section {
                    Toggle("Show every property", isOn: $showAll)
                    if showAll {
                        ForEach(wifi.properties.keys.sorted(), id: \.self) { code in
                            if let property = wifi.properties[code] {
                                LabeledContent(String(format: "%04X", code),
                                               value: String(format: "%llX · %ld choices", property.value, property.choices.count))
                                    .font(.caption.monospaced())
                            }
                        }
                    }
                }
            }
        }
        .navigationTitle("a7 V")
        .onChange(of: wifi.needsLogin, initial: true) { _, needs in if needs { loginHelp = true } }
    }

    @ViewBuilder
    private func setting(_ label: String, _ property: SonyProperty) -> some View {
        let current = SonyValues.describe(property.code, property.value)
        if property.choices.count > 1 {
            Picker(label, selection: Binding(get: { property.value }, set: { wifi.set(property.code, $0) })) {
                ForEach(property.choices, id: \.self) { value in
                    Text(SonyValues.describe(property.code, value)).tag(value)
                }
            }
        } else {
            LabeledContent(label, value: current)
        }
    }
}

struct LogView: View {
    @ObservedObject var rig: Rig

    var body: some View {
        ScrollViewReader { proxy in
            List(Array(rig.lines.enumerated()), id: \.offset) { item in
                Text(item.element).font(.caption.monospaced()).id(item.offset)
            }
            .onAppear { proxy.scrollTo(rig.lines.count - 1, anchor: .bottom) }
        }
        .navigationTitle("Log")
        .toolbar { ShareLink(item: rig.lines.joined(separator: "\n")) }
    }
}
