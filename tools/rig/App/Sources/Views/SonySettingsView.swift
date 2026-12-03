import RigKit
import SwiftUI

/// The Sony's settings over Wi-Fi PTP/IP (Spike S3): read them, set the ones the camera offers.
/// Also lists every property code the camera reports, to find the a7 V's picture profile,
/// timecode and focus/zoom position codes.
struct SonySettingsView: View {
    @ObservedObject var wifi: SonyWiFi
    @AppStorage("rig.sony.host") private var host = ""
    @State private var user = ""
    @State private var password = ""
    @State private var showAll = false

    var body: some View {
        List {
            Section {
                TextField("Camera address (empty: iPhone hotspot)", text: $host)
                    .keyboardType(.numbersAndPunctuation)
                    .autocorrectionDisabled()
                    .textInputAutocapitalization(.never)
                if wifi.needsLogin {
                    TextField("User (Access Authen. Info)", text: $user)
                        .autocorrectionDisabled()
                        .textInputAutocapitalization(.never)
                    SecureField("Password", text: $password)
                }
                if wifi.connected {
                    Button("Disconnect") { wifi.disconnect() }
                    Button("Press Record (Wi-Fi)") { wifi.toggleRecord() }
                } else {
                    Button("Connect") {
                        wifi.connect(host: host, user: wifi.needsLogin ? user : nil, password: wifi.needsLogin ? password : nil)
                    }
                }
            } footer: {
                Text(wifi.state + ". Close Monitor & Control first: the camera takes one Wi-Fi remote at a time.")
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
        .navigationTitle("Sony over Wi-Fi")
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
