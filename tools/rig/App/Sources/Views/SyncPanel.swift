import RigKit
import SwiftUI

/// The two cameras' settings side by side, with the differences called out and, where Rig can,
/// fixed in one tap.
struct SyncPanel: View {
    @ObservedObject var rig: Rig
    @ObservedObject var wifi: SonyWiFi

    var body: some View {
        let rows = rig.sync
        let drift = RigSync.drift(rows)
        VStack(alignment: .leading, spacing: 0) {
            header(drift: drift, rows: rows)
                .padding(.bottom, 10)
            HStack(spacing: SyncRow.spacing) {
                Spacer()
                Text("a7 V").frame(width: SyncRow.valueWidth, alignment: .trailing)
                Color.clear.frame(width: SyncRow.signWidth)
                Text("Pocket 4").frame(width: SyncRow.valueWidth, alignment: .leading)
            }
            .font(.footnote)
            .foregroundStyle(.secondary)
            .padding(.bottom, 6)
            ForEach(rows) { row in
                Divider()
                SyncRow(row: row)
            }
            ForEach(rows.filter { $0.state == .differ && ($0.fix != nil || $0.hint != nil) }) { row in
                remedy(row).padding(.top, 12)
            }
            if !wifi.connected {
                NavigationLink { SonySettingsView(rig: rig, wifi: wifi) } label: {
                    Label("Connect the a7 V over Wi-Fi to compare its settings", systemImage: "wifi")
                        .font(.footnote)
                }
                .padding(.top, 12)
            }
            let issues = rig.issues
            if !issues.isEmpty {
                VStack(alignment: .leading, spacing: 8) {
                    ForEach(issues) { issue in
                        Label(issue.text, systemImage: "exclamationmark.circle.fill")
                            .font(.footnote)
                            .foregroundStyle(Color.drift)
                    }
                }
                .padding(.top, 12)
            }
        }
        .frame(maxWidth: .infinity, alignment: .leading)
        .padding(16)
        .glassEffect(.regular.tint(drift.isEmpty ? .clear : .drift.opacity(0.12)), in: .rect(cornerRadius: 22))
        .animation(.smooth, value: rows)
    }

    @ViewBuilder
    private func header(drift: [RigSync.Row], rows: [RigSync.Row]) -> some View {
        let known = rows.filter(\.important).allSatisfy { $0.state != .unknown }
        HStack(spacing: 8) {
            if !drift.isEmpty {
                Image(systemName: "exclamationmark.triangle.fill").foregroundStyle(Color.drift)
                Text(drift.count == 1 ? "\(drift[0].title) differs" : "\(drift.count) settings differ")
            } else if known {
                Image(systemName: "checkmark.circle.fill").foregroundStyle(Color.cue)
                Text("Cameras match")
            } else {
                Image(systemName: "circle.dashed").foregroundStyle(.secondary)
                Text("Waiting for both cameras")
            }
        }
        .font(.headline)
        .contentTransition(.symbolEffect(.replace))
    }

    @ViewBuilder
    private func remedy(_ row: RigSync.Row) -> some View {
        if let fix = row.fix {
            Button { rig.apply(fix) } label: {
                Text("Set the a7 V to \(fix.label)")
                    .font(.body.weight(.semibold))
                    .frame(maxWidth: .infinity)
            }
            .buttonStyle(.glassProminent)
            .tint(.drift)
            .controlSize(.large)
            .disabled(rig.sonyRecording == true)
            if rig.sonyRecording == true {
                Text("Cut first: the a7 V can't change frame rate while rolling.")
                    .font(.footnote).foregroundStyle(.secondary)
            }
        } else if let hint = row.hint {
            Text(hint).font(.footnote).foregroundStyle(.secondary)
        }
    }
}

private struct SyncRow: View {
    let row: RigSync.Row

    static let valueWidth: CGFloat = 76
    static let signWidth: CGFloat = 20
    static let spacing: CGFloat = 10

    var body: some View {
        HStack(alignment: .firstTextBaseline, spacing: Self.spacing) {
            Text(row.title)
                .font(.subheadline)
                .foregroundStyle(.secondary)
                .frame(maxWidth: .infinity, alignment: .leading)
            value(row.sony)
                .frame(width: Self.valueWidth, alignment: .trailing)
            sign
            value(row.pocket)
                .frame(width: Self.valueWidth, alignment: .leading)
        }
        .padding(.vertical, 10)
        .accessibilityElement(children: .ignore)
        .accessibilityLabel("\(row.title): a7 V \(row.sony ?? "unknown"), Pocket \(row.pocket ?? "unknown")")
        .accessibilityValue(row.state == .differ ? "Different" : row.state == .match ? "Same" : "")
    }

    private var tint: Color {
        row.state == .differ ? (row.important ? .drift : .secondary) : .primary
    }

    private func value(_ text: String?) -> some View {
        Text(text ?? "--")
            .font(.readout(17))
            .lineLimit(1)
            .minimumScaleFactor(0.7)
            .foregroundStyle(text == nil ? AnyShapeStyle(.quaternary) : AnyShapeStyle(tint))
    }

    /// Between the two values: equal, not equal, or not known yet.
    private var sign: some View {
        Group {
            switch row.state {
            case .match: Image(systemName: "equal").foregroundStyle(Color.cue)
            case .differ: Image(systemName: "notequal").foregroundStyle(row.important ? Color.drift : .secondary)
            case .unknown: Image(systemName: "minus").foregroundStyle(.quaternary)
            }
        }
        .font(.footnote.weight(.bold))
        .frame(width: Self.signWidth)
    }
}
