import DailiesKit
import SwiftUI

/// The shoot cut down to its best moments: find them, watch each one, keep or drop it, trim it,
/// and send what's kept to Resolve.
struct SelectsView: View {
    @Environment(Library.self) private var library
    var shoot: Shoot

    var body: some View {
        VStack(spacing: 0) {
            controls
            Divider()
            if let sel = library.selects {
                summary(sel)
                ScrollViewReader { proxy in
                    ScrollView {
                        LazyVStack(alignment: .leading, spacing: 6, pinnedViews: [.sectionHeaders]) {
                            ForEach(scenes(sel), id: \.0) { scene, picks in
                                Section {
                                    ForEach(picks, id: \.key) { p in
                                        PickRow(pick: p).id(p.key)
                                    }
                                } header: {
                                    sceneHeader(scene, picks)
                                }
                            }
                        }
                        .padding(.horizontal, 14)
                        .padding(.bottom, 14)
                    }
                    .onChange(of: library.activePick) { _, key in
                        if let key { withAnimation { proxy.scrollTo(key) } }
                    }
                }
            } else {
                ContentUnavailableView {
                    Label("No selects yet", systemImage: "star")
                } description: {
                    Text(library.missingProxies.count == shoot.clips.count
                         ? "Selects are found from the proxies. Make proxies first."
                         : "Dailies watches and listens to every clip's proxy and picks the best moments across cameras.")
                } actions: {
                    Button("Find Selects") { library.findSelects() }
                        .buttonStyle(.borderedProminent)
                        .disabled(library.jobs.isRunning || library.missingProxies.count == shoot.clips.count)
                }
            }
        }
    }

    private var controls: some View {
        @Bindable var library = library
        return HStack(spacing: 12) {
            Picker("Favour", selection: $library.preset) {
                Text("Blend").tag(InterestWeights.Preset.blend)
                Text("People").tag(InterestWeights.Preset.people)
                Text("Action").tag(InterestWeights.Preset.action)
                Text("Scenery").tag(InterestWeights.Preset.scenery)
            }
            .pickerStyle(.segmented)
            .labelsHidden()
            .fixedSize()
            .help("What to favour when picking")
            Picker("Length", selection: $library.length) {
                Text("Auto").tag(Double?.none)
                ForEach([30.0, 60, 90, 120, 180, 300, 600], id: \.self) { s in
                    Text(formatDuration(s)).tag(Double?.some(s))
                }
            }
            .fixedSize()
            .help("Auto: 15% of the footage, between 30 s and 5 min")
            TextField("Search, e.g. “smokestacks”", text: $library.query)
                .textFieldStyle(.roundedBorder)
                .frame(minWidth: 120, maxWidth: 240)
                .onSubmit { library.findSelects() }
                .help("Find moments that match a description (MobileCLIP) instead of the best overall")
            Button(library.query.isEmpty ? "Find Selects" : "Search") { library.findSelects() }
                .disabled(library.jobs.isRunning)
            Spacer(minLength: 0)
            if let sel = library.selects {
                Button { library.sendSelects() } label: { Label("Send Selects", systemImage: "arrow.up.forward.app") }
                    .buttonStyle(.borderedProminent)
                    .disabled(library.jobs.isRunning || !sel.picks.contains { !$0.isDropped })
                    .help("Add a “Selects \(shoot.day)” timeline of the kept picks to the shoot's Resolve project")
            }
        }
        .font(.callout)
        .padding(.horizontal, 14)
        .padding(.vertical, 8)
    }

    private func summary(_ sel: Selects) -> some View {
        let kept = sel.picks.filter { !$0.isDropped }
        var text = "\(kept.count) of \(sel.picks.count) picks kept · \(formatDuration(sel.keptTotal)) from \(formatDuration(sel.footage)) of footage · \(sel.preset)"
        if let q = sel.query { text += " · search “\(q)”" }
        return HStack {
            Text(text).foregroundStyle(.secondary)
            Spacer()
            Text("Click a pick to watch it loop. Space plays and pauses.").foregroundStyle(.tertiary)
        }
        .font(.callout)
        .padding(.horizontal, 14)
        .padding(.vertical, 6)
    }

    private func sceneHeader(_ scene: Int, _ picks: [Selects.Pick]) -> some View {
        let kept = picks.filter { !$0.isDropped }
        return HStack {
            Text("Scene \(scene)").font(.headline)
            Text("\(kept.count) picks · \(formatDuration(kept.map(\.duration).reduce(0, +)))").foregroundStyle(.secondary)
            Spacer()
        }
        .padding(.vertical, 6)
        .background(.background)
    }

    private func scenes(_ sel: Selects) -> [(Int, [Selects.Pick])] {
        var out: [(Int, [Selects.Pick])] = []
        for p in sel.picks {
            if out.last?.0 == p.scene { out[out.count - 1].1.append(p) } else { out.append((p.scene, [p])) }
        }
        return out
    }
}

struct PickRow: View {
    @Environment(Library.self) private var library
    var pick: Selects.Pick

    var body: some View {
        let active = library.activePick == pick.key
        let cam = Camera(rawValue: pick.camera) ?? .dji
        let clip = library.clip(id: pick.id)
        HStack(alignment: .top, spacing: 12) {
            ZStack(alignment: .bottomTrailing) {
                if let clip {
                    Thumb(clip: clip, time: (pick.inTime + pick.outTime) / 2, width: 320)
                } else {
                    Rectangle().fill(Color.black.opacity(0.3))
                }
                Text(String(format: "%.1f s", pick.duration))
                    .font(.caption2.monospacedDigit())
                    .padding(.horizontal, 4).padding(.vertical, 1)
                    .background(.black.opacity(0.6), in: RoundedRectangle(cornerRadius: 3))
                    .padding(4)
            }
            .frame(width: 176, height: 99)
            .clipShape(RoundedRectangle(cornerRadius: 6))
            .overlay(RoundedRectangle(cornerRadius: 6).stroke(cam.color.opacity(0.8), lineWidth: 1))

            VStack(alignment: .leading, spacing: 5) {
                HStack(spacing: 8) {
                    Text(pick.localTime).monospacedDigit().fontWeight(.semibold)
                    Text(cam.label)
                        .font(.caption.weight(.semibold))
                        .padding(.horizontal, 6).padding(.vertical, 1)
                        .background(cam.color.opacity(0.25), in: Capsule())
                        .foregroundStyle(cam.color)
                    Text(pick.name).foregroundStyle(.secondary).lineLimit(1).truncationMode(.middle)
                    Text(String(format: "%.1f–%.1f s", pick.inTime, pick.outTime)).monospacedDigit().foregroundStyle(.secondary)
                }
                Text(pick.summary.prefix(1).uppercased() + pick.summary.dropFirst()).font(.body.weight(.medium))
                HStack(spacing: 4) {
                    ForEach(pick.reasons, id: \.self) { r in
                        Text(Signal(rawValue: r)?.phrase ?? r)
                            .font(.caption)
                            .padding(.horizontal, 6).padding(.vertical, 1)
                            .background(Color.white.opacity(0.08), in: Capsule())
                    }
                    ScoreBar(score: pick.score).padding(.leading, 6)
                }
                if !pick.alternates.isEmpty {
                    Text("Other angle: " + pick.alternates.joined(separator: ", "))
                        .font(.caption).foregroundStyle(.secondary).lineLimit(2)
                }
            }
            Spacer(minLength: 8)
            trimControls
            Button { library.setDropped(pick.key, !pick.isDropped) } label: {
                Image(systemName: pick.isDropped ? "circle" : "checkmark.circle.fill")
                    .font(.title2)
                    .foregroundStyle(pick.isDropped ? Color.secondary : Color.green)
            }
            .buttonStyle(.borderless)
            .help(pick.isDropped ? "Dropped: not sent to Resolve. Click to keep it." : "Kept. Click to drop it.")
        }
        .padding(8)
        .background(RoundedRectangle(cornerRadius: 8).fill(active ? Color.accentColor.opacity(0.22) : Color.white.opacity(0.03)))
        .overlay(RoundedRectangle(cornerRadius: 8).stroke(active ? Color.accentColor : .clear, lineWidth: 1))
        .opacity(pick.isDropped ? 0.45 : 1)
        .contentShape(Rectangle())
        .onTapGesture { library.play(pick) }
    }

    private var trimControls: some View {
        Grid(alignment: .leading, horizontalSpacing: 4, verticalSpacing: 4) {
            GridRow {
                Text("In").font(.caption).foregroundStyle(.secondary)
                nudge("−½", "Start ½ s earlier") { library.trim(pick.key, inBy: -0.5) }
                nudge("+½", "Start ½ s later") { library.trim(pick.key, inBy: 0.5) }
            }
            GridRow {
                Text("Out").font(.caption).foregroundStyle(.secondary)
                nudge("−½", "End ½ s earlier") { library.trim(pick.key, outBy: -0.5) }
                nudge("+½", "End ½ s later") { library.trim(pick.key, outBy: 0.5) }
            }
        }
    }

    private func nudge(_ title: String, _ help: String, _ action: @escaping () -> Void) -> some View {
        Button(action: action) { Text(title).monospacedDigit().frame(width: 22) }
            .buttonStyle(.bordered)
            .controlSize(.small)
            .help(help)
    }
}

struct ScoreBar: View {
    var score: Double

    var body: some View {
        ZStack(alignment: .leading) {
            Capsule().fill(Color.white.opacity(0.1))
            Capsule().fill(Color.yellow.opacity(0.8)).frame(width: 44 * min(1, max(0.05, score)))
        }
        .frame(width: 44, height: 5)
        .help(String(format: "Interest score %.2f", score))
    }
}
