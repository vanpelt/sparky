import DailiesKit
import SwiftUI

struct ShootView: View {
    @Environment(Library.self) private var library
    var shoot: Shoot

    var body: some View {
        @Bindable var library = library
        VSplitView {
            PlayerPane()
                .frame(minHeight: 240, idealHeight: 400, maxHeight: .infinity)
            VStack(spacing: 0) {
                ShootHeader(shoot: shoot)
                Divider()
                switch library.tab {
                case .scenes: ScenesView(shoot: shoot)
                case .selects: SelectsView(shoot: shoot)
                }
            }
            .frame(minHeight: 260, idealHeight: 380, maxHeight: .infinity)
        }
        .navigationTitle(title)
        .navigationSubtitle(subtitle)
        .toolbar {
            ToolbarItem(placement: .principal) {
                Picker("View", selection: $library.tab) {
                    ForEach(DetailTab.allCases) { Text($0.rawValue).tag($0) }
                }
                .pickerStyle(.segmented)
                .frame(width: 200)
            }
        }
    }

    private var title: String {
        guard let d = Clip.dayFormatter.date(from: shoot.day) else { return shoot.day }
        let f = DateFormatter()
        f.timeZone = TimeZone(identifier: "UTC")
        f.dateFormat = "EEEE d MMMM yyyy"
        return f.string(from: d)
    }

    private var subtitle: String {
        "\(shoot.clips.count) clips · \(formatDuration(shoot.clips.map(\.duration).reduce(0, +))) · \(shoot.scenes.count) scene\(shoot.scenes.count == 1 ? "" : "s")"
    }
}

/// The shoot's state and what to do next: proxies, Resolve, Drive's local copies.
struct ShootHeader: View {
    @Environment(Library.self) private var library
    var shoot: Shoot

    var body: some View {
        @Bindable var library = library
        let _ = library.revision
        let missing = library.missingProxies
        let originals = shoot.clips.reduce(Int64(0)) { $0 + $1.size }
        HStack(spacing: 14) {
            ForEach(Camera.allCases, id: \.self) { cam in
                let clips = shoot.clips.filter { $0.camera == cam }
                if !clips.isEmpty {
                    Label("\(cam.label) \(clips.count) · \(formatDuration(clips.map(\.duration).reduce(0, +)))", systemImage: cam.symbol)
                        .foregroundStyle(cam.color)
                }
            }
            Text("Originals \(originals.human) in Drive").foregroundStyle(.secondary)
            if missing.isEmpty {
                Label("Proxies ready", systemImage: "checkmark.circle").foregroundStyle(.green)
            } else {
                Label("\(missing.count) clip\(missing.count == 1 ? "" : "s") without proxies", systemImage: "exclamationmark.circle")
                    .foregroundStyle(.orange)
            }
            Spacer()
            if !missing.isEmpty {
                Button("Make Proxies") { library.makeProxies() }
                    .help("iPhone originals are downloaded one at a time, transcoded and dropped again; DJI uses the camera's LRF files")
                    .disabled(library.jobs.isRunning)
            }
            Button { library.sendShoot() } label: { Label("Send Shoot to Resolve", systemImage: "arrow.up.forward.app") }
                .help("Build the “Dailies \(shoot.day)” project and timeline in DaVinci Resolve (proxies linked, originals stay in Drive)")
                .disabled(library.jobs.isRunning)
            Menu {
                Picker("Split scenes at gaps of", selection: $library.gapMinutes) {
                    ForEach([2.0, 5, 10, 20, 60], id: \.self) { Text("\(Int($0)) min").tag($0) }
                }
                Divider()
                Button("Free Local Copies of Originals (\(library.cachedBytes.human))") { library.freeCache() }
                    .disabled(library.jobs.isRunning || library.cachedBytes == 0)
                Button("Rescan This Day") { library.scan(day: shoot.day) }
                    .disabled(library.jobs.isRunning)
                Button("Show Proxies in Finder") { library.revealFolder() }
            } label: {
                Image(systemName: "ellipsis.circle")
            }
            .menuStyle(.borderlessButton)
            .fixedSize()
        }
        .font(.callout)
        .padding(.horizontal, 14)
        .padding(.vertical, 8)
    }
}

struct PlayerPane: View {
    @Environment(Library.self) private var library

    var body: some View {
        let p = library.player
        VStack(spacing: 0) {
            ZStack {
                Color.black
                GradedVideoView(model: p)
                if let c = p.clip, !Shoot.hasProxy(c) {
                    ContentUnavailableView("No proxy for \(c.name)", systemImage: "film",
                                           description: Text("Make proxies to watch it here. Originals are never read for playback."))
                } else if p.clip == nil {
                    ContentUnavailableView("Nothing to play", systemImage: "play.rectangle",
                                           description: Text("Click a clip or a pick."))
                }
            }
            .onTapGesture { p.togglePlay() }
            controls(p)
        }
    }

    @ViewBuilder
    private func controls(_ p: PlayerModel) -> some View {
        HStack(spacing: 12) {
            Button { p.togglePlay() } label: {
                Image(systemName: p.isPlaying ? "pause.fill" : "play.fill").frame(width: 18)
            }
            .buttonStyle(.borderless)
            .disabled(p.clip.map { !Shoot.hasProxy($0) } ?? true)
            if let c = p.clip {
                Text(c.camera.label)
                    .font(.caption.weight(.semibold))
                    .padding(.horizontal, 6).padding(.vertical, 2)
                    .background(c.camera.color.opacity(0.25), in: Capsule())
                    .foregroundStyle(c.camera.color)
                Text(c.name).lineLimit(1).truncationMode(.middle)
                Text(p.clockTime).monospacedDigit().foregroundStyle(.secondary)
            }
            Scrubber(model: p, marks: marks(p))
                .frame(height: 22)
            Text(String(format: "%.1f / %.1f s", p.time, p.duration)).monospacedDigit().foregroundStyle(.secondary)
                .frame(width: 92, alignment: .trailing)
            Toggle("Grade", isOn: Binding(get: { p.graded }, set: { p.graded = $0 }))
                .toggleStyle(.button)
                .help("Preview grade: log → Rec.709 with tone mapping, close to the Resolve project (⌘G)")
        }
        .font(.callout)
        .padding(.horizontal, 12)
        .padding(.vertical, 6)
        .background(.bar)
    }

    /// This clip's picks, shown on the scrubber.
    private func marks(_ p: PlayerModel) -> [ClosedRange<Double>] {
        guard let c = p.clip, let s = library.selects else { return [] }
        return s.picks.filter { $0.id == c.id && !$0.isDropped }.map { $0.inTime...$0.outTime }
    }
}

/// Clip time scrubber: the playing span (a pick) highlighted, the clip's other picks marked.
struct Scrubber: View {
    var model: PlayerModel
    var marks: [ClosedRange<Double>]

    var body: some View {
        GeometryReader { g in
            let w = g.size.width, d = max(model.duration, 0.01)
            let x = { (t: Double) in CGFloat(t / d) * w }
            ZStack(alignment: .leading) {
                Capsule().fill(Color.white.opacity(0.12)).frame(height: 6)
                ForEach(Array(marks.enumerated()), id: \.offset) { _, r in
                    Rectangle().fill(Color.green.opacity(0.35))
                        .frame(width: max(2, x(r.upperBound) - x(r.lowerBound)), height: 6)
                        .offset(x: x(r.lowerBound))
                }
                if let r = model.range {
                    Rectangle().fill(Color.green)
                        .frame(width: max(2, x(r.upperBound) - x(r.lowerBound)), height: 6)
                        .offset(x: x(r.lowerBound))
                }
                Capsule().fill(Color.white).frame(width: 3, height: 18).offset(x: x(model.time) - 1.5)
            }
            .frame(maxHeight: .infinity)
            .contentShape(Rectangle())
            .gesture(DragGesture(minimumDistance: 0).onChanged { v in
                let t = Double(v.location.x / w) * d
                if let r = model.range, !r.contains(t) { model.range = nil }  // left the pick: play on
                model.seek(to: t)
            })
        }
    }
}
