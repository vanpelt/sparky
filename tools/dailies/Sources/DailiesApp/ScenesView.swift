import DailiesKit
import SwiftUI

/// Where a scene's clips sit in time, one lane per camera. Stretches where nothing rolled for a
/// while are squeezed to a fixed width, so a 20-minute walk with a few clips still fits.
struct LaneLayout {
    struct Run { var t0: Double; var t1: Double; var x0: CGFloat }
    var runs: [Run] = []
    var gaps: [(x: CGFloat, seconds: Double)] = []
    var width: CGFloat = 0
    var start: Date
    var pxPerSec: Double

    static let gapWidth: CGFloat = 34
    /// Pauses longer than this are squeezed.
    static let maxGap = 6.0

    init(_ scene: Shoot.Scene, pxPerSec: Double) {
        start = scene.start
        self.pxPerSec = pxPerSec
        let spans = scene.clips.map { ($0.start.timeIntervalSince(scene.start), $0.end.timeIntervalSince(scene.start)) }
            .sorted { $0.0 < $1.0 }
        var merged: [(Double, Double)] = []
        for s in spans {
            if let last = merged.last, s.0 <= last.1 + LaneLayout.maxGap { merged[merged.count - 1].1 = max(last.1, s.1) }
            else { merged.append(s) }
        }
        var x: CGFloat = 0
        for (i, m) in merged.enumerated() {
            runs.append(Run(t0: m.0, t1: m.1, x0: x))
            x += CGFloat((m.1 - m.0) * pxPerSec)
            if i + 1 < merged.count {
                gaps.append((x, merged[i + 1].0 - m.1))
                x += LaneLayout.gapWidth
            }
        }
        width = x
    }

    func x(_ d: Date) -> CGFloat { x(d.timeIntervalSince(start)) }

    func x(_ t: Double) -> CGFloat {
        guard let r = runs.last(where: { $0.t0 <= t + 0.001 }) else { return 0 }
        return r.x0 + CGFloat((min(t, r.t1) - r.t0) * pxPerSec)
    }
}

struct ScenesView: View {
    @Environment(Library.self) private var library
    var shoot: Shoot
    @AppStorage("lanePxPerSec") private var zoom = 5.0

    var body: some View {
        VStack(spacing: 0) {
            HStack {
                Text("Click a clip to play it from there. Green bars are picks.").foregroundStyle(.secondary)
                Spacer()
                Image(systemName: "minus.magnifyingglass").foregroundStyle(.secondary)
                Slider(value: Binding(get: { log2(zoom) }, set: { zoom = exp2($0) }), in: 0...5)
                    .frame(width: 140)
                Image(systemName: "plus.magnifyingglass").foregroundStyle(.secondary)
            }
            .font(.callout)
            .padding(.horizontal, 14)
            .padding(.vertical, 6)
            GeometryReader { geo in
                ScrollView(.vertical) {
                    VStack(alignment: .leading, spacing: 18) {
                        ForEach(shoot.scenes, id: \.index) { scene in
                            SceneLanes(scene: scene, cameras: cameras.filter { c in scene.clips.contains { $0.camera == c } },
                                       pxPerSec: zoom)
                                .frame(width: max(200, geo.size.width - 28), alignment: .leading)
                        }
                    }
                    .padding(14)
                }
            }
        }
    }

    private var cameras: [Camera] { Camera.allCases.filter { c in shoot.clips.contains { $0.camera == c } } }
}

struct SceneLanes: View {
    @Environment(Library.self) private var library
    var scene: Shoot.Scene
    var cameras: [Camera]
    var pxPerSec: Double

    static let laneHeight: CGFloat = 62
    static let labelWidth: CGFloat = 72

    var body: some View {
        let layout = LaneLayout(scene, pxPerSec: pxPerSec)
        VStack(alignment: .leading, spacing: 6) {
            HStack(alignment: .firstTextBaseline, spacing: 8) {
                Text("Scene \(scene.index)").font(.headline)
                Text(header).foregroundStyle(.secondary)
            }
            HStack(alignment: .top, spacing: 0) {
                VStack(alignment: .leading, spacing: 4) {
                    Color.clear.frame(width: Self.labelWidth, height: 16)
                    ForEach(cameras, id: \.self) { cam in
                        Label(cam.label, systemImage: cam.symbol)
                            .font(.caption.weight(.semibold))
                            .foregroundStyle(cam.color)
                            .frame(width: Self.labelWidth, height: Self.laneHeight, alignment: .leading)
                    }
                }
                ScrollView(.horizontal) {
                    VStack(alignment: .leading, spacing: 4) {
                        ruler(layout)
                        ForEach(cameras, id: \.self) { cam in
                            lane(cam, layout)
                        }
                    }
                    .padding(.trailing, 20)
                }
                .frame(maxWidth: .infinity, alignment: .leading)
                .scrollClipDisabled(false)
            }
        }
    }

    private var header: String {
        let off = Double(scene.clips[0].utcOffset)
        let end = Clip.timeFormatter.string(from: scene.end.addingTimeInterval(off))
        let rolling = scene.clips.map(\.duration).reduce(0, +)
        return "\(scene.clips[0].localTime)–\(end) · \(scene.clips.count) clips · \(formatDuration(rolling)) of footage"
    }

    /// Wall-clock time at the start of each run, and how long each squeezed pause was.
    private func ruler(_ layout: LaneLayout) -> some View {
        ZStack(alignment: .topLeading) {
            ForEach(Array(labelledRuns(layout).enumerated()), id: \.offset) { _, r in
                Text(Clip.timeFormatter.string(from: layout.start.addingTimeInterval(r.t0 + Double(scene.clips[0].utcOffset))))
                    .font(.caption2.monospacedDigit())
                    .foregroundStyle(.secondary)
                    .offset(x: r.x0)
            }
        }
        .frame(width: layout.width, height: 16, alignment: .topLeading)
    }

    /// Runs whose start time has room for its label.
    private func labelledRuns(_ layout: LaneLayout) -> [LaneLayout.Run] {
        var out: [LaneLayout.Run] = []
        for r in layout.runs where out.last.map({ r.x0 - $0.x0 >= 58 }) ?? true { out.append(r) }
        return out
    }

    private func lane(_ cam: Camera, _ layout: LaneLayout) -> some View {
        ZStack(alignment: .topLeading) {
            RoundedRectangle(cornerRadius: 6).fill(Color.white.opacity(0.04))
                .frame(width: layout.width, height: Self.laneHeight)
            ForEach(Array(layout.gaps.enumerated()), id: \.offset) { _, g in
                VStack(spacing: 2) {
                    Image(systemName: "ellipsis").font(.caption2)
                    if cam == cameras.first { Text(formatDuration(g.seconds)).font(.system(size: 9)) }
                }
                .foregroundStyle(.tertiary)
                .frame(width: LaneLayout.gapWidth, height: Self.laneHeight)
                .offset(x: g.x)
            }
            ForEach(scene.clips.filter { $0.camera == cam }, id: \.id) { c in
                ClipBlock(clip: c, width: max(6, CGFloat(c.duration * layout.pxPerSec)), height: Self.laneHeight)
                    .offset(x: layout.x(c.start))
            }
        }
        .frame(width: layout.width, height: Self.laneHeight, alignment: .topLeading)
    }
}

/// A clip on its lane: a graded filmstrip, its picks and the playhead.
struct ClipBlock: View {
    @Environment(Library.self) private var library
    var clip: Clip
    var width: CGFloat
    var height: CGFloat

    var body: some View {
        let _ = library.revision
        let hasProxy = Shoot.hasProxy(clip)
        let portrait = abs(clip.rotation) % 180 == 90
        let tile = height * (portrait ? 9.0 / 16 : 16.0 / 9)
        let count = max(1, min(40, Int((width / tile).rounded(.up))))
        let p = library.player
        let playing = p.clip?.id == clip.id
        ZStack(alignment: .topLeading) {
            if hasProxy {
                HStack(spacing: 0) {
                    ForEach(0..<count, id: \.self) { i in
                        Thumb(clip: clip, time: (Double(i) + 0.5) / Double(count) * clip.duration, width: portrait ? 160 : 284)
                            .frame(width: width / CGFloat(count), height: height)
                    }
                }
            } else {
                Rectangle().fill(clip.camera.color.opacity(0.12))
                    .overlay(Text("no proxy").font(.caption2).foregroundStyle(.secondary))
            }
            ForEach(picks, id: \.key) { pick in
                let x0 = CGFloat(pick.inTime / clip.duration) * width
                let w = max(3, CGFloat(pick.duration / clip.duration) * width)
                VStack(spacing: 0) {
                    Spacer()
                    Rectangle().fill(pick.isDropped ? Color.gray : Color.green).frame(height: 5)
                }
                .frame(width: w, height: height)
                .overlay(Rectangle().stroke((pick.isDropped ? Color.gray : Color.green).opacity(0.8), lineWidth: 1))
                .offset(x: x0)
                .help(pick.summary)
            }
            if width > 70 {
                Text(clip.name.replacingOccurrences(of: ".MOV", with: "").replacingOccurrences(of: "_D.MP4", with: ""))
                    .font(.system(size: 9, weight: .medium))
                    .padding(.horizontal, 4).padding(.vertical, 1)
                    .background(.black.opacity(0.55), in: RoundedRectangle(cornerRadius: 3))
                    .padding(3)
                    .lineLimit(1)
            }
            if playing {
                Rectangle().fill(Color.white).frame(width: 2, height: height)
                    .offset(x: CGFloat(p.time / max(clip.duration, 0.01)) * width - 1)
            }
        }
        .frame(width: width, height: height, alignment: .topLeading)
        .clipShape(RoundedRectangle(cornerRadius: 5))
        .overlay(RoundedRectangle(cornerRadius: 5).stroke(playing ? Color.white : clip.camera.color.opacity(0.7), lineWidth: playing ? 2 : 1))
        .contentShape(Rectangle())
        .onTapGesture(coordinateSpace: .local) { loc in
            library.play(clip, at: Double(loc.x / width) * clip.duration)
        }
        .help("\(clip.name) · \(clip.localTime) · \(String(format: "%.1f s", clip.duration))\(portrait ? " · portrait" : "")")
    }

    private var picks: [Selects.Pick] { library.selects?.picks.filter { $0.id == clip.id } ?? [] }
}
