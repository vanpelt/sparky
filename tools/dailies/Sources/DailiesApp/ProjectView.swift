import DailiesKit
import SwiftUI

struct ProjectRow: View {
    @Environment(Library.self) private var library
    var project: ResolveProject

    var body: some View {
        VStack(alignment: .leading, spacing: 3) {
            HStack {
                Text(project.project).font(.headline).lineLimit(1)
                Spacer()
                if let t = library.storage.tier(of: project.usedKeys) {
                    TierLabel(tier: t, compact: true).font(.caption2)
                }
            }
            Text("\(project.timelines.count) timeline\(project.timelines.count == 1 ? "" : "s") · read \(project.readAt.formatted(.relative(presentation: .named)))")
                .font(.caption).foregroundStyle(.secondary)
        }
        .padding(.vertical, 2)
        .contextMenu {
            Button("Forget") { library.projects.forget(project) }
        }
    }
}

/// A Resolve project's footage: where it lives, the three moves over exactly its files, and prefetch per timeline.
struct ProjectView: View {
    @Environment(Library.self) private var library
    var project: ResolveProject
    @State private var confirmCold = false
    @State private var includePool = false

    private var keys: [String] { includePool ? project.allKeys : project.usedKeys }

    var body: some View {
        let storage = library.storage
        let t = storage.tier(of: keys)
        let busy = library.jobs.isRunning || storage.shootMoving != nil
        ScrollView {
            VStack(alignment: .leading, spacing: 18) {
                HStack(alignment: .firstTextBaseline, spacing: 12) {
                    TierLabel(tier: t).font(.title3)
                    Spacer()
                    Button("Read again") {
                        library.projects.readOpen { _ in storage.refreshFileTiers(library.tierKeys) }
                    }
                    .disabled(library.projects.reading)
                    .help("Re-read the project open in Resolve (it must be \(project.project))")
                }
                if let e = library.projects.error {
                    Text(e).font(.callout).foregroundStyle(.red)
                }
                Text(summary(t)).foregroundStyle(.secondary).fixedSize(horizontal: false, vertical: true)
                Toggle("Include media pool files not on any timeline (\(project.unusedInPool.count))", isOn: $includePool)
                HStack(spacing: 10) {
                    Button("Make Hot") { run(.hot) }
                        .disabled(busy || (t?.coldOnly ?? 0) == 0)
                        .help("Copy what the project uses to R2 for fast editing; Drive keeps its copy")
                    Button("Archive to Drive") { run(.archive) }
                        .disabled(busy || (t?.hotOnly ?? 0) == 0)
                        .help("Copy what is only in R2 to Drive; R2 keeps its copy")
                    Button("Make Cold…") { confirmCold = true }
                        .disabled(busy || ((t?.hotOnly ?? 0) + (t?.both ?? 0)) == 0 || !storage.mountShowsDrive)
                        .help("Free R2: make sure Drive has every file, then delete the R2 copies")
                    if storage.shootMoving == project.project { ProgressView().controlSize(.small) }
                }
                Divider()
                Text("Timelines").font(.headline)
                Grid(alignment: .leading, horizontalSpacing: 16, verticalSpacing: 8) {
                    GridRow {
                        Text("Timeline"); Text("Files"); Text("Source used"); Text("Where"); Text("")
                    }
                    .font(.caption).foregroundStyle(.secondary)
                    ForEach(project.timelines) { tl in
                        let tk = tl.files.compactMap(Footage.key)
                        GridRow {
                            HStack(spacing: 4) {
                                Text(tl.name).lineLimit(1)
                                if tl.name == project.currentTimeline {
                                    Text("open").font(.caption2).padding(.horizontal, 5).padding(.vertical, 1)
                                        .background(Capsule().fill(Color.accentColor.opacity(0.2)))
                                }
                            }
                            Text("\(tl.files.count)").monospacedDigit()
                            Text(formatDuration(tl.sourceSeconds)).monospacedDigit()
                            TierLabel(tier: storage.tier(of: tk), compact: true)
                            Button(library.projects.prefetching == tl.name ? "Prefetching…" : "Prefetch") {
                                library.projects.prefetch(project, timeline: tl.name, jobs: library.jobs)
                            }
                            .disabled(busy || !Footage.isMounted)
                            .help("Read the spans of each clip this timeline uses (±3 s) into the R2 drive's cache, so the first jump to any cut is instant")
                        }
                    }
                }
                if project.outsideKeys > 0 {
                    Text("\(project.outsideKeys) files are outside the R2 drive (local renders, Drive for desktop paths of folders that aren't inboxes): they aren't moved or prefetched.")
                        .font(.caption).foregroundStyle(.secondary).fixedSize(horizontal: false, vertical: true)
                }
            }
            .padding(20)
            .frame(maxWidth: 900, alignment: .leading)
            .frame(maxWidth: .infinity)
        }
        .navigationTitle(project.project)
        .navigationSubtitle("Resolve project · read \(project.readAt.formatted(date: .abbreviated, time: .shortened))")
        .confirmationDialog("Make \(project.project) cold?", isPresented: $confirmCold) {
            Button("Make Cold") { run(.cold) }
            Button("Cancel", role: .cancel) {}
        } message: {
            Text("Files only in R2 are copied to Drive first. Every file is read back from R2 and checked against Drive's MD5, then the R2 copies (\(decimalBytes(t?.hotBytes ?? 0))) are deleted; Drive keeps every file. Resolve keeps finding them at the same paths; they open more slowly until you make the project hot again.")
        }
    }

    private func summary(_ t: Storage.ShootTier?) -> String {
        guard let t else { return "Checking where this project's files live…" }
        var parts = ["\(keys.count) files, \(decimalBytes(t.totalBytes))"]
        if t.hotOnly > 0 { parts.append("\(t.hotOnly) only in R2 (\(decimalBytes(t.hotOnlyBytes)), not backed up)") }
        if t.both > 0 { parts.append("\(t.both) in R2 and Drive") }
        if t.coldOnly > 0 { parts.append("\(t.coldOnly) only in Drive (\(decimalBytes(t.coldOnlyBytes)))") }
        if t.missing > 0 { parts.append("\(t.missing) not found") }
        return parts.joined(separator: " · ")
    }

    private func run(_ verb: Storage.TierVerb) {
        library.storage.tierFiles(verb, day: project.project, keys: keys, all: library.tierKeys, jobs: library.jobs)
    }
}
