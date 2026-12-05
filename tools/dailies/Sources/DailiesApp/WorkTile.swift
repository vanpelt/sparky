import DailiesKit
import SwiftUI

/// The R2 drive pane's main control: every Resolve project and shoot, where its files live, and the moves.
/// Hot/cold follows what you're working on, not folders: a project's files are exactly what its timelines use.
struct WorkTile: View {
    @Environment(Library.self) private var library
    @State private var confirmCold: Item?
    @State private var showCold = false

    /// "Sun 29 Nov 2026": days are UTC-anchored wall-clock dates (as in the sidebar).
    private static let dayTitle: DateFormatter = {
        let f = DateFormatter()
        f.timeZone = TimeZone(identifier: "UTC")
        f.dateFormat = "EEE d MMM yyyy"
        return f
    }()

    struct Item: Identifiable {
        var id: String          // sidebar tag
        var title: String
        var subtitle: String
        var keys: [String]
        var isProject: Bool
    }

    private var projects: [Item] {
        library.projects.all.map { p in
            Item(id: Library.projectTag(p.project), title: p.project,
                 subtitle: "\(p.timelines.count) timeline\(p.timelines.count == 1 ? "" : "s") · read \(p.readAt.formatted(.relative(presentation: .named)))",
                 keys: p.usedKeys, isProject: true)
        }
    }

    private var shoots: [Item] {
        library.days.map { d in
            Item(id: d.day, title: d.date.map(Self.dayTitle.string) ?? d.day,
                 subtitle: "\(d.clips) clip\(d.clips == 1 ? "" : "s") · \(d.cameras.map(\.rawValue).joined(separator: ", "))",
                 keys: Storage.keys(library.catalog.clips(on: d.day)), isProject: false)
        }
    }

    var body: some View {
        let storage = library.storage
        Tile(title: "Projects and shoots", systemImage: "film.stack") {
            Text("Make what you're editing hot (copied to R2, fast) and the rest cold (only in Drive, free). A project's files are exactly the clips its timelines use, whatever folders they're in. Nothing here deletes from Drive.")
                .font(.caption).foregroundStyle(.secondary).fixedSize(horizontal: false, vertical: true)
            if !storage.driveConnected {
                Text("Connect Google Drive below to see where files live.").font(.caption).foregroundStyle(.orange)
            } else if storage.fileTiersChecking && storage.fileTiers.isEmpty {
                HStack(spacing: 6) { ProgressView().controlSize(.small); Text("Checking R2 and Drive…").font(.caption) }
            }
            Grid(alignment: .leading, horizontalSpacing: 14, verticalSpacing: 8) {
                header("Resolve projects") {
                    if library.projects.reading {
                        ProgressView().controlSize(.mini)
                    } else {
                        Button("Add Open Project") {
                            library.projects.readOpen { name in
                                if name != nil { storage.refreshFileTiers(library.tierKeys) }
                            }
                        }
                        .controlSize(.small)
                        .help("Read which files the project open in Resolve uses (read-only; never switches projects)")
                    }
                }
                if let e = library.projects.error {
                    GridRow { Text(e).font(.caption).foregroundStyle(.red).lineLimit(2).gridCellColumns(4) }
                }
                if projects.isEmpty {
                    GridRow {
                        Text("None yet. Open a project in DaVinci Resolve and switch back here (Dailies reads it on its own), or click Add Open Project.")
                            .font(.caption).foregroundStyle(.secondary).gridCellColumns(4)
                    }
                }
                ForEach(projects) { row($0) }
                let (warm, cold) = splitShoots()
                header("Shoots") { EmptyView() }
                ForEach(warm) { row($0) }
                if !cold.isEmpty {
                    GridRow {
                        Button(showCold ? "Hide cold shoots" : "Show \(cold.count) cold shoot\(cold.count == 1 ? "" : "s")") {
                            showCold.toggle()
                        }
                        .buttonStyle(.link).font(.caption).gridCellColumns(4)
                    }
                    if showCold { ForEach(cold) { row($0) } }
                }
            }
        }
        .confirmationDialog("Make \(confirmCold?.title ?? "") cold?", isPresented: .init(
            get: { confirmCold != nil }, set: { if !$0 { confirmCold = nil } }), presenting: confirmCold) { item in
            Button("Make Cold") { run(.cold, item) }
            Button("Cancel", role: .cancel) {}
        } message: { item in
            let t = storage.tier(of: item.keys)
            Text("Files only in R2 are copied to Drive first. Every file is read back from R2 and checked against Drive's MD5, then the R2 copies (\(decimalBytes(t?.hotBytes ?? 0))) are deleted. Drive keeps every file, and \(abbreviate(storage.settings.mountURL.path)) still shows them at the same paths; they open more slowly until you make it hot again.")
        }
    }

    @ViewBuilder
    private func header<Trailing: View>(_ title: String, @ViewBuilder trailing: () -> Trailing) -> some View {
        GridRow {
            Text(title).font(.subheadline.weight(.semibold))
            Text("Where").font(.caption).foregroundStyle(.secondary)
            Text("In R2").font(.caption).foregroundStyle(.secondary).gridColumnAlignment(.trailing)
            HStack { Spacer(); trailing() }
        }
        .padding(.top, 6)
    }

    private func row(_ item: Item) -> some View {
        let storage = library.storage
        let t = storage.tier(of: item.keys)
        let busy = library.jobs.isRunning || storage.shootMoving != nil
        return GridRow {
            Button { library.selectedDay = item.id } label: {
                VStack(alignment: .leading, spacing: 1) {
                    Text(item.title).lineLimit(1)
                    Text(item.subtitle).font(.caption).foregroundStyle(.secondary).lineLimit(1)
                }
            }
            .buttonStyle(.plain)
            .help("Open")
            HStack(spacing: 4) {
                TierLabel(tier: t, compact: true)
                Text(stateText(t)).font(.caption).foregroundStyle(.secondary)
            }
            Text(t.map { $0.hotBytes > 0 ? decimalBytes($0.hotBytes) : "—" } ?? "").monospacedDigit()
            HStack(spacing: 6) {
                Spacer()
                if storage.shootMoving == item.title || storage.shootMoving == item.id.replacingOccurrences(of: "project:", with: "") {
                    ProgressView().controlSize(.small)
                }
                if item.keys.isEmpty {
                    Text("no files on the R2 drive").font(.caption).foregroundStyle(.secondary)
                } else {
                    if let t, t.atRisk {
                        Button("Archive") { run(.archive, item) }
                            .disabled(busy)
                            .help("Copy the \(t.hotOnly) files only in R2 to Drive; R2 keeps them")
                    }
                    Button("Make Hot") { run(.hot, item) }
                        .disabled(busy || (t?.coldOnly ?? 0) == 0)
                        .help("Copy to R2 for fast editing; Drive keeps its copy")
                    Button("Make Cold…") { confirmCold = item }
                        .disabled(busy || ((t?.hotOnly ?? 0) + (t?.both ?? 0)) == 0 || !storage.mountShowsDrive)
                        .help(storage.mountShowsDrive ? "Free R2: prove Drive has every file, then delete the R2 copies"
                                                      : "Remount the drive first, so it shows Drive's folders")
                }
            }
            .controlSize(.small)
        }
    }

    /// Shoots with anything in R2 (or not yet checked) first; wholly cold ones folded away.
    private func splitShoots() -> ([Item], [Item]) {
        let all = shoots
        let isCold = { (i: Item) in library.storage.tier(of: i.keys)?.state == .cold }
        return (all.filter { !isCold($0) }, all.filter(isCold))
    }

    private func stateText(_ t: Storage.ShootTier?) -> String {
        guard let t else { return library.storage.fileTiersChecking ? "checking" : "" }
        switch t.state {
        case .hot: return t.hotOnly > 0 ? "hot, \(t.hotOnly) not in Drive" : "hot"
        case .cold: return "cold"
        case .mixed: return "\(t.hotOnly + t.both) of \(t.files - t.missing) hot"
        case .unknown: return t.missing > 0 ? "not found" : ""
        }
    }

    private func run(_ verb: Storage.TierVerb, _ item: Item) {
        let name = item.isProject ? String(item.id.dropFirst(8)) : item.id
        library.storage.tierFiles(verb, day: name, keys: item.keys, all: library.tierKeys, jobs: library.jobs)
    }
}
