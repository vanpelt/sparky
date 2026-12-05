import AppKit
import DailiesKit
import SwiftUI

/// The R2 remote drive: is it mounted, how full is its cache, what is it fetching, and how the
/// next mount is made.
struct StorageView: View {
    @Environment(Library.self) private var library
    private var storage: Storage { library.storage }

    var body: some View {
        ScrollView {
            VStack(alignment: .leading, spacing: 16) {
                StorageHeader()
                DropZoneTile()
                if let n = storage.notice {
                    Notice(ok: n.ok, text: n.text) { storage.notice = nil }
                }
                if storage.state == .mounted {
                    if let err = storage.rcError, storage.stats == nil {
                        Notice(ok: false, text: "rclone isn't answering on its control port: \(err)", dismiss: nil)
                    }
                    HStack(alignment: .top, spacing: 16) {
                        CacheTile()
                        FetchTile()
                    }
                    TransfersTile()
                }
                SettingsTile()
                FootageTile()
                ToolsTile()
            }
            .padding(20)
            .frame(maxWidth: 980, alignment: .leading)
            .frame(maxWidth: .infinity)
        }
        .navigationTitle("R2 Drive")
        .navigationSubtitle(storage.entry?.remote ?? "Cloudflare R2 through rclone")
        .task { await storage.poll() }
    }
}

private struct Notice: View {
    var ok: Bool
    var text: String
    var dismiss: (() -> Void)?

    var body: some View {
        HStack(alignment: .firstTextBaseline, spacing: 8) {
            Image(systemName: ok ? "checkmark.circle.fill" : "exclamationmark.triangle.fill")
                .foregroundStyle(ok ? .green : .orange)
            Text(text).textSelection(.enabled).fixedSize(horizontal: false, vertical: true)
            Spacer()
            if let dismiss {
                Button(action: dismiss) { Image(systemName: "xmark") }.buttonStyle(.borderless)
            }
        }
        .font(.callout)
        .padding(10)
        .background(RoundedRectangle(cornerRadius: 8).fill((ok ? Color.green : Color.orange).opacity(0.12)))
    }
}

private struct StorageHeader: View {
    @Environment(Library.self) private var library
    @State private var confirmUnmount = false
    @State private var remountAfter = false
    private var storage: Storage { library.storage }

    var body: some View {
        HStack(alignment: .center, spacing: 14) {
            Image(systemName: "externaldrive.connected.to.line.below")
                .font(.system(size: 30, weight: .light))
                .foregroundStyle(statusColor)
                .frame(width: 44)
            VStack(alignment: .leading, spacing: 3) {
                HStack(spacing: 8) {
                    Text(storage.settings.mountpoint).font(.title2.weight(.semibold))
                    StatusPill(text: statusText, color: statusColor)
                }
                Text(detail).font(.callout).foregroundStyle(.secondary).lineLimit(2)
            }
            Spacer()
            if let busy = storage.busy {
                ProgressView().controlSize(.small)
                Text(busy).foregroundStyle(.secondary)
            }
            switch storage.state {
            case .mounted:
                Button { NSWorkspace.shared.open(storage.settings.mountURL) } label: { Label("Show in Finder", systemImage: "folder") }
                if storage.settingsPending {
                    Button("Remount") { ask(remount: true) }
                        .help("Unmount and mount again with the new settings")
                }
                Button("Unmount") { ask(remount: false) }
            case .dead:
                Button("Unmount") { storage.unmount() }
                    .help("rclone has stopped: clear the dead mount")
            case .unmounted:
                Button("Mount") { storage.mount() }.buttonStyle(.borderedProminent)
            case .foreign:
                EmptyView()
            }
        }
        .disabled(storage.busy != nil)
        .confirmationDialog("DaVinci Resolve is open", isPresented: $confirmUnmount) {
            Button(remountAfter ? "Remount" : "Unmount") { remountAfter ? storage.remount() : storage.unmount() }
        } message: {
            Text("Resolve may be reading footage from \(storage.settings.mountpoint). If any file there is open the unmount is refused; close the project first, or Resolve shows those clips as offline.")
        }
    }

    private func ask(remount: Bool) {
        remountAfter = remount
        if storage.resolveIsRunning { confirmUnmount = true } else { remount ? storage.remount() : storage.unmount() }
    }

    private var statusText: String {
        switch storage.state {
        case .mounted: "Mounted"
        case .unmounted: "Not mounted"
        case .dead: "rclone stopped"
        case .foreign: "Other mount"
        }
    }

    private var statusColor: Color {
        switch storage.state {
        case .mounted: .green
        case .unmounted: .secondary
        case .dead: .red
        case .foreign: .orange
        }
    }

    private var detail: String {
        switch storage.state {
        case .mounted:
            guard let e = storage.entry else { return "" }
            var parts = [e.remote ?? "r2", e.mode ?? "nfsmount", "\(e.profile ?? "?") profile"]
            if let p = e.pid { parts.append("rclone pid \(p)") }
            return parts.joined(separator: " · ")
        case .unmounted:
            return "Mounts the R2 bucket here with rclone (nfsmount, read-only). Resolve reads footage from it like a local drive."
        case .dead:
            return "Still in the mount table but rclone has exited: files on it can't be read until it's unmounted and mounted again."
        case .foreign(let type):
            return "Something else (\(type)) is mounted here, not by dailies-cloud. Change the mount point below."
        }
    }
}

private struct StatusPill: View {
    var text: String
    var color: Color
    var body: some View {
        Text(text)
            .font(.caption.weight(.semibold))
            .padding(.horizontal, 7).padding(.vertical, 2)
            .background(Capsule().fill(color.opacity(0.18)))
            .foregroundStyle(color)
    }
}

private struct Tile<Content: View>: View {
    var title: String
    var systemImage: String
    @ViewBuilder var content: Content

    var body: some View {
        VStack(alignment: .leading, spacing: 10) {
            Label(title, systemImage: systemImage).font(.headline)
            content
        }
        .padding(14)
        .frame(maxWidth: .infinity, alignment: .topLeading)
        .background(RoundedRectangle(cornerRadius: 10).fill(Color.primary.opacity(0.05)))
        .overlay(RoundedRectangle(cornerRadius: 10).strokeBorder(Color.primary.opacity(0.08)))
    }
}

private struct CacheTile: View {
    @Environment(Library.self) private var library
    private var storage: Storage { library.storage }

    var body: some View {
        Tile(title: "Cache", systemImage: "internaldrive") {
            if let s = storage.stats {
                HStack(alignment: .firstTextBaseline, spacing: 6) {
                    Text(binaryBytes(s.cacheUsed)).font(.system(size: 26, weight: .semibold, design: .rounded)).monospacedDigit()
                    Text(s.capBytes.map { "of \(binaryBytes($0))" } ?? "no cap").foregroundStyle(.secondary)
                }
                Meter(fraction: s.capBytes.map { Double(s.cacheUsed) / Double($0) },
                      tint: s.outOfSpace ? .red : (Double(s.cacheUsed) > 0.9 * Double(s.capBytes ?? .max) ? .orange : .accentColor))
                    .frame(height: 8)
                Grid(alignment: .leading, horizontalSpacing: 12, verticalSpacing: 4) {
                    GridRow {
                        Text("Files cached").foregroundStyle(.secondary)
                        Text("\(s.cacheFiles)").monospacedDigit()
                    }
                    GridRow {
                        Text("Disk free").foregroundStyle(.secondary)
                        HStack(spacing: 4) {
                            Text(storage.diskFree.map(binaryBytes) ?? "–").monospacedDigit()
                                .foregroundStyle(lowDisk ? .orange : .primary)
                            if let floor = s.minFreeBytes {
                                Text("· keeps \(binaryBytes(floor)) free").foregroundStyle(.secondary)
                            }
                        }
                    }
                    GridRow {
                        Text("Out of space").foregroundStyle(.secondary)
                        Text(s.outOfSpace ? "Yes: rclone can't cache more" : "No")
                            .foregroundStyle(s.outOfSpace ? .red : .primary)
                    }
                    GridRow {
                        Text("Errored files").foregroundStyle(.secondary)
                        Text("\(s.erroredFiles)").monospacedDigit().foregroundStyle(s.erroredFiles > 0 ? .red : .primary)
                    }
                }
                .font(.callout)
                if let dir = storage.entry?.cacheDir {
                    Button { NSWorkspace.shared.activateFileViewerSelecting([URL(fileURLWithPath: dir)]) } label: {
                        Text(abbreviate(dir)).lineLimit(1).truncationMode(.middle)
                    }
                    .buttonStyle(.link).font(.caption)
                }
            } else {
                Text("Waiting for rclone…").foregroundStyle(.secondary)
            }
        }
    }

    private var lowDisk: Bool {
        guard let free = storage.diskFree, let floor = storage.stats?.minFreeBytes else { return false }
        return free < floor
    }
}

private struct FetchTile: View {
    @Environment(Library.self) private var library
    private var storage: Storage { library.storage }

    var body: some View {
        Tile(title: "Fetching from R2", systemImage: "arrow.down.circle") {
            if let s = storage.stats {
                HStack(alignment: .firstTextBaseline, spacing: 6) {
                    Text(formatBits(storage.currentRate)).font(.system(size: 26, weight: .semibold, design: .rounded)).monospacedDigit()
                    if let peak = storage.rate.max(), peak > 0 {
                        Text("peak \(formatBits(peak))").foregroundStyle(.secondary)
                    }
                }
                Sparkline(values: storage.rate, capacity: Storage.historyLength)
                    .frame(height: 54)
                    .overlay(alignment: .topLeading) {
                        Text("last 2 min").font(.caption2).foregroundStyle(.tertiary).padding(2)
                    }
                Grid(alignment: .leading, horizontalSpacing: 12, verticalSpacing: 4) {
                    GridRow {
                        Text("Fetched").foregroundStyle(.secondary)
                        Text("\(binaryBytes(s.bytesFetched)) since mount (\(formatDuration(s.elapsed)))").monospacedDigit()
                    }
                    GridRow {
                        Text("Transfers").foregroundStyle(.secondary)
                        Text("\(s.transfers) done · \(s.transferring.count) now" + (s.errors > 0 ? " · \(s.errors) errors" : "")).monospacedDigit()
                    }
                    GridRow {
                        Text("Listed").foregroundStyle(.secondary)
                        Text("\(s.metadataFiles) files in \(s.metadataDirs) folders").monospacedDigit()
                    }
                }
                .font(.callout)
            } else {
                Text("Waiting for rclone…").foregroundStyle(.secondary)
            }
        }
    }
}

private struct TransfersTile: View {
    @Environment(Library.self) private var library
    private var storage: Storage { library.storage }

    var body: some View {
        let items = storage.stats?.transferring ?? []
        Tile(title: "Transferring", systemImage: "arrow.down.doc") {
            if items.isEmpty {
                Text("Nothing is being fetched. Files read before come from the cache.")
                    .font(.callout).foregroundStyle(.secondary)
            } else {
                VStack(spacing: 6) {
                    ForEach(items) { t in
                        HStack(spacing: 10) {
                            Text(t.name).lineLimit(1).truncationMode(.middle)
                                .frame(maxWidth: .infinity, alignment: .leading)
                                .help(t.name)
                            Meter(fraction: t.fraction, tint: .accentColor).frame(width: 140, height: 5)
                            Text(t.size > 0 ? "\(binaryBytes(t.bytes)) of \(binaryBytes(t.size))" : binaryBytes(t.bytes))
                                .frame(width: 150, alignment: .trailing)
                            Text(formatBits(t.speed * 8)).frame(width: 90, alignment: .trailing)
                        }
                        .font(.callout.monospacedDigit())
                    }
                }
            }
        }
    }
}

private struct SettingsTile: View {
    @Environment(Library.self) private var library
    private var storage: Storage { library.storage }

    var body: some View {
        @Bindable var storage = library.storage
        Tile(title: "Mount settings", systemImage: "slider.horizontal.3") {
            Form {
                Picker("Profile", selection: $storage.settings.profile) {
                    ForEach(storage.profiles, id: \.name) { p in Text(p.name).tag(p.name) }
                }
                .frame(maxWidth: 320)
                if let doc = storage.profiles.first(where: { $0.name == storage.settings.profile })?.doc {
                    Text(doc).font(.caption).foregroundStyle(.secondary).padding(.leading, 2)
                }
                LabeledContent("Cache size") {
                    HStack(spacing: 10) {
                        Picker("", selection: $storage.settings.autoCap) {
                            Text("Automatic").tag(true)
                            Text("Fixed").tag(false)
                        }
                        .labelsHidden().pickerStyle(.segmented).frame(width: 170)
                        if storage.settings.autoCap {
                            Text(storage.autoCapBytes.map { "≈ \(binaryBytes($0)) now: 25% of free disk, at most 50 GB" } ?? "25% of free disk, at most 50 GB")
                                .foregroundStyle(.secondary)
                        } else {
                            GBField(value: $storage.settings.capGB, range: 1...2000)
                        }
                    }
                }
                LabeledContent("Keep free on disk") {
                    HStack(spacing: 10) {
                        GBField(value: $storage.settings.minFreeGB, range: 0...500)
                        Text("rclone evicts cached footage below this").foregroundStyle(.secondary)
                    }
                }
                LabeledContent("Cache folder") {
                    PathField(path: $storage.settings.cacheDir, placeholder: "Default (~/Library/Caches/dev.sparky.dailies)", directory: true)
                }
                LabeledContent("Mount point") {
                    PathField(path: $storage.settings.mountpoint, placeholder: "~/r2", directory: true, clearable: false)
                        .disabled(storage.state == .mounted)
                }
                LabeledContent("At login") {
                    LoginToggle()
                }
            }
            .formStyle(.columns)
            HStack(spacing: 6) {
                Image(systemName: storage.settingsPending ? "arrow.triangle.2.circlepath" : "info.circle")
                Text(storage.settingsPending ? "The mount was made with other settings: Remount to apply these."
                                             : "Settings apply the next time the drive is mounted.")
            }
            .font(.caption)
            .foregroundStyle(storage.settingsPending ? .orange : .secondary)
        }
    }
}

/// "Mount at login" and what the system says about it.
private struct LoginToggle: View {
    @Environment(Library.self) private var library
    private var storage: Storage { library.storage }

    var body: some View {
        let state = storage.loginState
        HStack(spacing: 10) {
            Toggle("Mount at login", isOn: Binding(get: { state == .on || state == .needsApproval },
                                                   set: { storage.setMountAtLogin($0) }))
            switch state {
            case .on:
                Text("Mounts \(storage.settings.mountpoint) with these settings when you log in, unless it's already up")
                    .foregroundStyle(.secondary)
            case .needsApproval:
                Text("Allow Dailies in Login Items to turn it on").foregroundStyle(.orange)
                Button("Open Login Items") { LoginMount.openLoginItemsSettings() }
            case .unavailable(let why):
                Text(why).foregroundStyle(.secondary)
            case .off:
                Text("So Resolve finds its clips after a restart").foregroundStyle(.secondary)
            }
        }
        .help("Log: ~/Library/Logs/Dailies/login-mount.log")
    }
}

private struct GBField: View {
    @Binding var value: Double
    var range: ClosedRange<Double>

    var body: some View {
        HStack(spacing: 4) {
            TextField("", value: $value, format: .number.precision(.fractionLength(0)))
                .labelsHidden().frame(width: 56).multilineTextAlignment(.trailing)
            Stepper("", value: $value, in: range, step: 5).labelsHidden()
            Text("GB")
        }
    }
}

private struct PathField: View {
    @Binding var path: String
    var placeholder: String
    var directory: Bool
    var clearable = true

    var body: some View {
        HStack(spacing: 6) {
            TextField("", text: $path, prompt: Text(placeholder)).labelsHidden().frame(minWidth: 260)
            Button("Choose…") {
                let p = NSOpenPanel()
                p.canChooseDirectories = directory
                p.canChooseFiles = !directory
                p.canCreateDirectories = true
                if p.runModal() == .OK, let u = p.url { path = abbreviate(u.path) }
            }
            if clearable && !path.isEmpty {
                Button("Default") { path = "" }
            }
        }
    }
}

/// Google Drive folders cameras upload to: shown in the mount next to R2, and moved to R2 by
/// `dailies-cloud migrate` at the same paths, so links made through the mount survive the move.
/// Where footage lives: Google Drive is home (the inbox folders cameras upload to, and the cold folder for the
/// rest); R2 is a fast copy for editing. Per folder: what is only in R2 (not backed up), in both, only in Drive,
/// and the three moves. Nothing here deletes from Drive.
private struct FootageTile: View {
    @Environment(Library.self) private var library
    @State private var newFolder = ""
    @State private var confirmCold: Storage.TierFolder?
    @State private var showFolders = false
    private var storage: Storage { library.storage }

    var body: some View {
        @Bindable var storage = library.storage
        Tile(title: "Where footage lives", systemImage: "square.stack.3d.up") {
            Text("Google Drive is home: cameras upload to the inbox folders, and “\(storage.settings.coldFolder ?? CloudSettings.defaultColdFolder)” holds everything else. R2 is a fast copy for editing (about $15 per TB a month). A folder keeps its path in \(abbreviate(storage.settings.mountURL.path)) wherever it lives, so Resolve links keep working. Nothing here deletes from Drive.")
                .font(.caption).foregroundStyle(.secondary).fixedSize(horizontal: false, vertical: true)
            driveWarnings
            if storage.driveConnected && !storage.mountShowsDrive {
                HStack(spacing: 6) {
                    Image(systemName: "exclamationmark.triangle").foregroundStyle(.orange)
                    Text("Remount first, so the drive shows these Drive folders; until then, making a folder cold would hide it from \(abbreviate(storage.settings.mountURL.path)).")
                }
                .font(.caption)
            }
            Grid(alignment: .leading, horizontalSpacing: 16, verticalSpacing: 6) {
                GridRow {
                    Text("Folder"); Text("Only in R2"); Text("Both"); Text("Only in Drive"); Text("")
                }
                .font(.caption).foregroundStyle(.secondary)
                ForEach(rows) { f in
                    GridRow {
                        HStack(spacing: 4) {
                            Label(f.path, systemImage: f.inbox ? "tray.and.arrow.down" : "folder").lineLimit(1)
                            if f.differsFiles > 0 {
                                Image(systemName: "exclamationmark.triangle").foregroundStyle(.orange)
                                    .help("\(f.differsFiles) files differ in size between R2 and Drive; left alone")
                            }
                        }
                        .help(f.inbox ? "Camera inbox: its Drive copy is the inbox folder itself" : "")
                        cell(f.hotOnlyFiles, f.hotOnlyBytes, warn: true)
                            .help(f.hotOnlyFiles > 0 ? "Only in R2: not backed up to Drive. Archive to keep a copy." : "")
                        cell(f.bothFiles, f.bothBytes)
                        cell(f.coldOnlyFiles, f.coldOnlyBytes)
                        actions(f)
                    }
                }
            }
            HStack(spacing: 10) {
                Button(storage.tiersChecking ? "Checking…" : "Check") { storage.refreshTiers() }
                    .disabled(storage.tiersChecking || !storage.driveConnected)
                if let usd = storage.tiersHotUSD {
                    let hot = storage.tiers.reduce(Int64(0)) { $0 + $1.hotBytes }
                    let risk = storage.tiers.reduce(Int64(0)) { $0 + $1.hotOnlyBytes }
                    Text("R2 \(decimalBytes(hot)) ≈ \(usd, format: .currency(code: "USD"))/month")
                        .font(.caption).foregroundStyle(.secondary).monospacedDigit()
                    if risk > 0 {
                        Text("· \(decimalBytes(risk)) only in R2").font(.caption).foregroundStyle(.orange).monospacedDigit()
                    }
                }
                if let t = storage.tiersCheckedAt {
                    Text("· checked \(t.formatted(date: .omitted, time: .shortened))").font(.caption).foregroundStyle(.secondary)
                }
                if let e = storage.tiersError {
                    Text(e).font(.caption).foregroundStyle(.red).lineLimit(2)
                }
            }
            DisclosureGroup("Drive folders", isExpanded: $showFolders) { folderSettings }
                .font(.callout)
            Text("Every copy is checked by MD5 against the bytes actually stored before anything is removed from R2. Make hot skips files changed in the last 15 minutes, in case a camera is still uploading. Drive accepts up to 750 GB of uploads a day.")
                .font(.caption).foregroundStyle(.secondary).fixedSize(horizontal: false, vertical: true)
        }
        .task(id: storage.tierArguments) { storage.refreshTiers() }
        .confirmationDialog("Make \(confirmCold?.path ?? "") cold?", isPresented: Binding(get: { confirmCold != nil }, set: { if !$0 { confirmCold = nil } }),
                            presenting: confirmCold) { f in
            Button("Make cold") { storage.tier(.cold, f.path, jobs: library.jobs) }
            Button("Cancel", role: .cancel) {}
        } message: { f in
            Text(coldMessage(f))
        }
    }

    /// Inbox folders with nothing in them yet still get a row, so the list matches the settings.
    private var rows: [Storage.TierFolder] {
        let seen = Set(storage.tiers.map(\.path))
        let empty = storage.settings.inboxes.filter { !seen.contains($0) }.map {
            Storage.TierFolder(path: $0, inbox: true, hotOnlyFiles: 0, hotOnlyBytes: 0, bothFiles: 0, bothBytes: 0,
                               coldOnlyFiles: 0, coldOnlyBytes: 0, differsFiles: 0, hotBytes: 0, driveBytes: 0)
        }
        return (storage.tiers + empty).sorted { $0.path.localizedStandardCompare($1.path) == .orderedAscending }
    }

    private var busy: Bool { library.jobs.isRunning || storage.tierMoving != nil || !storage.driveConnected }

    @ViewBuilder private func actions(_ f: Storage.TierFolder) -> some View {
        HStack(spacing: 6) {
            if storage.tierMoving == f.path {
                ProgressView().controlSize(.small)
            }
            if f.coldOnlyFiles > 0 {
                Button("Make hot") { storage.tier(.hot, f.path, jobs: library.jobs) }
                    .disabled(busy)
                    .help("Copy \(f.coldOnlyFiles) files (\(decimalBytes(f.coldOnlyBytes))) to R2 for fast editing. Drive keeps its copy.")
            }
            if f.hotOnlyFiles > 0 {
                Button("Archive") { storage.tier(.archive, f.path, jobs: library.jobs) }
                    .disabled(busy)
                    .help("Copy \(f.hotOnlyFiles) files only in R2 (\(decimalBytes(f.hotOnlyBytes))) to Drive. R2 keeps its copy.")
            }
            if f.hotOnlyFiles + f.bothFiles > 0 {
                Button("Make cold") { confirmCold = f }
                    .disabled(busy || !storage.mountShowsDrive)
                    .help("Free \(decimalBytes(f.hotBytes)) of R2: make sure Drive has every file, then delete the R2 copies.")
            }
        }
    }

    private func coldMessage(_ f: Storage.TierFolder) -> String {
        let home = f.inbox ? "the “\(f.path)” inbox in your Drive" : "“\(storage.settings.coldFolder ?? "")/\(f.path)” in your Drive"
        var s = ""
        if f.hotOnlyFiles > 0 {
            s += "\(f.hotOnlyFiles) files (\(decimalBytes(f.hotOnlyBytes))) are only in R2: they are copied to \(home) first. "
        }
        s += "Every file is read back from R2 and checked against Drive's MD5, then the R2 copies (\(decimalBytes(f.hotBytes))) are deleted. R2 has no trash, but Drive keeps every file. "
        s += "The path in the drive stays the same; clips open more slowly until you make the folder hot again."
        return s
    }

    @ViewBuilder private func cell(_ n: Int, _ b: Int64, warn: Bool = false) -> some View {
        if storage.tiersCheckedAt == nil && storage.tiers.isEmpty {
            Text(storage.tiersChecking ? "…" : "?").foregroundStyle(.secondary)
        } else {
            Text(n == 0 ? "—" : "\(n) · \(decimalBytes(b))").monospacedDigit()
                .foregroundStyle(warn && n > 0 ? Color.orange : Color.primary)
        }
    }

    @ViewBuilder private var driveWarnings: some View {
        if !storage.driveConnected {
            HStack(spacing: 8) {
                Image(systemName: "exclamationmark.triangle").foregroundStyle(.orange)
                Text("Google Drive isn't connected.")
                if let steps = storage.googleClientSteps {
                    Button("Steps") { NSWorkspace.shared.open(steps) }
                }
                Button("Sign in") { storage.driveSignIn(jobs: library.jobs) }
                    .disabled(!storage.googleClientSaved || library.jobs.isRunning)
                    .help(storage.googleClientSaved ? "Opens Google sign-in in your browser"
                                                    : "Save the client JSON as ~/Library/Application Support/Dailies/cloud/google-client.json first")
            }
            .font(.caption)
        } else if storage.driveUsesSharedClient {
            HStack(spacing: 8) {
                Image(systemName: "exclamationmark.triangle").foregroundStyle(.orange)
                Text("Drive is signed in with rclone's shared Google client, which is being retired. Make your own, then sign in again.")
                    .fixedSize(horizontal: false, vertical: true)
                if let steps = storage.googleClientSteps {
                    Button("Steps") { NSWorkspace.shared.open(steps) }
                }
                Button("Sign in with my client") { storage.driveSignIn(jobs: library.jobs) }
                    .disabled(!storage.googleClientSaved || library.jobs.isRunning)
            }
            .font(.caption)
        }
    }

    @ViewBuilder private var folderSettings: some View {
        @Bindable var storage = library.storage
        VStack(alignment: .leading, spacing: 8) {
            Text("Inbox folders: top-level My Drive folders your cameras and phones upload to.")
                .font(.caption).foregroundStyle(.secondary)
            ForEach(storage.settings.inboxes, id: \.self) { name in
                HStack {
                    Label(name, systemImage: "tray.and.arrow.down")
                    Button { remove(name) } label: { Image(systemName: "minus.circle") }
                        .buttonStyle(.borderless).help("Stop treating this folder as an inbox")
                }
            }
            HStack {
                TextField("", text: $newFolder, prompt: Text("Add a My Drive folder, e.g. a7v"))
                    .frame(width: 220).onSubmit(add)
                Button("Add", action: add).disabled(newFolder.trimmingCharacters(in: .whitespaces).isEmpty)
            }
            HStack(spacing: 6) {
                Text("Home for everything else:")
                TextField("", text: Binding(get: { storage.settings.coldTier ?? CloudSettings.defaultColdFolder },
                                            set: { storage.settings.coldTier = $0 }))
                    .frame(width: 160)
                Text("in My Drive").foregroundStyle(.secondary)
            }
        }
        .padding(.top, 4)
    }

    private func add() {
        let n = newFolder.trimmingCharacters(in: .whitespaces).trimmingCharacters(in: CharacterSet(charactersIn: "/"))
        guard !n.isEmpty, !n.contains("/"), !storage.settings.inboxes.contains(n) else { return }
        storage.settings.driveInboxes = storage.settings.inboxes + [n]
        newFolder = ""
    }

    private func remove(_ name: String) {
        storage.settings.driveInboxes = storage.settings.inboxes.filter { $0 != name }
    }
}

private struct ToolsTile: View {
    @Environment(Library.self) private var library
    @State private var what = "headers"
    private var storage: Storage { library.storage }

    var body: some View {
        @Bindable var storage = library.storage
        Tile(title: "Cache warming & benchmarks", systemImage: "flame") {
            HStack(spacing: 10) {
                Picker("Warm", selection: $what) {
                    Text("Headers").tag("headers")
                    Text("Proxies").tag("proxies")
                    Text("Originals").tag("originals")
                }
                .frame(width: 200)
                Button("Choose List…") { warm() }
                    .disabled(storage.state != .mounted || library.jobs.isRunning)
                Text("Reads a shoot's files through the mount so the cache holds them (a Dailies manifest.json or one path per line).")
                    .font(.caption).foregroundStyle(.secondary).fixedSize(horizontal: false, vertical: true)
            }
            Divider()
            HStack(spacing: 10) {
                Button("Open Benchmark Report") { storage.openReport(jobs: library.jobs) }
                    .disabled(!storage.hasResults || library.jobs.isRunning)
                PathField(path: $storage.settings.resultsDir, placeholder: "Results: tools/dailies/cloud/results", directory: true)
            }
            if !storage.hasResults {
                Text("No dailies-cloud results in that folder yet (`dailies-cloud bench …` writes them).")
                    .font(.caption).foregroundStyle(.secondary)
            }
        }
    }

    private func warm() {
        let p = NSOpenPanel()
        p.allowedContentTypes = [.json, .plainText]
        p.allowsOtherFileTypes = true
        p.message = "A Dailies manifest.json, a JSON list of paths, or one path per line"
        if p.runModal() == .OK, let u = p.url { storage.warm(u, what: what, jobs: library.jobs) }
    }
}

/// A horizontal bar, filled to `fraction` (nil: empty, unknown).
struct Meter: View {
    var fraction: Double?
    var tint: Color

    var body: some View {
        GeometryReader { g in
            ZStack(alignment: .leading) {
                Capsule().fill(Color.primary.opacity(0.1))
                Capsule().fill(tint).frame(width: g.size.width * min(1, max(0, fraction ?? 0)))
            }
        }
    }
}

/// Fetch rate over time, newest at the right; the scale is the peak in view.
private struct Sparkline: View {
    var values: [Double]
    var capacity: Int

    var body: some View {
        GeometryReader { g in
            let peak = max(values.max() ?? 0, 1)
            let step = g.size.width / CGFloat(max(capacity - 1, 1))
            let x0 = g.size.width - CGFloat(values.count - 1) * step
            let point = { (i: Int) in CGPoint(x: x0 + CGFloat(i) * step, y: g.size.height * (1 - CGFloat(values[i] / peak))) }
            ZStack {
                RoundedRectangle(cornerRadius: 4).fill(Color.primary.opacity(0.04))
                if values.count > 1 {
                    Path { p in
                        p.move(to: CGPoint(x: x0, y: g.size.height))
                        for i in values.indices { p.addLine(to: point(i)) }
                        p.addLine(to: CGPoint(x: g.size.width, y: g.size.height))
                        p.closeSubpath()
                    }
                    .fill(Color.accentColor.opacity(0.2))
                    Path { p in
                        p.move(to: point(0))
                        for i in values.indices.dropFirst() { p.addLine(to: point(i)) }
                    }
                    .stroke(Color.accentColor, lineWidth: 1.5)
                }
            }
        }
    }
}

/// The sidebar's entry for the drive.
struct StorageRow: View {
    @Environment(Library.self) private var library
    private var storage: Storage { library.storage }

    var body: some View {
        VStack(alignment: .leading, spacing: 3) {
            HStack(spacing: 6) {
                Image(systemName: "externaldrive.connected.to.line.below")
                Text("R2 Drive").font(.headline)
                Spacer()
                Circle().fill(storage.state == .mounted ? Color.green : storage.state == .unmounted ? Color.secondary : Color.orange)
                    .frame(width: 7, height: 7)
            }
            Group {
                if let s = storage.stats {
                    Text("\(binaryBytes(s.cacheUsed)) cached" + (s.capBytes.map { " of \(binaryBytes($0))" } ?? ""))
                } else {
                    Text(storage.state == .mounted ? "Mounted at \(storage.settings.mountpoint)" : "Not mounted")
                }
            }
            .font(.caption).foregroundStyle(.secondary)
        }
        .padding(.vertical, 2)
    }
}

func abbreviate(_ path: String) -> String {
    let home = FileManager.default.homeDirectoryForCurrentUser.path
    return path.hasPrefix(home + "/") ? "~" + path.dropFirst(home.count) : path
}

/// Bring footage in: drop a card, a folder or files. Shows where each file will land (the path its camera's own
/// uploads use), then uploads, proves every copy against the card's MD5, and says when the card is safe to format.
private struct DropZoneTile: View {
    @Environment(Library.self) private var library
    @State private var targeted = false
    @State private var ejectError: String?
    private var ingest: Ingest { library.ingest }
    private var storage: Storage { library.storage }

    var body: some View {
        @Bindable var ingest = library.ingest
        Tile(title: "Bring footage in", systemImage: "square.and.arrow.down.on.square") {
            if let r = ingest.receipt {
                receiptView(r)
            }
            HStack(spacing: 12) {
                Picker("", selection: $ingest.target) {
                    ForEach(Ingest.Target.allCases) { Text($0.label).tag($0) }
                }
                .pickerStyle(.segmented).labelsHidden().fixedSize()
                .disabled(ingest.running)
                .onChange(of: ingest.target) { ingest.refreshPlan(storage: storage) }
                Text(ingest.target.help).font(.caption).foregroundStyle(.secondary).fixedSize(horizontal: false, vertical: true)
            }
            zone
            if !ingest.staged.isEmpty {
                staged
            }
        }
    }

    private var zone: some View {
        VStack(spacing: 6) {
            Image(systemName: "sdcard").font(.title2).foregroundStyle(targeted ? Color.accentColor : .secondary)
            Text(targeted ? "Drop to add" : "Drop a card, a folder or clips here")
            Button("Choose…", action: choose).buttonStyle(.link)
        }
        .frame(maxWidth: .infinity, minHeight: 92)
        .background(RoundedRectangle(cornerRadius: 10).fill(targeted ? Color.accentColor.opacity(0.08) : Color.clear))
        .overlay(RoundedRectangle(cornerRadius: 10).strokeBorder(targeted ? Color.accentColor : Color.secondary.opacity(0.5),
                                                                   style: StrokeStyle(lineWidth: 1.5, dash: [6, 4])))
        .contentShape(Rectangle())
        .dropDestination(for: URL.self) { urls, _ in
            let files = urls.filter(\.isFileURL)
            guard !files.isEmpty, !ingest.running else { return false }
            ingest.stage(files, storage: storage)
            return true
        } isTargeted: { targeted = $0 }
    }

    @ViewBuilder private var staged: some View {
        VStack(alignment: .leading, spacing: 6) {
            HStack {
                Text(ingest.planSummary.map { "\(ingest.staged.count) dropped: \($0)" } ?? "\(ingest.staged.count) dropped").font(.callout)
                Spacer()
                Button("Clear") { ingest.clear() }.disabled(ingest.running)
                Button(ingest.running ? "Uploading…" : "Upload") { ingest.send(storage: storage, jobs: library.jobs) }
                    .buttonStyle(.borderedProminent)
                    .disabled(ingest.running || library.jobs.isRunning || ingest.planError != nil
                              || (ingest.target != .r2 && !storage.driveConnected))
            }
            if let e = ingest.planError {
                Text(e).font(.caption).foregroundStyle(.red)
            } else if ingest.target != .r2 && !storage.driveConnected {
                Text("Google Drive isn't connected: sign in below, or upload to R2 only.").font(.caption).foregroundStyle(.orange)
            }
            if !ingest.plan.isEmpty {
                VStack(alignment: .leading, spacing: 2) {
                    ForEach(ingest.plan, id: \.self) { line in
                        Text(line.replacingOccurrences(of: " -> ", with: "  →  "))
                            .font(.system(.caption, design: .monospaced)).lineLimit(1).truncationMode(.middle)
                    }
                }
                .foregroundStyle(.secondary)
            }
        }
    }

    @ViewBuilder private func receiptView(_ r: Ingest.Receipt) -> some View {
        HStack(alignment: .top, spacing: 10) {
            Image(systemName: r.safeToFormat ? "checkmark.seal.fill" : "exclamationmark.octagon.fill")
                .font(.title2).foregroundStyle(r.safeToFormat ? .green : .red)
            VStack(alignment: .leading, spacing: 4) {
                Text(r.safeToFormat ? "Safe to format" : "Don't format the card yet").font(.headline)
                Text(r.safeToFormat
                     ? "All \(r.files.count) files (\(decimalBytes(r.bytes))) are proven byte-for-byte in \(r.target == "both" ? "R2 and Google Drive" : r.target == "r2" ? "R2" : "Google Drive")."
                     : "\(r.problems) of \(r.files.count) files aren't proven everywhere (a different file already at the same path, or a copy failed). Nothing was overwritten.")
                    .font(.callout).fixedSize(horizontal: false, vertical: true)
                if let e = ejectError {
                    Text(e).font(.caption).foregroundStyle(.red)
                }
            }
            Spacer()
            if r.safeToFormat, let v = ingest.sourceVolume {
                Button("Eject \(v.lastPathComponent)") { ejectError = ingest.eject() }
            }
            if let url = ingest.receiptURL {
                Button("Receipt") { NSWorkspace.shared.open(url) }
            }
            Button { ingest.dismissReceipt(); ejectError = nil } label: { Image(systemName: "xmark") }.buttonStyle(.borderless)
        }
        .padding(10)
        .background(RoundedRectangle(cornerRadius: 8).fill((r.safeToFormat ? Color.green : Color.red).opacity(0.08)))
    }

    private func choose() {
        let p = NSOpenPanel()
        p.canChooseFiles = true
        p.canChooseDirectories = true
        p.allowsMultipleSelection = true
        p.prompt = "Add"
        if p.runModal() == .OK { ingest.stage(p.urls, storage: storage) }
    }
}
