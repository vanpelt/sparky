import AppKit
import DailiesKit
import SwiftUI

@main
struct DailiesApp: App {
    @NSApplicationDelegateAdaptor(AppDelegate.self) private var appDelegate
    @State private var library = Library()

    var body: some Scene {
        WindowGroup("Dailies") {
            ContentView()
                .environment(library)
                .preferredColorScheme(.dark)  // neutral dark surround for judging footage
                .frame(minWidth: 1100, minHeight: 700)
                .task {
                    appDelegate.library = library
                    library.scan()
                    // `open Dailies.app --args --storage`: straight to the R2 drive.
                    if CommandLine.arguments.contains("--storage") { library.selectedDay = Library.storageTag }
                }
        }
        .windowToolbarStyle(.unified)
        .restorationBehavior(.disabled)
        .defaultLaunchBehavior(.presented)
        .commands {
            CommandGroup(after: .newItem) {
                Button("Scan Google Drive") { library.scan() }
                    .keyboardShortcut("r")
                    .disabled(library.jobs.isRunning)
            }
            CommandMenu("Playback") {
                // Space and the arrow keys work too (see AppDelegate), except while typing.
                Button(library.player.isPlaying ? "Pause" : "Play") { library.player.togglePlay() }
                    .keyboardShortcut("p")
                Button("Back One Frame") { library.player.step(frames: -1) }
                Button("Forward One Frame") { library.player.step(frames: 1) }
                Divider()
                Toggle("Preview Grade", isOn: Binding(get: { library.player.graded }, set: { library.player.graded = $0 }))
                    .keyboardShortcut("g")
            }
            CommandGroup(before: .sidebar) {
                Button("Scenes") { library.showShoot(.scenes) }.keyboardShortcut("1")
                Button("Selects") { library.showShoot(.selects) }.keyboardShortcut("2")
                Button("R2 Drive") { library.selectedDay = Library.storageTag }.keyboardShortcut("3")
                Divider()
            }
        }
    }
}

final class AppDelegate: NSObject, NSApplicationDelegate {
    @MainActor var library: Library?

    func applicationDidFinishLaunching(_ notification: Notification) {
        // Needed when launched as a bare executable rather than from the bundle.
        NSApp.setActivationPolicy(.regular)
        NSApp.activate()
        // Space plays and pauses, arrows step a frame (shift: a second), unless a text field
        // has the keyboard. A menu shortcut would take these keys from text fields too.
        NSEvent.addLocalMonitorForEvents(matching: .keyDown) { [weak self] e in
            let code = e.keyCode, flags = e.modifierFlags
            let handled = MainActor.assumeIsolated { self?.handleKey(code, flags) ?? false }
            return handled ? nil : e
        }
    }

    @MainActor private func handleKey(_ code: UInt16, _ flags: NSEvent.ModifierFlags) -> Bool {
        guard let library, !(NSApp.keyWindow?.firstResponder is NSText),
              flags.intersection([.command, .control, .option]).isEmpty else { return false }
        let p = library.player
        // Lists keep their arrow keys for moving the selection.
        if NSApp.keyWindow?.firstResponder is NSTableView && code != 49 { return false }
        let big = flags.contains(.shift)
        switch code {
        case 49: p.togglePlay()
        case 123: big ? p.seek(to: p.time - 1) : p.step(frames: -1)
        case 124: big ? p.seek(to: p.time + 1) : p.step(frames: 1)
        default: return false
        }
        return true
    }

    func applicationShouldTerminateAfterLastWindowClosed(_ sender: NSApplication) -> Bool { true }
}

extension Camera {
    /// Matches the clip colours resolve.py gives each camera.
    var color: Color {
        switch self {
        case .dji: .orange
        case .iphone: .teal
        case .sony: .yellow
        }
    }

    var symbol: String {
        switch self {
        case .dji: "camera.aperture"
        case .iphone: "iphone"
        case .sony: "camera"
        }
    }
}

struct ContentView: View {
    @Environment(Library.self) private var library

    var body: some View {
        @Bindable var library = library
        NavigationSplitView {
            Sidebar()
                .navigationSplitViewColumnWidth(min: 220, ideal: 250, max: 320)
        } detail: {
            if library.showingStorage {
                StorageView()
            } else if let name = library.projectName {
                if let p = library.projects.project(name) {
                    ProjectView(project: p)
                } else {
                    ContentUnavailableView("Project not found", systemImage: "film")
                }
            } else if let shoot = library.shoot {
                ShootView(shoot: shoot)
            } else {
                ContentUnavailableView {
                    Label(library.days.isEmpty ? "No footage yet" : "Choose a shoot", systemImage: "film.stack")
                } description: {
                    Text(library.days.isEmpty
                         ? "Dailies looks for DJI and iPhone footage in Google Drive. Scan to find it."
                         : "Pick a day in the sidebar.")
                } actions: {
                    if library.days.isEmpty { Button("Scan Google Drive") { library.scan() } }
                }
            }
        }
        .safeAreaInset(edge: .bottom, spacing: 0) { ActivityBar() }
        .toolbar {
            ToolbarItem(placement: .navigation) {
                Button { library.scan() } label: { Label("Scan", systemImage: "arrow.triangle.2.circlepath") }
                    .help("Look for new footage in Google Drive (reads only file headers)")
                    .disabled(library.jobs.isRunning)
            }
        }
    }
}

struct Sidebar: View {
    @Environment(Library.self) private var library

    var body: some View {
        @Bindable var library = library
        List(selection: $library.selectedDay) {
            Section("Storage") {
                StorageRow().tag(Library.storageTag)
            }
            Section {
                ForEach(library.projects.all) { p in
                    ProjectRow(project: p).tag(Library.projectTag(p.project))
                }
                if let e = library.projects.error {
                    Text(e).font(.caption).foregroundStyle(.red).lineLimit(3)
                } else if library.projects.all.isEmpty {
                    Text("Open a project in Resolve, then +").font(.caption).foregroundStyle(.secondary)
                }
            } header: {
                HStack {
                    Text("Resolve projects")
                    Spacer()
                    if library.projects.reading {
                        ProgressView().controlSize(.mini)
                    } else {
                        Button { readProject() } label: { Image(systemName: "plus") }
                            .buttonStyle(.borderless)
                            .help("Read the project open in Resolve (read-only): which files its timelines use")
                    }
                }
            }
            ForEach(groups, id: \.0) { month, days in
                Section(month) {
                    ForEach(days) { d in
                        DayRow(day: d).tag(d.day)
                    }
                }
            }
        }
        .listStyle(.sidebar)
        .task {
            library.storage.refreshFileTiers(library.tierKeys)
            library.projects.readOpenQuietly { if $0 != nil { library.storage.refreshFileTiers(library.tierKeys) } }
        }
        .onReceive(NotificationCenter.default.publisher(for: NSApplication.didBecomeActiveNotification)) { _ in
            library.projects.readOpenQuietly { if $0 != nil { library.storage.refreshFileTiers(library.tierKeys) } }
        }
        .task {
            // The drive's row: mount state only (the pane polls rclone itself while it's open).
            while !Task.isCancelled {
                if !library.showingStorage { library.storage.refreshMount() }
                try? await Task.sleep(for: .seconds(5))
            }
        }
        .overlay {
            if library.days.isEmpty, let err = library.driveError {
                Text(err).font(.callout).foregroundStyle(.secondary).padding()
            }
        }
    }

    private func readProject() {
        library.projects.readOpen { name in
            guard let name else { return }
            library.selectedDay = Library.projectTag(name)
            library.storage.refreshFileTiers(library.tierKeys)
        }
    }

    private var groups: [(String, [DaySummary])] {
        let f = DateFormatter()
        f.dateFormat = "MMMM yyyy"
        var out: [(String, [DaySummary])] = []
        for d in library.days {
            let m = d.date.map { f.string(from: $0) } ?? "Unknown"
            if out.last?.0 == m { out[out.count - 1].1.append(d) } else { out.append((m, [d])) }
        }
        return out
    }
}

struct DayRow: View {
    @Environment(Library.self) private var library
    var day: DaySummary

    var body: some View {
        VStack(alignment: .leading, spacing: 3) {
            HStack {
                Text(title).font(.headline)
                Spacer()
                if day.hasSelects {
                    Image(systemName: "star.fill").font(.caption2).foregroundStyle(.yellow).help("Has selects")
                }
                if let t = library.storage.shootTier(library.catalog.clips(on: day.day)) {
                    TierLabel(tier: t, compact: true).font(.caption2)
                }
            }
            HStack(spacing: 6) {
                ForEach(day.cameras, id: \.self) { c in
                    Circle().fill(c.color).frame(width: 7, height: 7).help(c.label)
                }
                Text("\(day.clips) clips · \(formatDuration(day.duration))")
                if day.proxies < day.clips {
                    Text("\(day.clips - day.proxies) need proxies").foregroundStyle(.orange)
                }
            }
            .font(.caption)
            .foregroundStyle(.secondary)
        }
        .padding(.vertical, 2)
    }

    private var title: String {
        guard let d = day.date else { return day.day }
        let f = DateFormatter()
        f.timeZone = TimeZone(identifier: "UTC")
        f.dateFormat = "EEE d MMM"
        return f.string(from: d)
    }
}

/// The running (or last) step: what it's doing, its log, and a question when it stopped to ask.
struct ActivityBar: View {
    @Environment(Library.self) private var library
    private var showLog: Bool { library.jobs.keepLog }

    var body: some View {
        if let job = library.jobs.current {
            VStack(spacing: 0) {
                Divider()
                HStack(spacing: 10) {
                    if job.running {
                        if let p = job.progress, p > 0 {
                            ProgressView(value: p).frame(width: 120)
                        } else {
                            ProgressView().controlSize(.small)
                        }
                    } else {
                        Image(systemName: job.error == nil ? "checkmark.circle.fill" : "exclamationmark.triangle.fill")
                            .foregroundStyle(job.error == nil ? .green : .orange)
                    }
                    Text(job.title).fontWeight(.medium)
                    Text(detail(job)).foregroundStyle(.secondary).lineLimit(1).truncationMode(.middle)
                    Spacer()
                    if let f = job.followUp, !job.running {
                        Text(f.question).lineLimit(1)
                        Button(f.button) { library.jobs.dismiss(); f.action() }
                            .buttonStyle(.borderedProminent)
                    }
                    Button(showLog ? "Hide Log" : "Log") { library.jobs.keepLog.toggle() }
                    if job.running {
                        Button("Stop") { library.jobs.cancel() }
                    } else {
                        Button { library.jobs.dismiss() } label: { Image(systemName: "xmark") }
                            .buttonStyle(.borderless)
                            .help("Dismiss")
                    }
                }
                .font(.callout)
                .padding(.horizontal, 12)
                .padding(.vertical, 7)
                if showLog {
                    ScrollViewReader { proxy in
                        ScrollView {
                            Text(job.log.joined(separator: "\n"))
                                .font(.system(.caption, design: .monospaced))
                                .textSelection(.enabled)
                                .frame(maxWidth: .infinity, alignment: .leading)
                                .padding(8)
                            Color.clear.frame(height: 1).id("end")
                        }
                        .frame(height: 160)
                        .background(Color.black.opacity(0.3))
                        .onChange(of: job.log.count) { proxy.scrollTo("end") }
                    }
                }
            }
            .background(.bar)
        }
    }

    private func detail(_ job: Jobs.Job) -> String {
        if let e = job.error { return e }
        if job.running { return job.status.isEmpty ? (job.log.last ?? "") : job.status }
        return job.log.last ?? "Done"
    }
}
