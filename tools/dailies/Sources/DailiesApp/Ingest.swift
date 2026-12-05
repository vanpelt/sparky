import AppKit
import DailiesKit
import Foundation
import Observation

/// The drop zone: `dailies-cloud ingest`. Files go to the path their camera's own uploads use (a card's DJI clips
/// next to the Pocket's Drive uploads, and so on), to R2, Drive, or both, and every copy is proven against the
/// card's MD5 before the receipt says the card is safe to format.
@MainActor @Observable
final class Ingest {
    enum Target: String, CaseIterable, Identifiable {
        case both, r2, drive
        var id: String { rawValue }
        var label: String {
            switch self {
            case .both: "R2 + Drive"
            case .r2: "R2 only"
            case .drive: "Drive only"
            }
        }
        var help: String {
            switch self {
            case .both: "Upload to R2 so it's editable now, then archive to Google Drive. Safe to format once both copies are proven."
            case .r2: "Hot only. Shows as \u{201C}only in R2\u{201D} until archived."
            case .drive: "Straight to its Drive home. Make it hot later when you edit."
            }
        }
    }

    struct Receipt: Decodable {
        struct File: Decodable {
            var source: String
            var path: String
            var size: Int64
            var r2: String?
            var drive: String?
        }
        var target: String
        var safeToFormat: Bool
        var files: [File]
        var bytes: Int64 { files.reduce(0) { $0 + $1.size } }
        var problems: Int { files.filter { f in [f.r2, f.drive].contains { $0 != nil && $0 != "verified" } }.count }
    }

    var target: Target = Target(rawValue: UserDefaults.standard.string(forKey: "ingestTarget") ?? "") ?? .both {
        didSet { UserDefaults.standard.set(target.rawValue, forKey: "ingestTarget") }
    }
    /// Dropped, not yet sent.
    private(set) var staged: [URL] = []
    /// `ingest --dry-run`: "name -> bucket path" lines, and the summary line.
    private(set) var plan: [String] = []
    private(set) var planSummary: String?
    private(set) var planError: String?
    private(set) var receipt: Receipt?
    private(set) var receiptURL: URL?
    private(set) var sentFrom: [URL] = []
    private(set) var running = false

    func stage(_ urls: [URL], storage: Storage) {
        staged = Array(Set(staged + urls)).sorted { $0.path < $1.path }
        receipt = nil
        refreshPlan(storage: storage)
    }

    func clear() {
        staged = []
        plan = []
        planSummary = nil
        planError = nil
    }

    private func args(_ storage: Storage) -> [String] {
        ["run", "--quiet", "dailies-cloud", "ingest"] + staged.map(\.path) + ["--to", target.rawValue] + storage.tierArguments
    }

    func refreshPlan(storage: Storage) {
        guard !staged.isEmpty else { return }
        let a = args(storage) + ["--dry-run"]
        Task {
            do {
                let out = try await ResolveScript.uv(a, in: "dailies/cloud", reporter: Reporter(), echo: "dailies-cloud ingest --dry-run")
                let lines = out.split(separator: "\n").map(String.init)
                planSummary = lines.first { $0.hasPrefix("ingest ") }.map { String($0.dropFirst(7)) }
                plan = lines.filter { $0.hasPrefix("  ") }.map { $0.trimmingCharacters(in: .whitespaces) }
                planError = nil
            } catch {
                planError = "\(error)"
            }
        }
    }

    func send(storage: Storage, jobs: Jobs) {
        guard !staged.isEmpty else { return }
        let out = FileManager.default.temporaryDirectory.appendingPathComponent("dailies-ingest-\(UUID().uuidString).json")
        let a = args(storage) + ["--progress", "--receipt", out.path]
        let sources = staged
        running = true
        jobs.run("Uploading \(sources.count == 1 ? sources[0].lastPathComponent : "\(sources.count) items")") { r in
            // `@progress 0.42 Uploading to R2` lines drive the bar; the rest is the log.
            let relay = Reporter(log: { line in
                if line.hasPrefix("@progress ") {
                    let parts = line.dropFirst(10).split(separator: " ", maxSplits: 1)
                    if let f = Double(parts.first ?? "") { r.progress(f, parts.count > 1 ? String(parts[1]) : "") }
                } else {
                    r.log(line)
                }
            }, progress: r.progress)
            _ = try await ResolveScript.uv(a, in: "dailies/cloud", reporter: relay, echo: "dailies-cloud ingest")
        } done: { _ in
            self.running = false
            // The receipt is written even when something failed: it says what is and isn't proven.
            if let data = try? Data(contentsOf: out) {
                let dec = JSONDecoder()
                dec.keyDecodingStrategy = .convertFromSnakeCase
                self.receipt = try? dec.decode(Receipt.self, from: data)
                let keep = Catalog.supportDirectory.appendingPathComponent("receipts", isDirectory: true)
                try? FileManager.default.createDirectory(at: keep, withIntermediateDirectories: true)
                let dst = keep.appendingPathComponent("\(ISO8601DateFormatter().string(from: Date())).json")
                try? FileManager.default.moveItem(at: out, to: dst)
                self.receiptURL = dst
            }
            if self.receipt != nil {
                self.sentFrom = sources
                self.clear()
            }
            storage.refreshTiers()
        }
    }

    /// The removable volume (a card) the sent files came from, if they all came from one.
    var sourceVolume: URL? {
        let vols = Set(sentFrom.compactMap { url -> URL? in
            guard let v = try? url.resourceValues(forKeys: [.volumeURLKey, .volumeIsEjectableKey, .volumeIsRemovableKey]),
                  v.volumeIsEjectable == true || v.volumeIsRemovable == true else { return nil }
            return v.volume
        })
        return vols.count == 1 ? vols.first : nil
    }

    func eject() -> String? {
        guard let v = sourceVolume else { return nil }
        do {
            try NSWorkspace.shared.unmountAndEjectDevice(at: v)
            sentFrom = []
            return nil
        } catch {
            return error.localizedDescription
        }
    }

    func dismissReceipt() { receipt = nil; sentFrom = [] }
}
