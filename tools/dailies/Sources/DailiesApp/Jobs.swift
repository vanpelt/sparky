import DailiesKit
import Foundation
import Observation

/// One long-running step at a time (Drive downloads, analysis and Resolve all compete for the
/// same disk and decoders), with its progress and log.
@MainActor @Observable
final class Jobs {
    struct Job {
        var title: String
        var progress: Double?
        var status = ""
        var log: [String] = []
        var running = true
        var error: String?
        /// Offered when the step stopped to ask (e.g. Resolve has another project open).
        var followUp: FollowUp?
    }

    struct FollowUp {
        var question: String
        var button: String
        var action: () -> Void
    }

    var current: Job?
    /// The log is open: leave the finished step showing.
    var keepLog = false
    var isRunning: Bool { current?.running ?? false }
    @ObservationIgnored private var task: Task<Void, Never>?

    /// Runs `work` off the main actor; `done` runs on it afterwards (also after a failure).
    func run(_ title: String, _ work: @escaping @Sendable (Reporter) async throws -> Void,
             done: @escaping @MainActor (Bool) -> Void = { _ in }) {
        guard !isRunning else { return }
        current = Job(title: title)
        let reporter = Reporter(
            log: { line in DispatchQueue.main.async { MainActor.assumeIsolated { self.append(line) } } },
            progress: { f, s in DispatchQueue.main.async { MainActor.assumeIsolated { self.current?.progress = f; self.current?.status = s } } })
        task = Task.detached(priority: .userInitiated) {
            var ok = true
            var message: String?
            do { try await work(reporter) } catch is CancellationError {
                ok = false; message = "Stopped"
            } catch {
                ok = false; message = "\(error)"
            }
            let failure = message
            DispatchQueue.main.async {
                MainActor.assumeIsolated {
                    self.current?.running = false
                    self.current?.error = failure
                    if failure == nil { self.current?.progress = 1 }
                    done(ok)
                    // A step that went fine clears itself after a while, unless it asked something.
                    if ok, let started = self.current?.title {
                        DispatchQueue.main.asyncAfter(deadline: .now() + 8) {
                            MainActor.assumeIsolated {
                                if let j = self.current, !j.running, j.title == started, j.error == nil, j.followUp == nil, !self.keepLog {
                                    self.current = nil
                                }
                            }
                        }
                    }
                }
            }
        }
    }

    func cancel() { task?.cancel() }

    func dismiss() { if !isRunning { current = nil } }

    func ask(_ f: FollowUp) { current?.followUp = f }

    private func append(_ line: String) {
        current?.log.append(line)
        if current?.log.count ?? 0 > 2000 { current?.log.removeFirst(500) }
    }
}

/// The repo's Python tools (`tools/resolve/resolve.py`, `tools/dailies/cloud`), run with uv.
enum ResolveScript {
    /// `tools/` in the repo: from the bundle's Info.plist (bundle.sh writes it), else found by
    /// walking up from the executable.
    static var toolsDirectory: URL? {
        let fm = FileManager.default
        if let p = Bundle.main.object(forInfoDictionaryKey: "DailiesTools") as? String,
           fm.fileExists(atPath: p + "/resolve/resolve.py") { return URL(fileURLWithPath: p) }
        if let p = ProcessInfo.processInfo.environment["DAILIES_TOOLS"] { return URL(fileURLWithPath: p) }
        var dir = Bundle.main.executableURL?.deletingLastPathComponent()
        while let d = dir, d.path != "/" {
            if fm.fileExists(atPath: d.appendingPathComponent("resolve/resolve.py").path) { return d }
            dir = d.deletingLastPathComponent()
        }
        return nil
    }

    static var uv: String? {
        let fm = FileManager.default
        let home = fm.homeDirectoryForCurrentUser.path
        let candidates = [Bundle.main.object(forInfoDictionaryKey: "DailiesUV") as? String,
                          "/opt/homebrew/bin/uv", "/usr/local/bin/uv", "\(home)/.local/bin/uv", "\(home)/.cargo/bin/uv"]
        return candidates.compactMap { $0 }.first { fm.isExecutableFile(atPath: $0) }
    }

    struct Failure: Error, CustomStringConvertible {
        var description: String
        var output: String
    }

    /// Runs `uv run resolve.py <args>`, streaming its output to the reporter. Throws with the
    /// last line of output when it exits non-zero.
    static func run(_ args: [String], reporter r: Reporter) async throws -> String {
        try await uv(["run", "resolve.py"] + args, in: "resolve", reporter: r,
                     echo: "resolve.py " + args.map { $0.contains(" ") ? "\"\($0)\"" : $0 }.joined(separator: " "))
    }

    /// Runs `uv <args>` in `tools/<subdir>`, streaming its output to the reporter. Throws with
    /// the last line of output (or its `error:` line) when it exits non-zero.
    static func uv(_ args: [String], in subdir: String, reporter r: Reporter, echo: String) async throws -> String {
        guard let tools = toolsDirectory else { throw DailiesError("can't find the repo's tools/ folder") }
        guard let uv else { throw DailiesError("can't find uv (brew install uv)") }
        let p = Process()
        p.executableURL = URL(fileURLWithPath: uv)
        p.arguments = args
        p.currentDirectoryURL = tools.appendingPathComponent(subdir)
        var env = ProcessInfo.processInfo.environment
        env["PATH"] = "/opt/homebrew/bin:/usr/local/bin:/usr/bin:/bin:/sbin:/usr/sbin:" + (env["PATH"] ?? "")
        env["PYTHONUNBUFFERED"] = "1"
        p.environment = env
        let pipe = Pipe()
        p.standardOutput = pipe
        p.standardError = pipe
        r.log("$ " + echo)
        let collected = Collected()
        pipe.fileHandleForReading.readabilityHandler = { h in
            let data = h.availableData
            guard !data.isEmpty, let s = String(data: data, encoding: .utf8) else { return }
            for line in collected.add(s) { r.log(line) }
        }
        let status: Int32 = try await withTaskCancellationHandler {
            try await withCheckedThrowingContinuation { cont in
                p.terminationHandler = { proc in cont.resume(returning: proc.terminationStatus) }
                do { try p.run() } catch { cont.resume(throwing: error) }
            }
        } onCancel: { p.terminate() }
        pipe.fileHandleForReading.readabilityHandler = nil
        if let rest = String(data: pipe.fileHandleForReading.readDataToEndOfFile(), encoding: .utf8) {
            for line in collected.add(rest + "\n") { r.log(line) }
        }
        let out = collected.text
        if status != 0 {
            let lines = out.split(separator: "\n").map(String.init)
            let last = lines.last { $0.hasPrefix("error: ") }.map { String($0.dropFirst(7)) }
                ?? lines.last ?? "\(args.dropFirst().first ?? "uv") failed (\(status))"
            throw Failure(description: last, output: out)
        }
        return out
    }

    /// Lines split from a stream that arrives in pieces.
    private final class Collected: @unchecked Sendable {
        private let lock = NSLock()
        private var partial = ""
        private var all = ""
        var text: String { lock.withLock { all } }
        func add(_ s: String) -> [String] {
            lock.withLock {
                all += s
                partial += s
                var lines = partial.components(separatedBy: "\n")
                partial = lines.removeLast()
                return lines.filter { !$0.isEmpty }
            }
        }
    }
}
