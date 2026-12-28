import Foundation
import Observation

/// Rex hosts this Mac approves for: for each, the app keeps
/// `prfect rex approve --host <host>` running, which forwards this Mac's
/// Touch ID approver into that host (approver.go), where its prfectd (or a
/// session's pane) uses it.
@MainActor @Observable
final class Remotes {
    struct Host: Identifiable, Codable, Equatable {
        var name: String
        var enabled: Bool
        var id: String { name }
    }

    var hosts: [Host] = [] { didSet { save() } }
    var state: [String: String] = [:] // host -> what its forward is doing
    /// Each enabled host's prfectd, through that forward: its sessions and
    /// requests show here next to this Mac's (remote.go).
    var daemons: [String: Daemon] = [:]
    /// Wires a new host's Daemon up (notifications), as the app's own is.
    @ObservationIgnored var configure: ((Daemon) -> Void)?
    private var procs: [String: Process] = [:]

    /// The hosts being followed, in the order you added them.
    var following: [Daemon] { hosts.compactMap { daemons[$0.name] } }

    /// The Daemon a request or session belongs to: nil host is this Mac's.
    func daemon(_ host: String?) -> Daemon? { host.flatMap { daemons[$0] } }
    private let key = "remoteHosts"

    init() {
        if let d = UserDefaults.standard.data(forKey: key), let h = try? JSONDecoder().decode([Host].self, from: d) {
            hosts = h
        }
    }

    private func save() {
        UserDefaults.standard.set(try? JSONEncoder().encode(hosts), forKey: key)
    }

    func startEnabled() {
        for h in hosts where h.enabled { start(h.name) }
    }

    func add(_ name: String) {
        let n = name.trimmingCharacters(in: .whitespaces)
        guard !n.isEmpty, !hosts.contains(where: { $0.name == n }) else { return }
        hosts.append(Host(name: n, enabled: true))
        start(n)
    }

    func remove(_ name: String) {
        stop(name)
        hosts.removeAll { $0.name == name }
    }

    func set(_ name: String, enabled: Bool) {
        if let i = hosts.firstIndex(where: { $0.name == name }) { hosts[i].enabled = enabled }
        enabled ? start(name) : stop(name)
    }

    func start(_ name: String) {
        if daemons[name] == nil {
            let d = Daemon(host: name)
            configure?(d)
            daemons[name] = d
            d.start()
        }
        guard procs[name] == nil else { return }
        let p = Process()
        p.executableURL = URL(fileURLWithPath: CLI.path)
        p.arguments = ["rex", "approve", "--host", name]
        var env = ProcessInfo.processInfo.environment
        env["NO_COLOR"] = "1"
        p.environment = env
        let out = Pipe()
        p.standardOutput = out
        p.standardError = out
        p.terminationHandler = { [weak self] proc in
            Task { @MainActor in
                guard let self else { return }
                self.procs[name] = nil
                // A failure keeps its last line (the error) as the state.
                if proc.terminationStatus == 0 || proc.terminationReason == .uncaughtSignal || (self.state[name] ?? "").isEmpty {
                    self.state[name] = "stopped"
                }
                // Keep it running while it's enabled: Rex may have been away.
                if self.hosts.first(where: { $0.name == name })?.enabled == true {
                    try? await Task.sleep(for: .seconds(10))
                    if self.hosts.first(where: { $0.name == name })?.enabled == true { self.start(name) }
                }
            }
        }
        do { try p.run() } catch {
            state[name] = error.localizedDescription
            return
        }
        procs[name] = p
        state[name] = "connecting…"
        let h = out.fileHandleForReading
        Task.detached { [weak self] in
            for await line in lines(of: h) {
                let l = Self.statusText(line)
                guard !l.isEmpty else { continue }
                await self?.note(name, l)
            }
        }
    }

    nonisolated static func statusText(_ line: String) -> String {
        line.replacingOccurrences(of: #"\x1b\[[0-9;]*m"#, with: "", options: .regularExpression)
            .trimmingCharacters(in: .whitespacesAndNewlines)
    }

    private func note(_ name: String, _ line: String) { state[name] = line }

    func stop(_ name: String) {
        daemons[name]?.stop()
        daemons[name] = nil
        procs[name]?.interrupt()
        procs[name] = nil
        state[name] = "off"
    }

    func stopAll() {
        for (_, p) in procs { p.interrupt() }
    }
}
