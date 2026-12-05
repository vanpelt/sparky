import Foundation

/// The prfect binary the app drives: the one bundled in the app, else
/// $PRFECT_BIN, else one on PATH. The app speaks to prfectd only through
/// it, so the protocol lives in one place (daemon.go).
enum CLI {
    static let path: String = {
        if let p = ProcessInfo.processInfo.environment["PRFECT_BIN"], FileManager.default.isExecutableFile(atPath: p) {
            return p
        }
        if let r = Bundle.main.resourceURL?.appendingPathComponent("prfect").path,
           FileManager.default.isExecutableFile(atPath: r) {
            return r
        }
        let home = FileManager.default.homeDirectoryForCurrentUser.path
        for p in ["/opt/homebrew/bin/prfect", "/usr/local/bin/prfect", "\(home)/.local/bin/prfect", "\(home)/go/bin/prfect"]
        where FileManager.default.isExecutableFile(atPath: p) {
            return p
        }
        return "prfect"
    }()

    struct Result {
        var status: Int32
        var out: String
        var err: String
        var ok: Bool { status == 0 }
        /// What to show when it failed: its last error line.
        var message: String {
            let lines = (err.isEmpty ? out : err).split(separator: "\n").map { line -> String in
                String(line).replacingOccurrences(of: "error: ", with: "")
            }
            return lines.last ?? "exit \(status)"
        }
    }

    /// Runs prfect with args; stdin, if given, is written and closed (a
    /// secret for prfect add goes this way, never in an argument).
    static func run(_ args: [String], stdin: Data? = nil, env: [String: String] = [:]) async -> Result {
        await withCheckedContinuation { cont in
            DispatchQueue.global().async {
                cont.resume(returning: runSync(args, stdin: stdin, env: env))
            }
        }
    }

    static func runSync(_ args: [String], stdin: Data? = nil, env: [String: String] = [:]) -> Result {
        let p = Process()
        p.executableURL = URL(fileURLWithPath: path)
        p.arguments = args
        var e = ProcessInfo.processInfo.environment
        e["NO_COLOR"] = "1"
        // A shell's broker variables mustn't steer the app's commands.
        e.removeValue(forKey: "PRFECT_BROKER")
        e.removeValue(forKey: "REX_BLOCK")
        for (k, v) in env { e[k] = v }
        p.environment = e
        let out = Pipe(), err = Pipe(), inp = Pipe()
        p.standardOutput = out
        p.standardError = err
        p.standardInput = inp
        do { try p.run() } catch {
            return Result(status: -1, out: "", err: "can't run \(path): \(error.localizedDescription)")
        }
        if let stdin { inp.fileHandleForWriting.write(stdin) }
        try? inp.fileHandleForWriting.close()
        // Read both before waiting, so a full pipe can't stall it.
        var o = Data(), r = Data()
        let g = DispatchGroup()
        g.enter(); DispatchQueue.global().async { o = out.fileHandleForReading.readDataToEndOfFile(); g.leave() }
        g.enter(); DispatchQueue.global().async { r = err.fileHandleForReading.readDataToEndOfFile(); g.leave() }
        g.wait()
        p.waitUntilExit()
        return Result(status: p.terminationStatus, out: String(decoding: o, as: UTF8.self), err: String(decoding: r, as: UTF8.self))
    }
}
