import Darwin
import Foundation
import Security

/// prfectd's control socket, spoken to directly: for what only the app may
/// do (vault.go: register the vault, ask for a refresh, answer with a
/// secret). prfectd checks this process's code signature by its audit
/// token, so these can't go through the `prfect` CLI as other actions do:
/// any process can run that.
///
/// Both ends check each other. Before a byte is sent, the server's audit
/// token is checked against `serverRequirement`: prfect, signed by our team.
/// A secret only ever goes to the real prfectd, never to whatever else is
/// listening on that path.
enum DaemonSocket {
    static let serverRequirement =
        #"identifier "sh.cvp.prfect" and anchor apple generic and certificate leaf[subject.OU] = "QCUUU7QVF7""#

    struct Failure: Error, CustomStringConvertible {
        let description: String
    }

    static var path: String {
        if let p = ProcessInfo.processInfo.environment["PRFECT_DAEMON_SOCK"], !p.isEmpty { return p }
        return FileManager.default.urls(for: .applicationSupportDirectory, in: .userDomainMask)[0]
            .appendingPathComponent("prfect/prfectd.sock").path
    }

    /// One request, off the main thread. body is wiped once it's sent, so a
    /// request carrying a secret leaves no copy here.
    static func call(_ method: String, _ target: String, body: Data? = nil) async throws -> (status: Int, body: Data) {
        try await withCheckedThrowingContinuation { cont in
            DispatchQueue.global(qos: .userInitiated).async {
                cont.resume(with: Result { try callSync(method, target, body: body) })
            }
        }
    }

    static func callSync(_ method: String, _ target: String, body: Data? = nil) throws -> (status: Int, body: Data) {
        let fd = socket(AF_UNIX, SOCK_STREAM, 0)
        guard fd >= 0 else { throw Failure(description: "socket: \(errno)") }
        defer { close(fd) }
        var on: Int32 = 1
        setsockopt(fd, SOL_SOCKET, SO_NOSIGPIPE, &on, socklen_t(MemoryLayout<Int32>.size))

        var addr = sockaddr_un()
        addr.sun_family = sa_family_t(AF_UNIX)
        let p = Array(path.utf8)
        guard p.count < MemoryLayout.size(ofValue: addr.sun_path) else { throw Failure(description: "socket path too long") }
        withUnsafeMutableBytes(of: &addr.sun_path) { raw in
            raw.copyBytes(from: p)
            raw[p.count] = 0
        }
        let ok = withUnsafePointer(to: &addr) {
            $0.withMemoryRebound(to: sockaddr.self, capacity: 1) { connect(fd, $0, socklen_t(MemoryLayout<sockaddr_un>.size)) }
        }
        guard ok == 0 else { throw Failure(description: "prfectd isn't running") }
        try verifyServer(fd)

        // HTTP/1.0: prfectd answers without chunking and closes when done.
        var req = Data("\(method) \(target) HTTP/1.0\r\nHost: prfectd\r\nContent-Type: application/json\r\nContent-Length: \(body?.count ?? 0)\r\n\r\n".utf8)
        if let body { req.append(body) }
        defer { req.resetBytes(in: 0 ..< req.count) }
        try req.withUnsafeBytes { raw in
            var off = 0
            while off < raw.count {
                let n = write(fd, raw.baseAddress! + off, raw.count - off)
                guard n > 0 else { throw Failure(description: "write: \(errno)") }
                off += n
            }
        }
        var resp = Data()
        var buf = [UInt8](repeating: 0, count: 64 * 1024)
        while true {
            let n = read(fd, &buf, buf.count)
            if n < 0 { throw Failure(description: "read: \(errno)") }
            if n == 0 { break }
            resp.append(buf, count: n)
        }
        guard let split = resp.range(of: Data("\r\n\r\n".utf8)),
              let head = String(data: resp[..<split.lowerBound], encoding: .utf8),
              let status = head.split(separator: " ", maxSplits: 2).dropFirst().first.flatMap({ Int($0) })
        else { throw Failure(description: "prfectd's answer isn't HTTP") }
        return (status, Data(resp[split.upperBound...]))
    }

    /// The process listening is prfect, signed by our team: checked by the
    /// kernel's audit token for it (LOCAL_PEERTOKEN), live.
    private static func verifyServer(_ fd: Int32) throws {
        var token = audit_token_t()
        var len = socklen_t(MemoryLayout<audit_token_t>.size)
        guard getsockopt(fd, SOL_LOCAL, LOCAL_PEERTOKEN, &token, &len) == 0 else {
            throw Failure(description: "can't tell who prfectd is (\(errno))")
        }
        let tokenData = withUnsafeBytes(of: &token) { Data($0) }
        var code: SecCode?
        guard SecCodeCopyGuestWithAttributes(nil, [kSecGuestAttributeAudit: tokenData] as CFDictionary, [], &code) == errSecSuccess,
              let code else {
            // Most often prfect's file was replaced (an upgrade, a rebuild)
            // under a prfectd still running the old one; it restarts itself
            // once nothing is lent (daemon.go, watchExecutable).
            throw Failure(description: "can't check prfectd: was prfect upgraded while it ran? It restarts once nothing is lent")
        }
        var req: SecRequirement?
        SecRequirementCreateWithString(serverRequirement as CFString, [], &req)
        guard let req, SecCodeCheckValidity(code, SecCSFlags(rawValue: kSecCSStrictValidate), req) == errSecSuccess else {
            throw Failure(description: "what's listening as prfectd isn't prfect signed by Dolores Labs: not sending it anything")
        }
    }

    /// A call whose answer must be 2xx; its body otherwise is the reason.
    @discardableResult
    static func expectOK(_ method: String, _ target: String, body: Data? = nil) async throws -> Data {
        let (status, out) = try await call(method, target, body: body)
        guard (200 ..< 300).contains(status) else {
            throw Failure(description: String(decoding: out, as: UTF8.self).trimmingCharacters(in: .whitespacesAndNewlines))
        }
        return out
    }
}
