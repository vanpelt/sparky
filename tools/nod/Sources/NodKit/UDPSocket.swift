import Darwin
import Foundation

/// A small blocking UDP socket with a background receive thread.
final class UDPSocket {
    struct SocketError: LocalizedError {
        let op: String
        let code: Int32
        var errorDescription: String? { "\(op): \(String(cString: strerror(code)))" }
    }

    private let fd: Int32
    private var running = false
    private var closed = false
    private var thread: Thread?
    private let lock = NSLock()

    init() throws {
        fd = socket(AF_INET, SOCK_DGRAM, 0)
        guard fd >= 0 else { throw SocketError(op: "socket", code: errno) }
        var size: Int32 = 4 * 1024 * 1024  // video bursts need headroom
        setsockopt(fd, SOL_SOCKET, SO_RCVBUF, &size, socklen_t(MemoryLayout<Int32>.size))
        var tv = timeval(tv_sec: 0, tv_usec: 200_000)
        setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, socklen_t(MemoryLayout<timeval>.size))
    }

    static func address(_ host: String, _ port: UInt16) -> sockaddr_in {
        var a = sockaddr_in()
        a.sin_len = UInt8(MemoryLayout<sockaddr_in>.size)
        a.sin_family = sa_family_t(AF_INET)
        a.sin_port = port.bigEndian
        inet_pton(AF_INET, host, &a.sin_addr)
        return a
    }

    func bind(host: String, port: UInt16) throws {
        var yes: Int32 = 1
        setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &yes, socklen_t(MemoryLayout<Int32>.size))
        var a = Self.address(host, port)
        let r = withUnsafePointer(to: &a) {
            $0.withMemoryRebound(to: sockaddr.self, capacity: 1) {
                Darwin.bind(fd, $0, socklen_t(MemoryLayout<sockaddr_in>.size))
            }
        }
        guard r == 0 else { throw SocketError(op: "bind", code: errno) }
    }

    /// Pin outgoing traffic to one interface, so a wired connection on the
    /// same subnet can't steal the camera's packets.
    func bind(toInterface name: String) {
        var index = if_nametoindex(name)
        guard index != 0 else { return }
        setsockopt(fd, IPPROTO_IP, IP_BOUND_IF, &index, socklen_t(MemoryLayout<UInt32>.size))
    }

    var localPort: UInt16 {
        var a = sockaddr_in()
        var len = socklen_t(MemoryLayout<sockaddr_in>.size)
        _ = withUnsafeMutablePointer(to: &a) {
            $0.withMemoryRebound(to: sockaddr.self, capacity: 1) { getsockname(fd, $0, &len) }
        }
        return UInt16(bigEndian: a.sin_port)
    }

    /// Returns 0 on success, or the errno of the failed send.
    @discardableResult
    func send(_ bytes: [UInt8], to address: sockaddr_in) -> Int32 {
        var a = address
        let n = withUnsafePointer(to: &a) {
            $0.withMemoryRebound(to: sockaddr.self, capacity: 1) {
                sendto(fd, bytes, bytes.count, 0, $0, socklen_t(MemoryLayout<sockaddr_in>.size))
            }
        }
        return n < 0 ? errno : 0
    }

    func startReceiving(_ handler: @escaping ([UInt8], sockaddr_in) -> Void) {
        lock.lock(); running = true; lock.unlock()
        let fd = self.fd
        let t = Thread { [weak self] in
            var buffer = [UInt8](repeating: 0, count: 65536)
            while true {
                guard let self else { break }
                self.lock.lock(); let alive = self.running; self.lock.unlock()
                if !alive { break }
                var from = sockaddr_in()
                var len = socklen_t(MemoryLayout<sockaddr_in>.size)
                let n = withUnsafeMutablePointer(to: &from) {
                    $0.withMemoryRebound(to: sockaddr.self, capacity: 1) {
                        recvfrom(fd, &buffer, buffer.count, 0, $0, &len)
                    }
                }
                if n > 0 { handler(Array(buffer[0..<n]), from) }
            }
            Darwin.close(fd)
        }
        t.name = "nod.udp.rx"
        t.qualityOfService = .userInteractive
        thread = t
        t.start()
    }

    func close() {
        lock.lock()
        let neverStarted = thread == nil && !closed
        running = false
        closed = true
        lock.unlock()
        // Once receiving, the thread owns the descriptor and closes it on its way out.
        if neverStarted { Darwin.close(fd) }
    }
}

public enum LocalNetwork {
    /// The interface (name, address) sitting on the same /24 as `host`, if any.
    public static func interface(sharingSubnetWith host: String) -> (name: String, address: String)? {
        let parts = host.split(separator: ".")
        guard parts.count == 4 else { return nil }
        let prefix = parts[0..<3].joined(separator: ".") + "."
        var list: UnsafeMutablePointer<ifaddrs>?
        guard getifaddrs(&list) == 0 else { return nil }
        defer { freeifaddrs(list) }
        var cursor = list
        while let ifa = cursor {
            defer { cursor = ifa.pointee.ifa_next }
            guard let sa = ifa.pointee.ifa_addr, sa.pointee.sa_family == UInt8(AF_INET) else { continue }
            var addr = sa.withMemoryRebound(to: sockaddr_in.self, capacity: 1) { $0.pointee.sin_addr }
            var text = [CChar](repeating: 0, count: Int(INET_ADDRSTRLEN))
            inet_ntop(AF_INET, &addr, &text, socklen_t(INET_ADDRSTRLEN))
            let ip = String(cString: text)
            if ip.hasPrefix(prefix) { return (String(cString: ifa.pointee.ifa_name), ip) }
        }
        return nil
    }
}
