import Darwin

/// Secret bytes in memory of their own: whole pages from `mmap`, locked
/// with `mlock` so they're never swapped, an inaccessible guard page on each
/// side so an overrun faults instead of reading a neighbour, and zeroed with
/// `memset_s` (which the compiler can't elide) before they're returned.
///
/// Secrets in the vault live only in these, never in `String`, `Data` or
/// `[UInt8]`, whose copies Swift makes freely and never wipes. Where an API
/// hands back `Data` (AES-GCM), its bytes are copied in and the `Data` wiped
/// in place (`Wipe.data`), which is best effort: the API may have made
/// copies of its own.
public final class SecureBuffer {
    public let count: Int
    private let base: UnsafeMutableRawPointer   // the first guard page
    private let mapped: Int                     // guard + data pages + guard
    private let data: UnsafeMutableRawPointer
    private static let page = Int(getpagesize())

    /// A zeroed buffer of count bytes.
    public init(count: Int) throws {
        precondition(count >= 0)
        let page = Self.page
        let dataPages = max(1, (count + page - 1) / page) * page
        mapped = dataPages + 2 * page
        guard let p = mmap(nil, mapped, PROT_NONE, MAP_PRIVATE | MAP_ANON, -1, 0), p != MAP_FAILED else {
            throw VaultError.memory("mmap: \(errno)")
        }
        base = p
        data = p + page
        self.count = count
        guard mprotect(data, dataPages, PROT_READ | PROT_WRITE) == 0 else {
            munmap(p, mapped)
            throw VaultError.memory("mprotect: \(errno)")
        }
        // Not swapped. A failure here (the RLIMIT_MEMLOCK budget) is an
        // error, not a quiet downgrade: a secret must not reach swap.
        guard mlock(data, dataPages) == 0 else {
            munmap(p, mapped)
            throw VaultError.memory("mlock: \(errno)")
        }
        // Not inherited by a child process.
        minherit(data, dataPages, Int32(VM_INHERIT_NONE))
    }

    /// A buffer holding a copy of bytes.
    public convenience init<B: ContiguousBytes>(copying bytes: B) throws {
        let n = bytes.withUnsafeBytes { $0.count }
        try self.init(count: n)
        bytes.withUnsafeBytes { src in
            if let s = src.baseAddress { data.copyMemory(from: s, byteCount: n) }
        }
    }

    deinit {
        let dataPages = mapped - 2 * Self.page
        memset_s(data, dataPages, 0, dataPages)
        munlock(data, dataPages)
        munmap(base, mapped)
    }

    public func withUnsafeBytes<R>(_ body: (UnsafeRawBufferPointer) throws -> R) rethrows -> R {
        try body(UnsafeRawBufferPointer(start: data, count: count))
    }

    public func withUnsafeMutableBytes<R>(_ body: (UnsafeMutableRawBufferPointer) throws -> R) rethrows -> R {
        try body(UnsafeMutableRawBufferPointer(start: data, count: count))
    }
}

extension SecureBuffer: ContiguousBytes {}

enum Wipe {
    /// Zeroes a Data's bytes in place: for values an API handed back.
    static func data(_ d: inout Data) {
        d.withUnsafeMutableBytes { b in
            if let p = b.baseAddress { memset_s(p, b.count, 0, b.count) }
        }
    }
}

import Foundation

/// Process-wide hardening for a process that opens the vault.
public enum Hardening {
    /// No core dumps: one would hold whatever secrets were in memory.
    /// Call once at launch. (The hardened runtime and no get-task-allow are
    /// what keep other processes from reading memory; those are signing.)
    public static func apply() {
        var none = rlimit(rlim_cur: 0, rlim_max: 0)
        setrlimit(RLIMIT_CORE, &none)
    }
}

extension SecureBuffer {
    /// Appends the contents as base64url without padding, straight from the
    /// locked pages: no String copy of a secret along the way (a String
    /// can't be wiped). The caller wipes `out` once it's sent.
    public func appendBase64URL(to out: inout Data) {
        let a = Array("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_".utf8)
        withUnsafeBytes { src in
            var i = 0
            while i + 3 <= src.count {
                let n = UInt32(src[i]) << 16 | UInt32(src[i + 1]) << 8 | UInt32(src[i + 2])
                out.append(contentsOf: [a[Int(n >> 18 & 63)], a[Int(n >> 12 & 63)], a[Int(n >> 6 & 63)], a[Int(n & 63)]])
                i += 3
            }
            switch src.count - i {
            case 1:
                let n = UInt32(src[i]) << 16
                out.append(contentsOf: [a[Int(n >> 18 & 63)], a[Int(n >> 12 & 63)]])
            case 2:
                let n = UInt32(src[i]) << 16 | UInt32(src[i + 1]) << 8
                out.append(contentsOf: [a[Int(n >> 18 & 63)], a[Int(n >> 12 & 63)], a[Int(n >> 6 & 63)]])
            default: break
            }
        }
    }
}
