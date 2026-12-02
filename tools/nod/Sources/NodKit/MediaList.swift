import Foundation

/// A file on the camera, as its media list reports it.
///
/// The list arrives over the control link (`0x00/0x26` asks, `0x00/0x27` answers in
/// chunks); the file itself comes from the camera's web server:
/// `http://<camera>/v2?storage=<0|1>&path=<path>.<ext>`, no authentication, ranges
/// supported. Layout documented by the Osmosis project and confirmed on a Pocket 4,
/// which lists and serves files without leaving shooting mode.
public struct MediaFile: Equatable {
    /// e.g. `DJI_20261110142535_0061_D.MP4`
    public let name: String
    /// e.g. `DCIM/DJI_001/DJI_20261110142535_0061_D` — no extension.
    public let path: String
    /// The camera's handle for the file (what a delete names), and its size in bytes —
    /// present only when the record's fixed fields were found exactly where expected.
    public var handle: UInt32?
    public var size: UInt32?

    /// The four-digit shot number in a standard DJI name (`…_0061_D`), if it has one.
    public var number: Int? {
        let parts = ((name as NSString).deletingPathExtension).split(separator: "_")
        return parts.dropLast().last.flatMap { $0.count == 4 ? Int($0) : nil }
    }

    public var isVideo: Bool { ["MP4", "MOV"].contains((name as NSString).pathExtension.uppercased()) }

    /// Where to fetch it. `storage` is 1 for a Pocket 4's built-in memory, 0 for its card.
    public func url(host: String, storage: Int) -> URL? {
        var parts = URLComponents()
        parts.scheme = "http"
        parts.host = host
        parts.path = "/v2"
        parts.queryItems = [URLQueryItem(name: "storage", value: String(storage)),
                            URLQueryItem(name: "path", value: path + "." + (name as NSString).pathExtension)]
        return parts.url
    }

    /// The request for the newest page of the list. `internalStorage` picks built-in memory over the card.
    public static func listRequest(internalStorage: Bool) -> [UInt8] {
        [0x4A, 0x00, 0x2A, 0x10, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00,
         0x01, 0x00, 0x00, internalStorage ? 0x40 : 0x00,   // cursor: newest
         0x2D, 0x00,                                         // 45 to a page
         0x0D, 0x01, 0x00]                                   // the full list
            + [UInt8](repeating: 0xFF, count: 8)
            + [0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00]
    }

    /// Pulls the files out of a reassembled list.
    ///
    /// Names and paths are plain ASCII inside tagged fields. Each record also carries one
    /// `19 06` tag, with the file's size 14 bytes and its handle 10 bytes before it (per the
    /// Osmosis notes; confirmed on a Pocket 4, where the tag leads the record and the path
    /// follows some 200 bytes later). A record's tag is taken to be the only `19 06` between
    /// the previous record's path and its own; if there isn't exactly one, no handle is read.
    public static func parse(_ bytes: [UInt8]) -> [MediaFile] {
        // Media-path fields: 1A, a length, 00 00 00 01, then "DCIM/…".
        var records: [(path: String, handle: UInt32?, size: UInt32?)] = []
        let marker = Array("DCIM/".utf8)
        var previousEnd = 0
        var i = 0
        while i + 6 + marker.count <= bytes.count {
            defer { i += 1 }
            guard bytes[i] == 0x1A, bytes[i + 2] == 0, bytes[i + 3] == 0, bytes[i + 4] == 0, bytes[i + 5] == 1,
                  Array(bytes[(i + 6)..<(i + 6 + marker.count)]) == marker else { continue }
            var end = i + 6
            while end < bytes.count, (0x2D...0x7A).contains(bytes[end]) { end += 1 }
            guard let path = String(bytes: bytes[(i + 6)..<end], encoding: .ascii) else { continue }

            let tags = (max(previousEnd, 14)..<(i - 1)).filter { bytes[$0] == 0x19 && bytes[$0 + 1] == 0x06 }
            var handle: UInt32?, size: UInt32?
            if tags.count == 1, let tag = tags.first {
                func u32(_ at: Int) -> UInt32 { (0..<4).reduce(0) { $0 | UInt32(bytes[at + $1]) << (8 * UInt32($1)) } }
                handle = u32(tag - 10)
                size = u32(tag - 14)
            }
            records.append((path, handle, size))
            previousEnd = end
        }

        // File names: ASCII runs with an extension, matched to a path by their base name.
        var runs: [String] = []
        var current: [UInt8] = []
        for byte in bytes + [0] {
            if (0x2D...0x7A).contains(byte) && byte != 0x3C && byte != 0x3E {
                current.append(byte)
            } else {
                if current.count >= 8, let text = String(bytes: current, encoding: .ascii) { runs.append(text) }
                current.removeAll(keepingCapacity: true)
            }
        }
        var files: [MediaFile] = []
        for run in runs where !run.contains("/") {
            let ext = (run as NSString).pathExtension
            guard (3...4).contains(ext.count) else { continue }
            // A length byte ahead of the name can itself be a printable character: match by path.
            guard let record = records.first(where: { run.hasSuffix(($0.path as NSString).lastPathComponent + "." + ext) }) else { continue }
            let file = MediaFile(name: (record.path as NSString).lastPathComponent + "." + ext, path: record.path,
                                 handle: record.handle, size: record.size)
            if !files.contains(where: { $0.name == file.name }) { files.append(file) }
        }
        return files
    }

    /// The payload that deletes one file by handle (`0x00/0x28`). The camera answers `00 00`
    /// when it has deleted it, `00 D6` if it knows no such handle. Irreversible.
    public static func deleteRequest(handle: UInt32) -> [UInt8] {
        func le(_ v: UInt32) -> [UInt8] { (0..<4).map { UInt8((v >> (8 * UInt32($0))) & 0xFF) } }
        return [0x01] + le(handle) + le(1) + [0x00] + le(1) + [0x01, 0x01, 0x00, 0x00]
    }

    /// Whether `file`'s handle can be trusted enough to delete by. Handles on one store run
    /// in step with the shot numbers, so a handle that was read from the wrong bytes shows up
    /// as the odd one out. Requires: a handle nobody else has, and at least two other files
    /// whose (handle, number) pairs lie on the same line as this one's.
    public static func handleIsTrustworthy(_ file: MediaFile, among files: [MediaFile]) -> Bool {
        guard let handle = file.handle, let number = file.number else { return false }
        let others = files.filter { $0.name != file.name }
        guard !others.contains(where: { $0.handle == handle }) else { return false }
        var steps: [Int64: Int] = [:]
        for other in others {
            guard let h = other.handle, let n = other.number, n != number else { continue }
            let dh = Int64(handle) - Int64(h), dn = Int64(number - n)
            guard dh % dn == 0 else { continue }
            steps[dh / dn, default: 0] += 1
        }
        return (steps.values.max() ?? 0) >= 2
    }
}
