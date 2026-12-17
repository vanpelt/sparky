// From tools/nod (NodKit/AnnexB.swift), unchanged but for names: the Pocket 4's Wi-Fi video.

import Foundation

/// Splits an H.264 or HEVC Annex B byte stream — delivered in arbitrary fragments —
/// into NAL units.
public struct AnnexBParser {
    private var buffer: [UInt8] = []
    private var nalStart: Int?   // index just past the current NAL's start code
    private var scan = 0

    public init() {}

    public mutating func reset() {
        buffer.removeAll(keepingCapacity: true)
        nalStart = nil
        scan = 0
    }

    public mutating func push(_ bytes: [UInt8], emit: (ArraySlice<UInt8>) -> Void) {
        buffer.append(contentsOf: bytes)
        let count = buffer.count
        var i = scan
        while i + 2 < count {
            // Look at the third byte first: anything above 1 can't end a start code.
            let third = buffer[i + 2]
            if third > 1 { i += 3; continue }
            if third == 1, buffer[i] == 0, buffer[i + 1] == 0 {
                if let start = nalStart {
                    var end = i
                    while end > start, buffer[end - 1] == 0 { end -= 1 }  // 4-byte start codes
                    if end > start { emit(buffer[start..<end]) }
                }
                nalStart = i + 3
                i += 3
            } else {
                i += 1
            }
        }
        scan = max(0, min(i, count))

        // Drop everything before the NAL still being collected.
        let keepFrom = nalStart ?? max(0, count - 2)
        if keepFrom > 0 {
            buffer.removeFirst(keepFrom)
            scan = max(0, scan - keepFrom)
            if nalStart != nil { nalStart = 0 }
        }
        if buffer.count > 8 * 1024 * 1024 { reset() }  // not H.264; don't grow forever
    }
}
