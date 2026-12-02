import Foundation

/// DUML — the command layer DJI devices speak over every transport (UDP, BLE, USB).
///
///     0      0x55 start of frame
///     1-2    length (10 bits) | version (6 bits)
///     3      CRC8 of bytes 0-2
///     4      sender   (id << 5 | type)
///     5      receiver (id << 5 | type)
///     6-7    sequence
///     8      command type (bits 7:5) | encryption (bits 2:0)
///     9      command set
///     10     command id
///     11...  payload
///     last 2 CRC16
public enum DUML {
    public enum Device {
        public static let camera: UInt8 = 1
        public static let app: UInt8 = 2
        public static let gimbal: UInt8 = 4
        public static let dm368: UInt8 = 8
        public static let esc: UInt8 = 13
    }

    public enum CmdSet {
        public static let general: UInt8 = 0
        public static let camera: UInt8 = 2
        public static let gimbal: UInt8 = 4
        public static let esc: UInt8 = 13
    }

    public enum CmdType {
        public static let request: UInt8 = 0
        public static let ack: UInt8 = 1
        public static let push: UInt8 = 2
        public static let write: UInt8 = 4
    }

    public struct Packet {
        public var senderType: UInt8 = Device.app
        public var senderID: UInt8 = 0
        public var receiverType: UInt8
        public var receiverID: UInt8 = 0
        public var seq: UInt16 = 0
        public var cmdType: UInt8 = CmdType.request
        public var encrypt: UInt8 = 0
        public var cmdSet: UInt8
        public var cmdID: UInt8
        public var payload: [UInt8] = []

        public init(
            senderType: UInt8 = Device.app, senderID: UInt8 = 0,
            receiverType: UInt8, receiverID: UInt8 = 0,
            seq: UInt16 = 0, cmdType: UInt8 = CmdType.request,
            cmdSet: UInt8, cmdID: UInt8, payload: [UInt8] = []
        ) {
            self.senderType = senderType; self.senderID = senderID
            self.receiverType = receiverType; self.receiverID = receiverID
            self.seq = seq; self.cmdType = cmdType
            self.cmdSet = cmdSet; self.cmdID = cmdID; self.payload = payload
        }
    }

    // MARK: Checksums (reflected CRC-8/MAXIM and CRC-16/KERMIT tables, DJI seeds)

    static let crc8Table: [UInt8] = (0..<256).map { i in
        var c = UInt8(i)
        for _ in 0..<8 { c = (c & 1) != 0 ? (c >> 1) ^ 0x8C : c >> 1 }
        return c
    }

    static let crc16Table: [UInt16] = (0..<256).map { i in
        var c = UInt16(i)
        for _ in 0..<8 { c = (c & 1) != 0 ? (c >> 1) ^ 0x8408 : c >> 1 }
        return c
    }

    public static func crc8(_ bytes: ArraySlice<UInt8>) -> UInt8 {
        var crc: UInt8 = 0x77
        for b in bytes { crc = crc8Table[Int(crc ^ b)] }
        return crc
    }

    public static func crc16(_ bytes: ArraySlice<UInt8>) -> UInt16 {
        var crc: UInt16 = 0x3692
        for b in bytes { crc = (crc >> 8) ^ crc16Table[Int((crc ^ UInt16(b)) & 0xFF)] }
        return crc
    }

    // MARK: Build / parse

    public static func build(_ p: Packet, version: UInt8 = 1) -> [UInt8] {
        let length = 11 + p.payload.count + 2
        let lenVer = UInt16(length & 0x03FF) | (UInt16(version & 0x3F) << 10)
        var b: [UInt8] = [0x55, UInt8(lenVer & 0xFF), UInt8(lenVer >> 8)]
        b.append(crc8(b[...]))
        b.append((p.senderID << 5) | (p.senderType & 0x1F))
        b.append((p.receiverID << 5) | (p.receiverType & 0x1F))
        b.append(UInt8(p.seq & 0xFF)); b.append(UInt8(p.seq >> 8))
        b.append(((p.cmdType & 0x07) << 5) | (p.encrypt & 0x07))
        b.append(p.cmdSet)
        b.append(p.cmdID)
        b.append(contentsOf: p.payload)
        let crc = crc16(b[...])
        b.append(UInt8(crc & 0xFF)); b.append(UInt8(crc >> 8))
        return b
    }

    /// Finds every valid DUML packet in `data`, skipping any framing bytes around them.
    public static func parse(_ data: ArraySlice<UInt8>) -> [Packet] {
        var packets: [Packet] = []
        var i = data.startIndex
        let end = data.endIndex
        while i + 13 <= end {
            guard data[i] == 0x55 else { i += 1; continue }
            let lenVer = UInt16(data[i + 1]) | (UInt16(data[i + 2]) << 8)
            let length = Int(lenVer & 0x3FF)
            guard length >= 13, i + length <= end,
                  crc8(data[i..<i + 3]) == data[i + 3]
            else { i += 1; continue }
            let crc = UInt16(data[i + length - 2]) | (UInt16(data[i + length - 1]) << 8)
            guard crc16(data[i..<i + length - 2]) == crc else { i += 1; continue }

            var p = Packet(receiverType: data[i + 5] & 0x1F, cmdSet: data[i + 9], cmdID: data[i + 10])
            p.senderType = data[i + 4] & 0x1F
            p.senderID = data[i + 4] >> 5
            p.receiverID = data[i + 5] >> 5
            p.seq = UInt16(data[i + 6]) | (UInt16(data[i + 7]) << 8)
            p.cmdType = data[i + 8] >> 5
            p.encrypt = data[i + 8] & 0x07
            p.payload = Array(data[i + 11..<i + length - 2])
            packets.append(p)
            i += length
        }
        return packets
    }
}

// MARK: - Little-endian helpers

extension Array where Element == UInt8 {
    mutating func appendLE(_ v: UInt16) {
        append(UInt8(v & 0xFF)); append(UInt8(v >> 8))
    }

    func u16(_ offset: Int) -> UInt16 {
        UInt16(self[offset]) | (UInt16(self[offset + 1]) << 8)
    }

    func i16(_ offset: Int) -> Int16 { Int16(bitPattern: u16(offset)) }
}

/// The 8-byte frame DJI wraps around everything on UDP port 9004.
///
///     0-1  bit 15 set | packet length
///     2-3  session id
///     4-5  sequence
///     6    type
///     7    XOR of bytes 0-6
enum DJIFrame {
    static let handshake: UInt8 = 0x00
    static let telemetry: UInt8 = 0x01
    static let video: UInt8 = 0x02
    static let ackedTelemetry: UInt8 = 0x03
    static let ack: UInt8 = 0x04
    static let command: UInt8 = 0x05

    static func build(type: UInt8, session: UInt16, seq: UInt16, body: [UInt8]) -> [UInt8] {
        let length = UInt16(8 + body.count) | 0x8000
        var b: [UInt8] = []
        b.reserveCapacity(8 + body.count)
        b.appendLE(length); b.appendLE(session); b.appendLE(seq)
        b.append(type)
        b.append(b.reduce(0, ^))
        b.append(contentsOf: body)
        return b
    }

    /// True when `new` is ahead of `old` on a wrapping 16-bit counter.
    static func isAhead(_ new: UInt16, of old: UInt16) -> Bool {
        let diff = new &- old
        return diff > 0 && diff < 0x8000
    }
}
