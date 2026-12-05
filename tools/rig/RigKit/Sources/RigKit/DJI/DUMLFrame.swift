/// DJI's older DUML framing (0x55 …), which Mimo uses with the Pocket 3 and Pocket 4 and which
/// Moblin (MIT, eerimoq/Moblin, DjiMessage.swift) speaks to pair and to start livestreams.
/// Here to decode Bluetooth captures of Mimo (Spike S5), and as the fallback if the Pocket 4
/// ignores `OsmoFrame`s.
///
/// ```
/// 55 | length (10 bits) + version 1 (LE16) | CRC-8 of the first 3 bytes | target (LE16) | id (LE16) | type (LE24) | payload… | CRC-16 (LE)
/// ```
/// Over Bluetooth frames stay under 256 bytes, so the second length byte is just the version (04);
/// over Wi-Fi telemetry can be longer.
/// `type` packs flags, cmd set and cmd id: 0x450740 is flags 0x40 (request), set 0x07, id 0x45.
public struct DUMLFrame: Equatable {
    public static let startOfFrame: UInt8 = 0x55
    public static let version: UInt8 = 0x04

    public var target: UInt16
    public var id: UInt16
    public var type: UInt32
    public var payload: [UInt8]

    public init(target: UInt16, id: UInt16, type: UInt32, payload: [UInt8]) {
        self.target = target
        self.id = id
        self.type = type
        self.payload = payload
    }

    public var flags: UInt8 { UInt8(type & 0xFF) }
    public var cmdSet: UInt8 { UInt8((type >> 8) & 0xFF) }
    public var cmdID: UInt8 { UInt8((type >> 16) & 0xFF) }

    public func encode() -> [UInt8] {
        let length = 13 + payload.count
        var bytes: [UInt8] = [Self.startOfFrame, UInt8(length & 0xFF), Self.version | UInt8((length >> 8) & 0x03)]
        bytes.append(CRC.duml8(bytes))
        bytes += Bytes.u16(target)
        bytes += Bytes.u16(id)
        bytes += Bytes.u24(type)
        bytes += payload
        bytes += Bytes.u16(CRC.duml16(bytes))
        return bytes
    }

    public enum DecodeError: Error, Equatable { case tooShort, badStart, badLength, badHeaderCRC, badFrameCRC }

    public init(decoding bytes: [UInt8]) throws {
        guard bytes.count >= 13 else { throw DecodeError.tooShort }
        guard bytes[0] == Self.startOfFrame else { throw DecodeError.badStart }
        guard Self.length(bytes[1], bytes[2]) == bytes.count else { throw DecodeError.badLength }
        guard bytes[3] == CRC.duml8(Array(bytes[0..<3])) else { throw DecodeError.badHeaderCRC }
        guard Bytes.u16(bytes, bytes.count - 2) == CRC.duml16(Array(bytes[0..<(bytes.count - 2)])) else {
            throw DecodeError.badFrameCRC
        }
        target = Bytes.u16(bytes, 4)
        id = Bytes.u16(bytes, 6)
        type = Bytes.u24(bytes, 8)
        payload = Array(bytes[11..<(bytes.count - 2)])
    }

    /// The frame length from the two bytes after 0x55 (10 bits; the top 6 are the version).
    public static func length(_ low: UInt8, _ high: UInt8) -> Int {
        Int(low) | Int(high & 0x03) << 8
    }
}
