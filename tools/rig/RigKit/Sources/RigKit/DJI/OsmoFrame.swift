/// One frame of DJI's camera protocol: the "DJI R SDK" framing that DJI's Osmo GPS remote speaks
/// to the Osmo Action 4/5 Pro/6 and Osmo 360. Whether the Pocket 4 accepts it is Spike S1.
///
/// ```
/// AA | ver<<10 | length (LE16) | cmd type | enc | 3 reserved | seq (LE16) | CRC-16 (LE)
///    | cmd set | cmd id | payload… | CRC-32 (LE)
/// ```
/// The CRC-16 covers the 10 bytes before it; the CRC-32 covers everything before it.
public struct OsmoFrame: Equatable {
    public static let startOfFrame: UInt8 = 0xAA
    /// 12 header bytes, cmd set and id, and the CRC-32.
    public static let overhead = 18

    /// Bits 0–4: whether a reply is wanted (see `Osmo.Reply`). Bit 5: this frame is a response.
    public var cmdType: UInt8
    public var seq: UInt16
    public var cmdSet: UInt8
    public var cmdID: UInt8
    public var payload: [UInt8]

    public init(cmdType: UInt8, seq: UInt16, cmdSet: UInt8, cmdID: UInt8, payload: [UInt8]) {
        self.cmdType = cmdType
        self.seq = seq
        self.cmdSet = cmdSet
        self.cmdID = cmdID
        self.payload = payload
    }

    public var isResponse: Bool { cmdType & 0x20 != 0 }
    public var command: UInt16 { UInt16(cmdSet) << 8 | UInt16(cmdID) }

    public func encode() -> [UInt8] {
        let length = Self.overhead + payload.count
        var bytes: [UInt8] = [Self.startOfFrame, UInt8(length & 0xFF), UInt8((length >> 8) & 0x03), cmdType, 0, 0, 0, 0]
        bytes += Bytes.u16(seq)
        bytes += Bytes.u16(CRC.osmo16(bytes))
        bytes += [cmdSet, cmdID]
        bytes += payload
        bytes += Bytes.u32(CRC.osmo32(bytes))
        return bytes
    }

    public enum DecodeError: Error, Equatable {
        case tooShort, badStart, badLength(expected: Int, got: Int), badHeaderCRC, badFrameCRC, encrypted
    }

    public init(decoding bytes: [UInt8]) throws {
        guard bytes.count >= Self.overhead else { throw DecodeError.tooShort }
        guard bytes[0] == Self.startOfFrame else { throw DecodeError.badStart }
        let length = Int(Bytes.u16(bytes, 1) & 0x03FF)
        guard length == bytes.count else { throw DecodeError.badLength(expected: length, got: bytes.count) }
        guard Bytes.u16(bytes, 10) == CRC.osmo16(Array(bytes[0..<10])) else { throw DecodeError.badHeaderCRC }
        guard Bytes.u32(bytes, length - 4) == CRC.osmo32(Array(bytes[0..<(length - 4)])) else { throw DecodeError.badFrameCRC }
        guard bytes[4] >> 5 == 0 else { throw DecodeError.encrypted }
        cmdType = bytes[3]
        seq = Bytes.u16(bytes, 8)
        cmdSet = bytes[12]
        cmdID = bytes[13]
        payload = Array(bytes[14..<(length - 4)])
    }
}

/// Turns BLE notifications into frames. A frame can arrive split over several notifications, or
/// several frames in one, so bytes are buffered until a whole frame with good CRCs is there.
public struct OsmoFrameAssembler {
    private var buffer: [UInt8] = []

    public init() {}

    public mutating func feed(_ bytes: [UInt8]) -> [OsmoFrame] {
        buffer += bytes
        var frames: [OsmoFrame] = []
        while true {
            guard let start = buffer.firstIndex(of: OsmoFrame.startOfFrame) else {
                buffer.removeAll()
                break
            }
            if start > 0 { buffer.removeFirst(start) }
            guard buffer.count >= 3 else { break }
            let length = Int(Bytes.u16(buffer, 1) & 0x03FF)
            guard length >= OsmoFrame.overhead else {
                buffer.removeFirst() // a stray 0xAA, not a frame
                continue
            }
            // Check the header before waiting for the rest, so a stray 0xAA with a big "length"
            // can't stall the stream.
            guard buffer.count >= 12 else { break }
            guard Bytes.u16(buffer, 10) == CRC.osmo16(Array(buffer[0..<10])) else {
                buffer.removeFirst()
                continue
            }
            guard buffer.count >= length else { break }
            if let frame = try? OsmoFrame(decoding: Array(buffer[0..<length])) {
                frames.append(frame)
                buffer.removeFirst(length)
            } else {
                buffer.removeFirst()
            }
        }
        return frames
    }
}
