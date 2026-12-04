/// The checksums DJI's two BLE protocols use. All are bit-reflected CRCs with the register seeded
/// directly and no final XOR, written here from their parameters.
public enum CRC {
    /// DJI's camera protocol (0xAA frames), CRC-16 over the header: ARC polynomial, seed 0x3AA3.
    /// Checked against a frame in DJI's Osmo-GPS-Controller-Demo (see OsmoFrameTests).
    public static func osmo16(_ data: [UInt8]) -> UInt16 { reflected16(data, poly: 0xA001, seed: 0x3AA3) }

    /// DJI's camera protocol, CRC-32 over the whole frame: IEEE polynomial, seed 0x3AA3.
    public static func osmo32(_ data: [UInt8]) -> UInt32 { reflected32(data, poly: 0xEDB8_8320, seed: 0x3AA3) }

    /// DUML (0x55 frames) header CRC-8: polynomial 0x31 reflected, Moblin's init 0xEE reflected (0x77).
    public static func duml8(_ data: [UInt8]) -> UInt8 { reflected8(data, poly: 0x8C, seed: 0x77) }

    /// DUML frame CRC-16: polynomial 0x1021 reflected, Moblin's init 0x496C reflected (0x3692).
    public static func duml16(_ data: [UInt8]) -> UInt16 { reflected16(data, poly: 0x8408, seed: 0x3692) }

    static func reflected8(_ data: [UInt8], poly: UInt8, seed: UInt8) -> UInt8 {
        var crc = seed
        for byte in data {
            crc ^= byte
            for _ in 0..<8 { crc = crc & 1 != 0 ? (crc >> 1) ^ poly : crc >> 1 }
        }
        return crc
    }

    static func reflected16(_ data: [UInt8], poly: UInt16, seed: UInt16) -> UInt16 {
        var crc = seed
        for byte in data {
            crc ^= UInt16(byte)
            for _ in 0..<8 { crc = crc & 1 != 0 ? (crc >> 1) ^ poly : crc >> 1 }
        }
        return crc
    }

    static func reflected32(_ data: [UInt8], poly: UInt32, seed: UInt32) -> UInt32 {
        var crc = seed
        for byte in data {
            crc ^= UInt32(byte)
            for _ in 0..<8 { crc = crc & 1 != 0 ? (crc >> 1) ^ poly : crc >> 1 }
        }
        return crc
    }
}
