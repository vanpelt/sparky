import Foundation

/// Little-endian packing and reading. Every protocol in this kit is little-endian.
public enum Bytes {
    public static func u16(_ value: UInt16) -> [UInt8] { [UInt8(value & 0xFF), UInt8(value >> 8)] }
    public static func u24(_ value: UInt32) -> [UInt8] { (0..<3).map { UInt8((value >> (8 * UInt32($0))) & 0xFF) } }
    public static func u32(_ value: UInt32) -> [UInt8] { (0..<4).map { UInt8((value >> (8 * UInt32($0))) & 0xFF) } }
    public static func u64(_ value: UInt64) -> [UInt8] { (0..<8).map { UInt8((value >> (8 * UInt64($0))) & 0xFF) } }

    public static func u16(_ data: [UInt8], _ at: Int) -> UInt16 { UInt16(data[at]) | UInt16(data[at + 1]) << 8 }
    public static func u24(_ data: [UInt8], _ at: Int) -> UInt32 { UInt32(u16(data, at)) | UInt32(data[at + 2]) << 16 }
    public static func u32(_ data: [UInt8], _ at: Int) -> UInt32 { UInt32(u16(data, at)) | UInt32(u16(data, at + 2)) << 16 }

    public static func hex(_ data: [UInt8]) -> String {
        data.map { String(format: "%02x", $0) }.joined(separator: " ")
    }
}
