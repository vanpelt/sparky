/// Sony's Bluetooth remote protocol, the one the RMT-P1BT grip remote uses. Byte codes from
/// coral/freemote (Apache-2.0) and gkoh/furble (MIT), which credit Greg Leeds' reverse engineering.
///
/// The camera must be bonded first: *Bluetooth Rmt Ctrl* on, then *Pairing* in its Bluetooth menu.
/// Writes go to FF01, the camera's replies and state changes come back on FF02.
public enum SonyRemote {
    public static let service = "8000FF00-FF00-FFFF-FFFF-FFFFFFFFFFFF"
    public static let commandCharacteristic = "FF01"
    public static let notifyCharacteristic = "FF02"

    /// A button. Each press is a "down" write then an "up" write.
    public enum Button: CaseIterable {
        case record, shutterHalf, shutterFull, afOn, c1

        var down: [UInt8] {
            switch self {
            case .record: return [0x01, 0x0F]
            case .shutterHalf: return [0x01, 0x07]
            case .shutterFull: return [0x01, 0x09]
            case .afOn: return [0x01, 0x15]
            case .c1: return [0x01, 0x21]
            }
        }

        var up: [UInt8] {
            switch self {
            case .record: return [0x01, 0x0E]
            case .shutterHalf: return [0x01, 0x06]
            case .shutterFull: return [0x01, 0x08]
            case .afOn: return [0x01, 0x14]
            case .c1: return [0x01, 0x20]
            }
        }
    }

    public static func press(_ button: Button) -> [UInt8] { button.down }
    public static func release(_ button: Button) -> [UInt8] { button.up }

    /// Record is a toggle on the camera: one press starts, the next stops.
    public static let recordToggle: [[UInt8]] = [Button.record.down, Button.record.up]

    /// The power zoom. `speed` is 0x10 (slowest) to 0x8F (fastest).
    public static let zoomSpeeds: ClosedRange<UInt8> = 0x10...0x8F

    public static func zoomTele(speed: UInt8) -> [UInt8] { [0x02, 0x45, clamp(speed, zoomSpeeds)] }
    public static func zoomWide(speed: UInt8) -> [UInt8] { [0x02, 0x47, clamp(speed, zoomSpeeds)] }
    public static let zoomTeleStop: [UInt8] = [0x02, 0x44, 0x00]
    public static let zoomWideStop: [UInt8] = [0x02, 0x46, 0x00]

    /// Manual focus nudges. `step` is 0x00 to 0x7F.
    public static func focusNear(step: UInt8) -> [UInt8] { [0x02, 0x6B, min(step, 0x7F)] }
    public static func focusFar(step: UInt8) -> [UInt8] { [0x02, 0x6D, min(step, 0x7F)] }
    public static let focusNearStop: [UInt8] = [0x02, 0x6A, 0x00]
    public static let focusFarStop: [UInt8] = [0x02, 0x6C, 0x00]

    private static func clamp(_ value: UInt8, _ range: ClosedRange<UInt8>) -> UInt8 {
        min(max(value, range.lowerBound), range.upperBound)
    }

    /// What the camera reports on FF02.
    public enum Event: Equatable {
        case focus(acquired: Bool)
        case shutter(active: Bool)
        case recording(Bool)
        case other([UInt8])

        public init(_ bytes: [UInt8]) {
            guard bytes.count >= 3, bytes[0] == 0x02 else {
                self = .other(bytes)
                return
            }
            let on = bytes[2] == 0x20
            switch bytes[1] {
            case 0x3F: self = .focus(acquired: on)
            case 0xA0: self = .shutter(active: on)
            case 0xD5: self = .recording(on)
            default: self = .other(bytes)
            }
        }
    }
}

/// A Sony camera's BLE advertisement: manufacturer data that starts with Sony's company ID
/// (0x012D) and device type 0x0003 (camera). After a 0x22 tag come flags saying whether it is
/// open for pairing and whether the remote is switched on, as furble reads them.
public struct SonyAdvertisement: Equatable {
    public let pairingOpen: Bool
    public let remoteEnabled: Bool

    public init?(manufacturerData data: [UInt8]) {
        guard data.count >= 4, Bytes.u16(data, 0) == 0x012D, Bytes.u16(data, 2) == 0x0003 else { return nil }
        // Tags start after company (2), type (2) and protocol version (2). Each is a tag byte then its value.
        var flags: UInt8?
        var i = 6
        while i + 1 < data.count {
            if data[i] == 0x22 {
                flags = data[i + 1]
                break
            }
            i += 1
        }
        pairingOpen = flags.map { $0 & 0xC0 == 0xC0 } ?? false
        remoteEnabled = flags.map { $0 & 0x02 != 0 } ?? false
    }
}
