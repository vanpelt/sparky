import Foundation

// Sony's PTP/IP control (the "Camera Remote Command" protocol), ported from RemoteCam's iPhone app:
// RemingtonWilcox/RemoteCam, app/CamRemote.iOS/Sources/Camera.swift, MIT, © 2026 Remington Wilcox.
// The links themselves (SSH port forwarding to the camera's port 15740, or USB through
// ImageCaptureCore) stay in the app; this is the part that only needs bytes in and out, so it can
// be tested without a camera.

/// How PTP transactions reach the camera: PTP/IP over the network (`PTPIPTransport`), or USB.
/// The Sony commands on top are the same either way.
public protocol PTPTransport: AnyObject {
    /// Readies the link and a PTP session. Returns the camera's model code (`ILCE-7M5`), or "".
    func connect(clientName: String) throws -> String
    /// One transaction: `code` with `params`, and a data phase out when `dataOut` is given.
    /// Returns the response code and whatever data came in.
    func transact(_ code: UInt16, _ params: [UInt32], dataOut: [UInt8]?) throws -> (UInt16, [UInt8])
    /// Handles the events that have arrived. Returns how many there were.
    @discardableResult func pumpEvents() throws -> Int
    /// Ends the PTP session.
    func disconnect() throws
}

/// The camera's two PTP/IP streams: channel 0 carries commands, channel 1 carries events.
public protocol PTPIPChannels: AnyObject {
    /// Exactly `count` bytes, or throw.
    func read(_ channel: Int, count: Int, timeoutMs: Int) throws -> [UInt8]
    /// Whatever has arrived, possibly nothing. Throws once the channel is closed.
    func readAvailable(_ channel: Int) throws -> [UInt8]
    func write(_ channel: Int, _ bytes: [UInt8]) throws
}

public struct PTPError: Error, CustomStringConvertible, Equatable {
    public let description: String
    public init(_ description: String) { self.description = description }
    public static let busy = PTPError("camera busy with another remote")
}

public struct SonyProperty: Equatable {
    public let code: UInt16
    public let kind: UInt16
    public let value: Int64
    public let choices: [Int64]

    public init(code: UInt16, kind: UInt16 = 4, value: Int64, choices: [Int64] = []) {
        self.code = code
        self.kind = kind
        self.value = value
        self.choices = choices
    }
}

/// Property codes. The first group is RemoteCam's; the a7 V may add or renumber some (Spike S3).
public enum SonyCode {
    public static let shutter: UInt16 = 0xD20D
    public static let aperture: UInt16 = 0x5007
    public static let iso: UInt16 = 0xD21E
    public static let whiteBalance: UInt16 = 0x5005
    public static let colorTemp: UInt16 = 0xD20F
    public static let focusMode: UInt16 = 0x500A
    public static let movieFormat: UInt16 = 0xD241
    public static let recordSetting: UInt16 = 0xD242
    public static let frameRate: UInt16 = 0xD286
    public static let mode: UInt16 = 0x500E
    public static let priority: UInt16 = 0xD25A
    public static let recording: UInt16 = 0xD21D
    public static let batteryPercent: UInt16 = 0xD218
    public static let batteryLevel: UInt16 = 0xD20E
    public static let cardTime: UInt16 = 0xD24A
    public static let movieButton: UInt16 = 0xD2C8
    /// The shutter button half pressed: autofocus in photo modes.
    public static let halfPress: UInt16 = 0xD2C1
    public static let nearFar: UInt16 = 0xD2D1
    public static let exposure: UInt16 = 0x5010
    public static let focusArea: UInt16 = 0xD22C
    /// What autofocus is doing; RemoteCam reads 5 as still hunting.
    public static let focusState: UInt16 = 0xD213
    /// A button: touch autofocus at the point sent with it (`SonyTouch.point`).
    public static let touch: UInt16 = 0xD2E4
    /// A button: drop the touch point.
    public static let touchCancel: UInt16 = 0xD2E5

    public static let names: [UInt16: String] = [
        shutter: "Shutter", aperture: "Aperture", iso: "ISO", whiteBalance: "White balance", colorTemp: "Colour temp",
        focusMode: "Focus mode", movieFormat: "File format", recordSetting: "Record setting", frameRate: "Frame rate",
        mode: "Exposure mode", recording: "Recording", batteryPercent: "Battery", cardTime: "Card time left",
        exposure: "Exposure compensation", focusArea: "Focus area",
    ]
}

/// Value names, from RemoteCam's Format.swift. Over PTP/IP some differ from Sony's SDK tables.
public enum SonyValues {
    public static let frameRate: [Int64: String] = [1: "120p", 2: "100p", 3: "60p", 4: "50p", 5: "30p", 6: "25p", 7: "24p"]
    /// Nominal frames per second, to compare with other cameras. "60p" is 59.94 and so on.
    public static let framesPerSecond: [Int64: Int] = [1: 120, 2: 100, 3: 60, 4: 50, 5: 30, 6: 25, 7: 24]
    public static let movieFormat: [Int64: String] = [0xB: "XAVC HS 4K", 0x8: "XAVC S 4K", 0x9: "XAVC S HD",
                                                      0xE: "XAVC S-I 4K", 0xF: "XAVC S-I HD"]
    public static let whiteBalance: [Int64: String] = [
        0x0002: "Auto", 0x0004: "Daylight", 0x0005: "Fluorescent", 0x0006: "Incandescent", 0x0007: "Flash",
        0x8010: "Cloudy", 0x8011: "Shade", 0x8012: "Colour temp", 0x8020: "Custom 1", 0x8021: "Custom 2", 0x8022: "Custom 3",
    ]
    public static let recordSetting: [Int64: String] = Dictionary(uniqueKeysWithValues: [
        "600M 4:2:2 10-bit", "500M 4:2:2 10-bit", "400M 4:2:0 10-bit", "300M 4:2:2 10-bit", "280M 4:2:2 10-bit",
        "250M 4:2:2 10-bit", "240M 4:2:2 10-bit", "222M 4:2:2 10-bit", "200M 4:2:2 10-bit", "200M 4:2:0 10-bit",
        "200M 4:2:0 8-bit", "185M 4:2:2 10-bit", "150M 4:2:0 10-bit", "150M 4:2:0 8-bit", "140M 4:2:2 10-bit",
        "111M 4:2:2 10-bit", "100M 4:2:2 10-bit", "100M 4:2:0 10-bit", "100M 4:2:0 8-bit", "93M 4:2:2 10-bit",
        "89M 4:2:2 10-bit", "75M 4:2:0 10-bit", "60M 4:2:0 8-bit", "50M 4:2:2 10-bit", "50M 4:2:0 10-bit",
        "50M 4:2:0 8-bit", "45M 4:2:0 10-bit", "30M 4:2:0 10-bit", "25M 4:2:0 8-bit", "16M 4:2:0 8-bit",
    ].enumerated().map { (Int64(0x26 + $0.offset), $0.element) })

    public static func describe(_ code: UInt16, _ value: Int64) -> String {
        switch code {
        case SonyCode.frameRate: return frameRate[value] ?? hex(value)
        case SonyCode.movieFormat: return movieFormat[value] ?? hex(value)
        case SonyCode.whiteBalance: return whiteBalance[value] ?? hex(value)
        case SonyCode.recordSetting: return recordSetting[value] ?? hex(value)
        case SonyCode.colorTemp: return "\(value)K"
        case SonyCode.recording: return value != 0 ? "Yes" : "No"
        case SonyCode.batteryPercent: return (0...100).contains(value) ? "\(value)%" : "--"
        case SonyCode.iso: return value & 0xFF_FFFF == 0xFF_FFFF ? "Auto" : "\(value & 0xFF_FFFF)"
        case SonyCode.shutter: return shutter(value)
        case SonyCode.aperture: return fNumber(value)
        case SonyCode.exposure: return value == 0 ? "±0" : String(format: "%+.1f", Double(value) / 1000)
        case SonyCode.focusMode: return focusMode[value] ?? hex(value)
        case SonyCode.focusArea: return focusArea[value] ?? hex(value)
        case SonyCode.cardTime: return duration(value)
        default: return hex(value)
        }
    }

    static func hex(_ value: Int64) -> String { String(format: "0x%llX", value) }

    // The rest are from RemoteCam's Format.swift.

    /// Seconds as a fraction: 1/50, or 2" for a long one. The value packs numerator and denominator.
    public static func shutter(_ value: Int64) -> String {
        if value == 0 { return "Bulb" }
        let num = (value >> 16) & 0xFFFF, den = value & 0xFFFF
        if value == 0xFFFF_FFFF || den == 0 { return "--" }
        if num == 1 { return "1/\(den)" }
        if num % den == 0 { return "\(num / den)\"" }
        return String(format: "%.1f\"", Double(num) / Double(den))
    }

    /// Hundredths of a stop: 400 is f/4, 560 f/5.6.
    public static func fNumber(_ value: Int64) -> String {
        if value == 0 || value == 0xFFFE || value == 0xFFFF { return "--" }
        if value == 0xFFFD { return "Closed" }
        return value % 100 == 0 ? "f/\(value / 100)" : String(format: "f/%g", Double(value) / 100)
    }

    public static func duration(_ seconds: Int64) -> String {
        if seconds < 0 || seconds >= 0xFFFF_FFFF { return "--" }
        let hours = seconds / 3600, minutes = seconds / 60 % 60
        return hours > 0 ? String(format: "%lldh %02lldm", hours, minutes) : String(format: "%lldm", minutes)
    }

    public static let focusMode: [Int64: String] = [1: "MF", 2: "AF-S", 0x8004: "AF-C", 0x8005: "AF-A", 0x8006: "DMF"]
    public static let manualFocus: Int64 = 1
    public static let continuousFocus: Int64 = 0x8004

    public static let focusArea: [Int64: String] = [
        0x1: "Wide", 0x2: "Zone", 0x3: "Center", 0x107: "Spot XL", 0x103: "Spot L", 0x102: "Spot M", 0x101: "Spot S",
        0x104: "Expand spot", 0x201: "Tracking wide", 0x202: "Tracking zone", 0x203: "Tracking center", 0x20A: "Tracking XL",
        0x206: "Tracking L", 0x205: "Tracking M", 0x204: "Tracking S", 0x207: "Tracking expand",
    ]

    /// The low 16 bits of the exposure mode; the camera adds a group number above them.
    /// Movie modes are 0x8050 and up, except two photo ones.
    public static func isMovieMode(_ value: Int64) -> Bool {
        let mode = value & 0xFFFF
        return !(mode < 0x8050 || mode == 0x8070 || mode == 0x8089)
    }
}

/// Touch autofocus: the camera takes a point on a 640 × 480 grid over the picture, whatever the
/// picture's shape, as x in the high 16 bits and y in the low.
public enum SonyTouch {
    /// `x` and `y` from 0 to 1, from the picture's top left.
    public static func point(x: Double, y: Double) -> UInt32 {
        let x = min(max(x, 0), 1), y = min(max(y, 0), 1)
        return UInt32((x * 639).rounded()) << 16 | UInt32((y * 479).rounded())
    }
}

/// One live view object (0xFFFFC002): Sony's header, then a JPEG. The header starts with the
/// JPEG's offset and size; if that doesn't hold up, look for the JPEG's start marker.
public enum SonyLiveView {
    public static func jpeg(_ data: [UInt8]) -> ArraySlice<UInt8>? {
        if data.count >= 8 {
            let offset = Int(Bytes.u32(data, 0)), size = Int(Bytes.u32(data, 4))
            if offset >= 8, size > 2, offset + size <= data.count, data[offset] == 0xFF, data[offset + 1] == 0xD8 {
                return data[offset..<(offset + size)]
            }
        }
        guard let start = data.indices.dropLast().first(where: { data[$0] == 0xFF && data[$0 + 1] == 0xD8 }) else { return nil }
        return data[start...]
    }
}

public enum SonyPTP {
    public static let ok: UInt16 = 0x2001
    public static let commandPort: UInt16 = 15740

    enum Packet {
        static let initCommandRequest: UInt32 = 1
        static let initCommandAck: UInt32 = 2
        static let initEventRequest: UInt32 = 3
        static let initEventAck: UInt32 = 4
        static let initFail: UInt32 = 5
        static let operationRequest: UInt32 = 6
        static let operationResponse: UInt32 = 7
        static let startData: UInt32 = 9
        static let data: UInt32 = 10
        static let endData: UInt32 = 12
        static let probeRequest: UInt32 = 13
        static let probeResponse: UInt32 = 14
    }

    enum Op {
        static let getDeviceInfo: UInt16 = 0x1001
        static let openSession: UInt16 = 0x1002
        static let closeSession: UInt16 = 0x1003
        static let getObjectInfo: UInt16 = 0x1008
        static let getObject: UInt16 = 0x1009
        static let sdioConnect: UInt16 = 0x9201
        static let sdioGetExtDeviceInfo: UInt16 = 0x9202
        static let setControlDeviceA: UInt16 = 0x9205
        static let controlDeviceB: UInt16 = 0x9207
        static let getAllExtDevicePropInfo: UInt16 = 0x9209
    }

    static let liveViewHandle: UInt32 = 0xFFFF_C002
    /// Data type code → size in bytes.
    static let sizes: [UInt16: Int] = [1: 1, 2: 1, 3: 2, 4: 2, 5: 4, 6: 4, 7: 8, 8: 8, 9: 16, 10: 16]

    /// The reply to 0x9209: a count, then for each property its code, type, get/set and enabled
    /// flags, default and current value, and a range or a list of choices.
    public static func parseProperties(_ data: [UInt8]) throws -> [UInt16: SonyProperty] {
        func need(_ pos: Int, _ bytes: Int) throws {
            guard pos + bytes <= data.count else { throw PTPError("settings list cut short") }
        }
        func value(_ pos: inout Int, _ kind: UInt16) throws -> Int64 {
            if kind == 0xFFFF { // a string: a length in UTF-16 units, then the units
                try need(pos, 1)
                pos += 1 + 2 * Int(data[pos])
                return 0
            }
            if kind & 0x4000 != 0 { // an array
                guard let size = sizes[kind & 0xFF] else { throw PTPError("unknown list type \(kind)") }
                try need(pos, 4)
                pos += 4 + Int(Bytes.u32(data, pos)) * size
                return 0
            }
            guard let size = sizes[kind] else { throw PTPError("unknown type \(kind)") }
            try need(pos, size)
            var result: UInt64 = 0
            for i in 0..<min(size, 8) { result |= UInt64(data[pos + i]) << (8 * UInt64(i)) }
            pos += size
            if kind & 1 == 1, size < 8, result >> (size * 8 - 1) == 1 { return Int64(result) - (1 << Int64(size * 8)) }
            return Int64(bitPattern: result)
        }
        func list(_ pos: inout Int, _ kind: UInt16) throws -> [Int64] {
            try need(pos, 2)
            let count = Int(Bytes.u16(data, pos))
            pos += 2
            return try (0..<count).map { _ in try value(&pos, kind) }
        }

        try need(0, 8)
        let expected = Int(Bytes.u32(data, 0))
        var found: [UInt16: SonyProperty] = [:]
        var pos = 8
        while pos + 6 <= data.count, found.count < expected {
            let code = Bytes.u16(data, pos), kind = Bytes.u16(data, pos + 2)
            pos += 6
            _ = try value(&pos, kind) // default
            let current = try value(&pos, kind)
            try need(pos, 1)
            let form = data[pos]
            pos += 1
            var choices: [Int64] = []
            if form == 1 {
                let low = try value(&pos, kind), high = try value(&pos, kind), step = try value(&pos, kind)
                if step > 0, (high - low) / step <= 200 { choices = Array(stride(from: low, through: high, by: Int(step))) }
            } else if form == 2 {
                choices = try list(&pos, kind)
                // Newer bodies add a second list: the values that can really be set now.
                if pos + 2 <= data.count, Bytes.u16(data, pos) < 0x200 { choices = try list(&pos, kind) }
            }
            found[code] = SonyProperty(code: code, kind: kind, value: current, choices: choices)
        }
        guard found.count == expected, pos == data.count else { throw PTPError("settings list read wrong") }
        return found
    }

    public static let modelNames = [
        "ILCE-7M5": "a7 V", "ILCE-7SM3": "a7S III", "ILCE-7M4": "a7 IV", "ILCE-7RM5": "a7R V", "ILCE-1": "a1",
        "ILCE-9M3": "a9 III", "ILCE-7CM2": "a7C II", "ILCE-6700": "a6700", "ILME-FX3": "FX3", "ILME-FX30": "FX30",
        "ZV-E1": "ZV-E1",
    ]
}

/// One remote session with a Sony camera. Blocking: run it on its own thread, as RemoteCam does.
public final class SonyPTPSession {
    private let transport: PTPTransport
    public private(set) var properties: [UInt16: SonyProperty] = [:]
    public private(set) var model = ""
    public var log: (String) -> Void = { _ in }

    public init(transport: PTPTransport) {
        self.transport = transport
    }

    public convenience init(channels: PTPIPChannels) {
        self.init(transport: PTPIPTransport(channels: channels))
    }

    /// The link's own start, then Sony's three-step SDIO connect.
    /// `takeOverDial` lets the remote set exposure even where the dial says otherwise;
    /// the camera hands control back to the dial when the session ends.
    public func open(clientName: String = "Rig", takeOverDial: Bool = false) throws {
        let code = try transport.connect(clientName: clientName)
        model = SonyPTP.modelNames[code] ?? (code.isEmpty ? "Camera" : code)
        let steps: [(UInt16, [UInt32])] = [(SonyPTP.Op.sdioConnect, [1, 0, 0]), (SonyPTP.Op.sdioConnect, [2, 0, 0]),
                                           (SonyPTP.Op.sdioGetExtDeviceInfo, [0x012C, 0, 0]),
                                           (SonyPTP.Op.sdioConnect, [3, 0, 0]),
                                           (SonyPTP.Op.sdioGetExtDeviceInfo, [0x012C, 0, 0])]
        for (code, params) in steps {
            _ = try operation(code, params)
            Thread.sleep(forTimeInterval: 0.3)
        }
        Thread.sleep(forTimeInterval: 1)
        _ = try refresh()
        if takeOverDial { _ = try set(SonyCode.priority, 1) }
        log("Opened \(model)")
    }

    /// Reads every property. Returns the codes whose value changed since the last read.
    @discardableResult
    public func refresh() throws -> [UInt16] {
        let (rc, data) = try operation(SonyPTP.Op.getAllExtDevicePropInfo, [0])
        guard rc == SonyPTP.ok else { throw PTPError(String(format: "reading settings said %04X", rc)) }
        let fresh = try SonyPTP.parseProperties(data)
        let changed = fresh.compactMap { (code, property) -> UInt16? in properties[code]?.value == property.value ? nil : code }
        properties.merge(fresh) { $1 }
        return changed
    }

    public func value(_ code: UInt16) -> Int64? { properties[code]?.value }
    /// 0 when stopped; the a7 V says 1 for a take started remotely and 3 for one from its own button.
    public var isRecording: Bool { (value(SonyCode.recording) ?? 0) != 0 }

    @discardableResult
    public func set(_ code: UInt16, _ value: Int64) throws -> UInt16 {
        guard let kind = properties[code]?.kind, let size = SonyPTP.sizes[kind] else { throw PTPError("no such setting") }
        let rc = try send(SonyPTP.Op.setControlDeviceA, code, Array(Bytes.u64(UInt64(bitPattern: value)).prefix(size)))
        log(String(format: "Set %04X to %llX: %04X", code, value, rc))
        return rc
    }

    /// A button: `down` then `up`, like a finger on the camera.
    @discardableResult
    public func press(_ code: UInt16, down: Bool) throws -> UInt16 {
        try send(SonyPTP.Op.controlDeviceB, code, Bytes.u16(down ? 2 : 1))
    }

    public func toggleRecording() throws {
        try press(SonyCode.movieButton, down: true)
        try press(SonyCode.movieButton, down: false)
    }

    /// Readies live view: RemoteCam asks for the object's info once before the first frame.
    public func startLiveView() throws {
        _ = try operation(SonyPTP.Op.getObjectInfo, [SonyPTP.liveViewHandle])
    }

    /// One JPEG frame of live view, or nil if the camera had none ready.
    public func liveViewFrame() throws -> ArraySlice<UInt8>? {
        let (rc, data) = try operation(SonyPTP.Op.getObject, [SonyPTP.liveViewHandle])
        guard rc == SonyPTP.ok else { return nil }
        return SonyLiveView.jpeg(data)
    }

    /// Touch autofocus at a point in the picture, `x` and `y` from 0 to 1 from its top left.
    @discardableResult
    public func touchFocus(x: Double, y: Double) throws -> UInt16 {
        let rc = try send(SonyPTP.Op.controlDeviceB, SonyCode.touch, Bytes.u32(SonyTouch.point(x: x, y: y)))
        log(String(format: "Touch focus at %.2f, %.2f: %04X", x, y, rc))
        return rc
    }

    /// Drops the touch point, so focus goes back to the focus area.
    public func releaseTouch() throws {
        try press(SonyCode.touchCancel, down: true)
        try press(SonyCode.touchCancel, down: false)
    }

    /// Moves manual focus: negative is nearer, positive further; ±7 is the biggest step.
    @discardableResult
    public func focusStep(_ step: Int) throws -> UInt16 {
        let step = Int16(min(max(step, -7), 7))
        return try send(SonyPTP.Op.controlDeviceB, SonyCode.nearFar, Bytes.u16(UInt16(bitPattern: step)))
    }

    /// Handles events that have arrived. Returns the number seen.
    /// (RemoteCam polls with `refresh` rather than decoding events; so does this, for now.)
    @discardableResult
    public func pumpEvents() throws -> Int {
        try transport.pumpEvents()
    }

    public func close() throws {
        try transport.disconnect()
    }

    private func operation(_ code: UInt16, _ params: [UInt32] = []) throws -> (UInt16, [UInt8]) {
        let started = Date()
        let result = try transport.transact(code, params, dataOut: nil)
        slow(code, since: started)
        return result
    }

    private func send(_ code: UInt16, _ param: UInt16, _ payload: [UInt8]) throws -> UInt16 {
        let started = Date()
        let rc = try transport.transact(code, [UInt32(param)], dataOut: payload).0
        slow(code, since: started)
        return rc
    }

    /// A camera that takes seconds to answer explains a stalled picture or a late tap.
    private func slow(_ code: UInt16, since started: Date) {
        let seconds = Date().timeIntervalSince(started)
        if seconds > 1.5 { log(String(format: "Slow answer: %04X took %.1f s", code, seconds)) }
    }
}

/// PTP/IP over two byte streams: the handshake, packets, and keep-alive probes on the event channel.
public final class PTPIPTransport: PTPTransport {
    private let channels: PTPIPChannels
    private var transaction: UInt32 = 0
    private var events: [UInt8] = []

    public init(channels: PTPIPChannels) {
        self.channels = channels
    }

    public func connect(clientName: String) throws -> String {
        transaction = 0
        events = []
        let name: [UInt8] = clientName.utf16.flatMap { (unit: UInt16) -> [UInt8] in Bytes.u16(unit) } + [0, 0]
        let guid = (0..<16).map { _ in UInt8.random(in: 0...255) }
        var hello: [UInt8] = guid
        hello += name
        hello += Bytes.u32(0x0001_0000) // protocol version 1.0
        try sendPacket(0, SonyPTP.Packet.initCommandRequest, hello)
        let (kind, body) = try readPacket(0)
        if kind == SonyPTP.Packet.initFail { throw PTPError.busy }
        guard kind == SonyPTP.Packet.initCommandAck, body.count >= 4 else {
            throw PTPError("camera refused the start, type \(kind)")
        }
        let model = Self.modelCode(body)
        try sendPacket(1, SonyPTP.Packet.initEventRequest, Array(body[0..<4]))
        let (eventKind, _) = try readPacket(1)
        guard eventKind == SonyPTP.Packet.initEventAck else { throw PTPError("camera refused the event channel, type \(eventKind)") }
        _ = try transact(SonyPTP.Op.getDeviceInfo, [], dataOut: nil)
        let (rc, _) = try transact(SonyPTP.Op.openSession, [1], dataOut: nil)
        guard rc == SonyPTP.ok || rc == 0x201E else { throw PTPError(String(format: "open session said %04X", rc)) }
        return model
    }

    public func transact(_ code: UInt16, _ params: [UInt32], dataOut: [UInt8]?) throws -> (UInt16, [UInt8]) {
        try request(dataOut == nil ? 1 : 2, code, params)
        if let payload = dataOut {
            try sendPacket(0, SonyPTP.Packet.startData, Bytes.u32(transaction) + Bytes.u64(UInt64(payload.count)))
            var end: [UInt8] = Bytes.u32(transaction)
            end += payload
            try sendPacket(0, SonyPTP.Packet.endData, end)
        }
        return try response()
    }

    /// Drains the event channel and answers keep-alive probes.
    @discardableResult
    public func pumpEvents() throws -> Int {
        while true {
            let chunk = try channels.readAvailable(1)
            if chunk.isEmpty { break }
            events += chunk
        }
        var count = 0
        while events.count >= 8, events.count >= Int(Bytes.u32(events, 0)) {
            let size = Int(Bytes.u32(events, 0))
            guard size >= 8 else { throw PTPError("bad event from the camera") }
            if Bytes.u32(events, 4) == SonyPTP.Packet.probeRequest {
                try sendPacket(1, SonyPTP.Packet.probeResponse, [])
            } else {
                count += 1
            }
            events.removeFirst(size)
        }
        return count
    }

    public func disconnect() throws {
        _ = try transact(SonyPTP.Op.closeSession, [], dataOut: nil)
    }

    /// The model code in the init ack, after its connection number and GUID.
    static func modelCode(_ body: [UInt8]) -> String {
        var units: [UInt16] = []
        var pos = 20
        while pos + 1 < body.count {
            let unit = Bytes.u16(body, pos)
            if unit == 0 { break }
            units.append(unit)
            pos += 2
        }
        return String(decoding: units, as: UTF16.self)
    }

    private func readPacket(_ channel: Int) throws -> (UInt32, [UInt8]) {
        let header = try channels.read(channel, count: 8, timeoutMs: 30000)
        let size = Int(Bytes.u32(header, 0))
        guard size >= 8 else { throw PTPError("bad packet from the camera") }
        let body = try size > 8 ? channels.read(channel, count: size - 8, timeoutMs: 30000) : []
        return (Bytes.u32(header, 4), body)
    }

    private func sendPacket(_ channel: Int, _ kind: UInt32, _ body: [UInt8]) throws {
        var packet: [UInt8] = Bytes.u32(UInt32(8 + body.count))
        packet += Bytes.u32(kind)
        packet += body
        try channels.write(channel, packet)
    }

    /// `phase` 1: no data out, 2: data out.
    private func request(_ phase: UInt32, _ code: UInt16, _ params: [UInt32]) throws {
        transaction += 1
        var body: [UInt8] = Bytes.u32(phase)
        body += Bytes.u16(code)
        body += Bytes.u32(transaction)
        for param in params { body += Bytes.u32(param) }
        try sendPacket(0, SonyPTP.Packet.operationRequest, body)
    }

    private func response() throws -> (UInt16, [UInt8]) {
        var data: [UInt8] = []
        while true {
            let (kind, body) = try readPacket(0)
            if kind == SonyPTP.Packet.operationResponse { return (Bytes.u16(body, 0), data) }
            if kind == SonyPTP.Packet.data || kind == SonyPTP.Packet.endData { data += body.dropFirst(4) }
        }
    }
}
