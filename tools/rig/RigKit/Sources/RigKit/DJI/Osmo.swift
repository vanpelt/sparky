import Foundation

/// The commands this rig needs from DJI's camera protocol, built from the field tables in
/// dji-sdk/Osmo-GPS-Controller-Demo's docs. Everything is little-endian.
public enum Osmo {
    /// The low bits of `cmdType`.
    public enum Reply: UInt8 {
        case none = 0
        case optional = 1
        case required = 2
    }

    public enum Command {
        public static let connect: (UInt8, UInt8) = (0x00, 0x19)
        public static let powerMode: (UInt8, UInt8) = (0x00, 0x1A)
        public static let statusPush: (UInt8, UInt8) = (0x1D, 0x02)
        public static let record: (UInt8, UInt8) = (0x1D, 0x03)
        public static let mode: (UInt8, UInt8) = (0x1D, 0x04)
        public static let subscribe: (UInt8, UInt8) = (0x1D, 0x05)
        public static let newStatusPush: (UInt8, UInt8) = (0x1D, 0x06)
    }

    public static func command(_ command: (UInt8, UInt8), _ payload: [UInt8], seq: UInt16, reply: Reply) -> OsmoFrame {
        OsmoFrame(cmdType: reply.rawValue, seq: seq, cmdSet: command.0, cmdID: command.1, payload: payload)
    }

    /// A response to a frame the camera sent: same command, same sequence number, response bit set.
    public static func response(to frame: OsmoFrame, _ payload: [UInt8]) -> OsmoFrame {
        OsmoFrame(cmdType: 0x20, seq: frame.seq, cmdSet: frame.cmdSet, cmdID: frame.cmdID, payload: payload)
    }

    /// Step 1 of pairing. `firstPairing` makes the camera show `code` and ask the user to allow it;
    /// afterwards the camera remembers this `deviceID` and lets it straight in.
    public static func connectionRequest(deviceID: UInt32, mac: [UInt8], firstPairing: Bool, code: UInt16,
                                         seq: UInt16) -> OsmoFrame {
        var payload: [UInt8] = Bytes.u32(deviceID)
        payload.append(UInt8(min(mac.count, 16)))
        payload += Array((mac + [UInt8](repeating: 0, count: 16)).prefix(16))
        payload += Bytes.u32(0) // our firmware version: 0 also stops the camera offering us updates
        payload.append(0) // conidx, reserved
        payload.append(firstPairing ? 1 : 0)
        payload += Bytes.u16(code)
        payload += [0, 0, 0, 0]
        return command(Command.connect, payload, seq: seq, reply: .required)
    }

    /// The last step of pairing: answer the camera's own connection request.
    public static func acceptConnection(_ cameraRequest: OsmoFrame, deviceID: UInt32, cameraNumber: UInt8 = 0) -> OsmoFrame {
        var payload: [UInt8] = Bytes.u32(deviceID)
        payload += [0, cameraNumber, 0, 0, 0] // OK, then the camera number in the reserved field
        return response(to: cameraRequest, payload)
    }

    /// DJI's demo sends this device ID in record commands, not its own pairing ID.
    public static let recordDeviceID: UInt32 = 0x33FF_0000

    public static func record(start: Bool, seq: UInt16) -> OsmoFrame {
        var payload: [UInt8] = Bytes.u32(recordDeviceID)
        payload += [start ? 0 : 1, 0, 0, 0, 0]
        return command(Command.record, payload, seq: seq, reply: .optional)
    }

    /// Push the status at 2 Hz and once more on every change.
    public static func subscribeToStatus(seq: UInt16) -> OsmoFrame {
        command(Command.subscribe, [3, 20, 0, 0, 0, 0], seq: seq, reply: .none)
    }

    public static func wake(seq: UInt16) -> OsmoFrame {
        command(Command.powerMode, [0], seq: seq, reply: .optional)
    }
}

/// The camera's half of pairing (its 0x0019 command with verify mode 2).
public struct OsmoCameraConnection: Equatable {
    public let deviceID: UInt32
    public let verifyMode: UInt8
    public let allowed: Bool

    public init?(_ frame: OsmoFrame) {
        guard !frame.isResponse, frame.cmdSet == Osmo.Command.connect.0, frame.cmdID == Osmo.Command.connect.1,
              frame.payload.count >= 29 else { return nil }
        deviceID = Bytes.u32(frame.payload, 0)
        verifyMode = frame.payload[26]
        allowed = verifyMode == 2 && Bytes.u16(frame.payload, 27) == 0
    }
}

/// The 1D02 status push.
public struct OsmoStatus: Equatable {
    public let mode: UInt8
    public let status: UInt8
    public let resolution: UInt8
    public let fpsIndex: UInt8
    public let stabilization: UInt8
    public let recordSeconds: Int
    public let remainingMB: Int?
    public let remainingSeconds: Int?
    public let userMode: UInt8?
    public let powerMode: UInt8?
    public let temperature: UInt8?
    public let battery: Int?

    /// For a status pieced together some other way (the DUML fallback).
    public init(mode: UInt8, status: UInt8, resolution: UInt8, fpsIndex: UInt8, recordSeconds: Int = 0,
                remainingMB: Int? = nil, remainingSeconds: Int? = nil, battery: Int? = nil) {
        self.mode = mode
        self.status = status
        self.resolution = resolution
        self.fpsIndex = fpsIndex
        stabilization = 0
        self.recordSeconds = recordSeconds
        self.remainingMB = remainingMB
        self.remainingSeconds = remainingSeconds
        userMode = nil
        powerMode = nil
        temperature = nil
        self.battery = battery
    }

    public init?(_ frame: OsmoFrame) {
        guard frame.cmdSet == Osmo.Command.statusPush.0, frame.cmdID == Osmo.Command.statusPush.1 else { return nil }
        let p = frame.payload
        guard p.count >= 7 else { return nil }
        mode = p[0]
        status = p[1]
        resolution = p[2]
        fpsIndex = p[3]
        stabilization = p[4]
        recordSeconds = Int(Bytes.u16(p, 5))
        remainingMB = p.count >= 19 ? Int(Bytes.u32(p, 15)) : nil
        remainingSeconds = p.count >= 27 ? Int(Bytes.u32(p, 23)) : nil
        userMode = p.count >= 28 ? p[27] : nil
        powerMode = p.count >= 29 ? p[28] : nil
        temperature = p.count >= 31 ? p[30] : nil
        battery = p.count >= 38 ? Int(p[37]) : nil
    }

    public static let photoMode: UInt8 = 0x05

    /// Status 0x03 is "taking a photo or recording", so a photo mode doesn't count.
    public var isRecording: Bool { status == 0x03 && mode != Self.photoMode }
    public var isAsleep: Bool { powerMode == 3 || status == 0x00 }

    public var framesPerSecond: Int? {
        [1: 24, 2: 25, 3: 30, 4: 48, 5: 50, 6: 60, 10: 100, 7: 120, 19: 200, 8: 240][fpsIndex]
    }

    public var resolutionName: String {
        [10: "1080p", 16: "4K 16:9", 45: "2.7K 16:9", 66: "1080p 9:16", 67: "2.7K 9:16", 95: "2.7K 4:3",
         103: "4K 4:3", 109: "4K 9:16"][resolution] ?? "res \(resolution)"
    }

    public var modeName: String {
        [0x00: "Slow motion", 0x01: "Video", 0x02: "Timelapse", 0x05: "Photo", 0x0A: "Hyperlapse", 0x0F: "Playback",
         0x1A: "Live", 0x23: "UVC", 0x28: "Low light", 0x34: "Tracking"][mode] ?? String(format: "mode %02X", mode)
    }
}

/// What a DJI camera puts in its BLE advertisement's manufacturer data.
public enum OsmoModel: String, Equatable {
    case action2 = "Osmo Action 2", action3 = "Osmo Action 3", action4 = "Osmo Action 4"
    case action5Pro = "Osmo Action 5 Pro", osmo360 = "Osmo 360", action6 = "Osmo Action 6"
    case pocket3 = "Osmo Pocket 3", pocket4 = "Osmo Pocket 4", pocket4Pro = "Osmo Pocket 4 Pro"
    case unknown = "DJI camera"

    /// Company ID 0xAA08 (DJI) or 0xAAF7 (Xtra, DJI's other brand), as Moblin matches them.
    /// DJI's own demo also wants 0xFA at byte 4, but the Pocket 4 Pro sends 0x00 there.
    public static func isDJI(manufacturerData data: [UInt8]) -> Bool {
        data.count >= 4 && data[0] == 0xAA && (data[1] == 0x08 || data[1] == 0xF7)
    }

    /// Model bytes as Moblin reads them (MIT, eerimoq/Moblin, DjiDeviceModel.swift).
    public init(manufacturerData data: [UInt8]) {
        guard Self.isDJI(manufacturerData: data) else {
            self = .unknown
            return
        }
        switch Bytes.u16(data, 2) {
        case 0x0010: self = .action2
        case 0x0012: self = .action3
        case 0x0014: self = .action4
        case 0x0015: self = .action5Pro
        case 0x0017: self = .osmo360
        case 0x0018: self = .action6
        case 0x0020: self = .pocket3
        case 0x0021: self = .pocket4
        case 0x0000 where data.count >= 14 && Bytes.u16(data, 12) == 0x00DA: self = .pocket4Pro
        default: self = .unknown
        }
    }
}
