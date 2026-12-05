/// The DUML messages the Pocket fallback needs: Moblin's pairing (MIT, eerimoq/Moblin,
/// DjiDevice.swift and DjiDeviceMessage.swift), which Moblin's README says works with the Pocket 4.
///
/// If the Pocket 4 ignores DJI's camera protocol (`OsmoFrame`), Rig pairs this way instead so the
/// log can show what the Pocket pushes over DUML (Spike S1's fallback).
public enum DUML {
    /// Moblin's pairing request: app (0x02) to the Wi-Fi module (0x07), set 0x07 id 0x45.
    public static let pairTarget: UInt16 = 0x0702
    public static let pairID: UInt16 = 0x8092
    public static let pairType: UInt32 = 0x45_0740

    /// The battery push Moblin reads while streaming: set 0x0D id 0x02, battery at byte 20.
    public static let statusType: UInt32 = 0x02_0D00

    /// A fixed 33-byte prefix Moblin sends, then a length-prefixed PIN of our choosing.
    static let pairPrefix: [UInt8] = [
        0x20, 0x32, 0x38, 0x34, 0x61, 0x65, 0x35, 0x62, 0x38, 0x64, 0x37, 0x36, 0x62, 0x33, 0x33, 0x37,
        0x35, 0x61, 0x30, 0x34, 0x61, 0x36, 0x34, 0x31, 0x37, 0x61, 0x64, 0x37, 0x31, 0x62, 0x65, 0x61, 0x33,
    ]

    public static func pair(pin: String = "rig1") -> DUMLFrame {
        let pinBytes = Array(pin.utf8)
        return DUMLFrame(target: pairTarget, id: pairID, type: pairType,
                         payload: pairPrefix + [UInt8(truncatingIfNeeded: pinBytes.count)] + pinBytes)
    }

    public enum PairAnswer: Equatable {
        /// The Pocket already knows us.
        case paired
        /// The Pocket is asking on its screen; another message follows once you accept.
        case waitingForApproval
        /// `00 06`: seen right after a Wi-Fi session closes (here and in OpenPocketCine); asking
        /// again a few seconds later works.
        case busy
    }

    public static func pairAnswer(_ frame: DUMLFrame) -> PairAnswer? {
        guard frame.id == pairID else { return nil }
        switch frame.payload {
        case [0, 1]: return .paired
        case [0, 6]: return .busy
        default: return .waitingForApproval
        }
    }

    public static func battery(_ frame: DUMLFrame) -> Int? {
        guard frame.type == statusType, frame.payload.count >= 21 else { return nil }
        return Int(frame.payload[20])
    }

    /// Where camera commands go over BLE: the Pocket's main processor (0x08). Nod sends them to the
    /// camera (0x01) over Wi-Fi, but over BLE the Pocket ignored Do Record sent there, and answered
    /// camera-set commands (0x02/0xE1, 0x02/0x8E) sent here (~/Library/Logs/Nod/stream-ble.log).
    public static let cameraTarget: UInt16 = 0x0802

    /// DJI's "Do Record" (camera set 0x02, id 0x02; 1 starts, 0 stops). Nod (tools/nod) confirmed it
    /// on a Pocket 4 over Wi-Fi.
    public static func record(start: Bool, id: UInt16, target: UInt16 = cameraTarget) -> DUMLFrame {
        DUMLFrame(target: target, id: id, type: 0x02_0240, payload: [start ? 1 : 0])
    }

    public static func isRecordReply(_ frame: DUMLFrame) -> Bool {
        frame.isResponse && frame.cmdSet == 0x02 && frame.cmdID == 0x02
    }
}

extension DUMLFrame {
    /// Bit 7 of the flags byte marks a reply; pushes and requests share command ids with replies.
    public var isResponse: Bool { flags & 0x80 != 0 }
}

/// The Pocket's own DUML pushes folded into one status, with the layouts Nod decoded on a Pocket 4
/// over Wi-Fi: "Camera State Info" (0x02/0x80), "Camera Shot Params" (0x02/0x81) and the battery
/// (0x0D/0x02). Whether the Pocket also pushes the camera ones over BLE is part of Spike S1.
public struct DUMLCameraState: Equatable {
    /// Bit 7 of the state flags. Seen on a Pocket 4 over Wi-Fi: 01 idle, 41 starting, 81 recording,
    /// C1 stopping, 01 again.
    public private(set) var recording: Bool?
    /// 0 photo, 1 video, 2 or 7 playback.
    public private(set) var mode: UInt8?
    public private(set) var remainingMB: Int?
    public private(set) var remainingSeconds: Int?
    /// 10 = 1080p, 16 = 4K: the same codes as DJI's camera protocol.
    public private(set) var resolution: UInt8?
    /// 1 = 24, 3 = 30, 4 = 48, 5 = 50, 6 = 60: the same codes as DJI's camera protocol.
    public private(set) var fpsIndex: UInt8?
    public private(set) var battery: Int?

    public init() {}

    /// Returns true when the frame changed something.
    public mutating func apply(_ frame: DUMLFrame) -> Bool {
        guard !frame.isResponse else { return false }
        let before = self
        let d = frame.payload
        switch (frame.cmdSet, frame.cmdID) {
        case (0x02, 0x80) where d.count >= 0x15:
            let flags = Bytes.u32(d, 0)
            recording = flags & 0x80 != 0
            mode = d[4]
            remainingMB = Int(Bytes.u32(d, 0x09))
            remainingSeconds = Int(Bytes.u32(d, 0x11))
        case (0x02, 0x81) where d.count >= 0x0F:
            resolution = d[0x0D]
            fpsIndex = d[0x0E]
        case (0x0D, 0x02) where d.count >= 21 && d[20] <= 100:
            battery = Int(d[20])
        default:
            break
        }
        return self != before
    }

    /// As an `OsmoStatus`, so the relay and the settings check work the same in either protocol.
    /// Nil until the camera state has been seen.
    public var status: OsmoStatus? {
        guard let recording, let mode else { return nil }
        let osmoMode: UInt8 = mode == 0 ? OsmoStatus.photoMode : mode == 1 ? 0x01 : 0x0F
        return OsmoStatus(mode: osmoMode, status: recording ? 0x03 : 0x01, resolution: resolution ?? 0,
                          fpsIndex: fpsIndex ?? 0, remainingMB: remainingMB, remainingSeconds: remainingSeconds,
                          battery: battery)
    }
}

/// Turns BLE notifications into DUML frames, like `OsmoFrameAssembler` does for 0xAA frames.
public struct DUMLFrameAssembler {
    private var buffer: [UInt8] = []

    public init() {}

    public mutating func feed(_ bytes: [UInt8]) -> [DUMLFrame] {
        buffer += bytes
        var frames: [DUMLFrame] = []
        while true {
            guard let start = buffer.firstIndex(of: DUMLFrame.startOfFrame) else {
                buffer.removeAll()
                break
            }
            if start > 0 { buffer.removeFirst(start) }
            guard buffer.count >= 4 else { break }
            let length = DUMLFrame.length(buffer[1], buffer[2])
            guard length >= 13, buffer[3] == CRC.duml8(Array(buffer[0..<3])) else {
                buffer.removeFirst()
                continue
            }
            guard buffer.count >= length else { break }
            if let frame = try? DUMLFrame(decoding: Array(buffer[0..<length])) {
                frames.append(frame)
                buffer.removeFirst(length)
            } else {
                buffer.removeFirst()
            }
        }
        return frames
    }
}
