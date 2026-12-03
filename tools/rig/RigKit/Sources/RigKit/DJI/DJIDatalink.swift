/// The UDP "datalink" DJI Mimo uses with a Pocket on port 9004, ported from Nod
/// (tools/nod/Sources/NodKit/DJILink.swift), which records with it on a Pocket 4 over the
/// camera's own Wi-Fi. Pure framing here; the socket and timers live in the app.
///
/// Every datagram starts with an 8-byte header:
///
///     0-1  bit 15 set | packet length (LE)
///     2-3  session id (LE)
///     4-5  sequence (LE)
///     6    type
///     7    XOR of bytes 0-6
public enum DJIDatalink {
    public static let port: UInt16 = 9004
    /// Mimo-style clients open (and keep open) a TCP connection here before the UDP handshake.
    public static let pokePort: Int32 = 7001

    public enum Kind {
        public static let handshake: UInt8 = 0x00
        public static let telemetry: UInt8 = 0x01
        public static let video: UInt8 = 0x02
        public static let ackedTelemetry: UInt8 = 0x03
        public static let ack: UInt8 = 0x04
        public static let command: UInt8 = 0x05
    }

    public static func frame(kind: UInt8, session: UInt16, seq: UInt16, body: [UInt8]) -> [UInt8] {
        var b = Bytes.u16(UInt16(8 + body.count) | 0x8000) + Bytes.u16(session) + Bytes.u16(seq)
        b.append(kind)
        b.append(b.reduce(0, ^))
        return b + body
    }

    /// The handshake body: our sequence seed, then link parameters as Mimo announces them to a Pocket.
    public static func handshake(seed: UInt16) -> [UInt8] {
        Bytes.u16(seed) + [
            0x64, 0x00, 0x64, 0x00, 0xC0, 0x05,
            0x14, 0x00, 0x00, 0x64, 0x00, 0x00, 0x01, 0x90,
            0x01, 0xC0, 0x05, 0x14, 0x00, 0x00, 0x64, 0x00,
            0x14, 0x00, 0x64, 0x00, 0xC0, 0x05, 0x14, 0x00,
            0x00, 0x64, 0x00, 0x01, 0x01, 0x04, 0x01, 0x02,
        ]
    }

    /// Three windows (video rx, acked-telemetry rx, command tx), each as seq, seq, 0, 0; then an
    /// empty payload length. Sent ~50 times a second.
    public static func ack(videoRx: UInt16, telemetryRx: UInt16, commandTx: UInt16) -> [UInt8] {
        var body: [UInt8] = []
        for seq in [videoRx, telemetryRx, commandTx] { body += Bytes.u16(seq) + Bytes.u16(seq) + [0, 0, 0, 0] }
        return body + [0, 0]
    }

    /// One DUML frame in a command datagram's body: the send window, nothing to resend, a message
    /// counter, a 01 the camera insists on, and 0x0060.
    public static func command(seq: UInt16, message: UInt8, duml: [UInt8]) -> [UInt8] {
        Bytes.u16(seq &- 32) + Bytes.u16(seq) + [0, 0, 0, 0, message, 0x01] + Bytes.u16(0x0060) + duml
    }

    /// True when `new` is ahead of `old` on a wrapping 16-bit counter.
    public static func isAhead(_ new: UInt16, of old: UInt16) -> Bool {
        let diff = new &- old
        return diff > 0 && diff < 0x8000
    }

    /// Every valid DUML frame inside a datagram body, skipping whatever framing surrounds them.
    public static func frames(in body: ArraySlice<UInt8>) -> [DUMLFrame] {
        let data = Array(body)
        var frames: [DUMLFrame] = []
        var i = 0
        while i + 13 <= data.count {
            guard data[i] == DUMLFrame.startOfFrame else { i += 1; continue }
            let length = DUMLFrame.length(data[i + 1], data[i + 2])
            guard length >= 13, i + length <= data.count,
                  let frame = try? DUMLFrame(decoding: Array(data[i..<(i + length)])) else { i += 1; continue }
            frames.append(frame)
            i += length
        }
        return frames
    }
}

extension DUML {
    /// "Wi-Fi role get" (07/39 [00]): `00 00` access point, `00 01` station (OpenPocketCine).
    public static func wifiRole(id: UInt16) -> DUMLFrame {
        DUMLFrame(target: 0x0702, id: id, type: 0x39_0740, payload: [0])
    }

    /// Switch the Pocket's Wi-Fi to station mode (07/48 [01]) or back to its own access point ([00]).
    /// OpenPocketCine waits ~10 s before sending the network to join.
    public static func stationMode(_ on: Bool, id: UInt16) -> DUMLFrame {
        DUMLFrame(target: 0x0702, id: id, type: 0x48_0740, payload: [on ? 1 : 0])
    }

    /// Join a network (07/47): length-prefixed SSID, then password (Moblin, Nod). Success is `00 00`.
    public static func joinWiFi(ssid: String, password: String, id: UInt16) -> DUMLFrame {
        func packed(_ text: String) -> [UInt8] {
            let bytes = Array(text.utf8)
            return [UInt8(truncatingIfNeeded: bytes.count)] + bytes
        }
        return DUMLFrame(target: 0x0702, id: id, type: 0x47_0740, payload: packed(ssid) + packed(password))
    }

    /// The camera (0x01): where Do Record goes over Wi-Fi.
    public static let wifiCameraTarget: UInt16 = 0x0102
}
