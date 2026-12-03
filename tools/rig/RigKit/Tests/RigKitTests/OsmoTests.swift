import XCTest
@testable import RigKit

final class OsmoTests: XCTestCase {
    /// A GPS push frame from dji-sdk/Osmo-GPS-Controller-Demo (test/test_gps.c), captured from a camera
    /// session. Both of its CRCs must come out right, which pins down DJI's CRC parameters.
    let djiFrame: [UInt8] = [
        0xAA, 0x42, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x03, 0x00, 0xD2, 0xDD, 0x00, 0x17, 0x4F, 0x00,
        0x35, 0x01, 0x8A, 0xA5, 0x02, 0x00, 0xBC, 0xB2, 0xE9, 0x43, 0xA3, 0x4F, 0x75, 0x0D, 0xB9, 0x6D,
        0x00, 0x00, 0xDE, 0x58, 0x24, 0x41, 0x8D, 0x9A, 0xC5, 0x41, 0x00, 0x00, 0x00, 0x00, 0xE8, 0x03,
        0x00, 0x00, 0xE8, 0x03, 0x00, 0x00, 0x0A, 0x00, 0x00, 0x00, 0x0E, 0x00, 0x00, 0x00, 0x63, 0xB5,
        0xD1, 0x31,
    ]

    func testCRCsMatchDJI() {
        XCTAssertEqual(CRC.osmo16(Array(djiFrame[0..<10])), 0xDDD2)
        XCTAssertEqual(CRC.osmo32(Array(djiFrame[0..<62])), 0x31D1_B563)
    }

    func testDecodesDJIFrame() throws {
        let frame = try OsmoFrame(decoding: djiFrame)
        XCTAssertEqual(frame.seq, 3)
        XCTAssertEqual(frame.cmdSet, 0x00)
        XCTAssertEqual(frame.cmdID, 0x17) // GPS push
        XCTAssertEqual(frame.payload.count, 66 - 18)
        XCTAssertEqual(frame.encode(), djiFrame)
    }

    func testRecordStartFrame() {
        // Worked out independently in Python from the same CRC parameters.
        let bytes = Osmo.record(start: true, seq: 1).encode()
        XCTAssertEqual(Bytes.hex(bytes), "aa 1b 00 01 00 00 00 00 01 00 55 2e 1d 03 00 00 ff 33 00 00 00 00 00 27 3e c9 a3")
    }

    func testConnectionRequestLayout() {
        let frame = Osmo.connectionRequest(deviceID: 0x1234_5678, mac: [1, 2, 3, 4, 5, 6], firstPairing: true,
                                           code: 4321, seq: 7)
        XCTAssertEqual(frame.payload.count, 33)
        XCTAssertEqual(Bytes.u32(frame.payload, 0), 0x1234_5678)
        XCTAssertEqual(frame.payload[4], 6)
        XCTAssertEqual(frame.payload[26], 1)
        XCTAssertEqual(Bytes.u16(frame.payload, 27), 4321)
        XCTAssertEqual(frame.cmdType, 2)
    }

    func testCameraAllowsConnection() throws {
        var payload: [UInt8] = Bytes.u32(0xFF44)
        payload.append(6)
        payload += [UInt8](repeating: 0, count: 16)
        payload += Bytes.u32(0)
        payload += [0, 2] // conidx, verify mode 2: the camera's verdict
        payload += Bytes.u16(0) // 0: allowed
        payload += [0, 0, 0, 0]
        let request = OsmoFrame(cmdType: 2, seq: 9, cmdSet: 0x00, cmdID: 0x19, payload: payload)
        let connection = try XCTUnwrap(OsmoCameraConnection(request))
        XCTAssertTrue(connection.allowed)
        let reply = Osmo.acceptConnection(request, deviceID: 0x1234_5678)
        XCTAssertTrue(reply.isResponse)
        XCTAssertEqual(reply.seq, 9)
    }

    func testStatusPush() throws {
        var payload = [UInt8](repeating: 0, count: 38)
        payload[0] = 0x01 // video
        payload[1] = 0x03 // recording
        payload[2] = 16 // 4K 16:9
        payload[3] = 6 // 60 fps
        payload[5] = 12 // 12 s in
        payload[37] = 81
        let frame = OsmoFrame(cmdType: 0, seq: 1, cmdSet: 0x1D, cmdID: 0x02, payload: payload)
        let status = try XCTUnwrap(OsmoStatus(frame))
        XCTAssertTrue(status.isRecording)
        XCTAssertEqual(status.framesPerSecond, 60)
        XCTAssertEqual(status.recordSeconds, 12)
        XCTAssertEqual(status.battery, 81)
        XCTAssertEqual(status.resolutionName, "4K 16:9")
    }

    func testAssemblerHandlesSplitsAndNoise() {
        let one = Osmo.record(start: true, seq: 1).encode(), two = Osmo.subscribeToStatus(seq: 2).encode()
        var assembler = OsmoFrameAssembler()
        var stream: [UInt8] = [0x00, 0xAA, 0x01] // junk, including a stray start byte
        stream += one
        stream += two
        XCTAssertEqual(assembler.feed(Array(stream[0..<10])), [])
        let frames = assembler.feed(Array(stream[10...]))
        XCTAssertEqual(frames.map(\.seq), [1, 2])
    }

    func testModels() {
        XCTAssertEqual(OsmoModel(manufacturerData: [0xAA, 0x08, 0x21, 0x00, 0xFA]), .pocket4)
        XCTAssertEqual(OsmoModel(manufacturerData: [0xAA, 0x08, 0x18, 0x00, 0xFA, 0x0C, 0x9A, 0xE6, 0xA0, 0x97, 0x56, 0x00]),
                       .action6)
        // Moblin's Pocket 4 Pro advertisement.
        XCTAssertEqual(OsmoModel(manufacturerData: [0xAA, 0x08, 0x00, 0x00, 0x00, 0xCF, 0x00, 0x04,
                                                    0x76, 0xEA, 0x8B, 0x20, 0xDA, 0x00, 0x00, 0x10]), .pocket4Pro)
        XCTAssertFalse(OsmoModel.isDJI(manufacturerData: [0x2D, 0x01, 0x03, 0x00]))
    }

    func testDUMLRoundTrip() throws {
        let frame = DUMLFrame(target: 0x0702, id: 0x8092, type: 0x45_0740, payload: Array("mbln".utf8))
        let bytes = frame.encode()
        XCTAssertEqual(bytes.count, 17)
        XCTAssertEqual(try DUMLFrame(decoding: bytes), frame)
        XCTAssertEqual(frame.cmdSet, 0x07)
        XCTAssertEqual(frame.cmdID, 0x45)
        var broken = bytes
        broken[12] ^= 1
        XCTAssertThrowsError(try DUMLFrame(decoding: broken))
    }

    /// A recenter command that a DJI RS gimbal accepted over BLE (the dji-bte Ronin library), so
    /// both DUML CRCs are checked against real hardware.
    func testDUMLMatchesRoninGimbal() throws {
        let bytes: [UInt8] = [0x55, 0x0F, 0x04, 0xA2, 0x02, 0x04, 0x00, 0x00, 0x40, 0x04, 0x4C, 0xFE, 0x01, 0x97, 0x6E]
        let frame = try DUMLFrame(decoding: bytes)
        XCTAssertEqual(frame.target, 0x0402)
        XCTAssertEqual(frame.cmdSet, 0x04)
        XCTAssertEqual(frame.cmdID, 0x4C)
        XCTAssertEqual(frame.payload, [0xFE, 0x01])
        XCTAssertEqual(frame.encode(), bytes)
    }

    func testDUMLPairAndAssembler() throws {
        let pair = DUML.pair(pin: "mbln")
        XCTAssertEqual(pair.payload.count, 33 + 1 + 4)
        let bytes = pair.encode()
        var assembler = DUMLFrameAssembler()
        XCTAssertEqual(assembler.feed([0x00, 0x55] + Array(bytes[0..<5])), [])
        XCTAssertEqual(assembler.feed(Array(bytes[5...])), [pair])
        let answer = DUMLFrame(target: 0x0207, id: DUML.pairID, type: 0x45_07C0, payload: [0, 1])
        XCTAssertEqual(DUML.pairAnswer(answer), .paired)
        XCTAssertEqual(assembler.feed(answer.encode() + answer.encode()), [answer, answer])
    }
}

final class DUMLCameraStateTests: XCTestCase {
    func testFoldsPocketPushes() {
        var state = DUMLCameraState()
        XCTAssertNil(state.status)
        var info = [UInt8](repeating: 0, count: 0x16)
        info[0] = 0x81 // recording (0x41 is "starting")
        info[4] = 1 // video
        info[0x11] = 0x2C; info[0x12] = 0x01 // 300 s left
        XCTAssertTrue(state.apply(DUMLFrame(target: 0x0201, id: 1, type: 0x80_0200, payload: info)))
        var shot = [UInt8](repeating: 0, count: 0x20)
        shot[0x0D] = 16; shot[0x0E] = 1
        XCTAssertTrue(state.apply(DUMLFrame(target: 0x0201, id: 2, type: 0x81_0200, payload: shot)))
        var battery = [UInt8](repeating: 0, count: 21)
        battery[20] = 77
        XCTAssertTrue(state.apply(DUMLFrame(target: 0x020D, id: 3, type: 0x02_0D00, payload: battery)))
        XCTAssertFalse(state.apply(DUMLFrame(target: 0x020D, id: 4, type: 0x02_0D00, payload: battery)))
        // A reply to our own record command must not count as a state push.
        XCTAssertFalse(state.apply(DUMLFrame(target: 0x0201, id: 5, type: 0x80_0280, payload: [UInt8](repeating: 0, count: 0x16))))

        let status = state.status
        XCTAssertEqual(status?.isRecording, true)
        XCTAssertEqual(status?.modeName, "Video")
        XCTAssertEqual(status?.framesPerSecond, 24)
        XCTAssertEqual(status?.resolutionName, "4K 16:9")
        XCTAssertEqual(status?.battery, 77)
        XCTAssertEqual(status?.remainingSeconds, 300)
    }

    func testRecordCommandMatchesNod() {
        // Over BLE, from the app (0x02) to the Pocket's processor (0x08): camera set 0x02, id 0x02.
        let frame = DUML.record(start: true, id: 7)
        XCTAssertEqual(Array(frame.encode()[4...5]), [0x02, 0x08])
        XCTAssertEqual(frame.cmdSet, 0x02)
        XCTAssertEqual(frame.cmdID, 0x02)
        XCTAssertEqual(frame.payload, [1])
        XCTAssertTrue(DUML.isRecordReply(DUMLFrame(target: 0x0201, id: 7, type: 0x02_02C0, payload: [0])))
    }
}

final class DUMLLongFrameTests: XCTestCase {
    func testLongFramesUseTenBitLength() throws {
        let frame = DUMLFrame(target: 0x0201, id: 9, type: 0x80_0200, payload: [UInt8](repeating: 7, count: 300))
        let bytes = frame.encode()
        XCTAssertEqual(bytes.count, 313)
        XCTAssertEqual(bytes[1], UInt8(313 & 0xFF))
        XCTAssertEqual(bytes[2], 0x04 | 0x01)
        XCTAssertEqual(try DUMLFrame(decoding: bytes), frame)
        var assembler = DUMLFrameAssembler()
        XCTAssertEqual(assembler.feed(bytes), [frame])
    }
}

final class DJIDatalinkTests: XCTestCase {
    func testHeaderAndChecksum() {
        let frame = DJIDatalink.frame(kind: DJIDatalink.Kind.handshake, session: 0x1234, seq: 0,
                                      body: DJIDatalink.handshake(seed: 0xABC8))
        XCTAssertEqual(frame.count, 8 + 40)
        XCTAssertEqual(Bytes.u16(frame, 0), 0x8000 | 48)
        XCTAssertEqual(frame[7], frame[0..<7].reduce(0, ^))
        XCTAssertEqual(Array(frame[8...9]), [0xC8, 0xAB])
    }

    func testFindsDUMLInsideACommandDatagram() {
        let record = DUML.record(start: true, id: 0x40, target: DUML.wifiCameraTarget)
        let body = DJIDatalink.command(seq: 0x40, message: 3, duml: record.encode())
        XCTAssertEqual(body.count, 12 + 14)
        XCTAssertEqual(DJIDatalink.frames(in: body[...]), [record])
    }

    func testStationModeMessages() {
        let join = DUML.joinWiFi(ssid: "Home", password: "secret", id: 5)
        XCTAssertEqual(join.payload, [4] + Array("Home".utf8) + [6] + Array("secret".utf8))
        XCTAssertEqual(join.cmdSet, 0x07)
        XCTAssertEqual(join.cmdID, 0x47)
        XCTAssertEqual(DUML.stationMode(true, id: 1).payload, [1])
        XCTAssertEqual(DUML.stationMode(true, id: 1).cmdID, 0x48)
    }
}

final class DUMLPairBusyTests: XCTestCase {
    func testBusyAnswer() {
        let busy = DUMLFrame(target: 0x0207, id: DUML.pairID, type: 0x45_07C0, payload: [0, 6])
        XCTAssertEqual(DUML.pairAnswer(busy), .busy)
    }
}
