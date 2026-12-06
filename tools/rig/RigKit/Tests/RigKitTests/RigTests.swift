import XCTest
@testable import RigKit

final class SonyRemoteTests: XCTestCase {
    func testRecordingNotifications() {
        XCTAssertEqual(SonyRemote.Event([0x02, 0xD5, 0x20]), .recording(true))
        XCTAssertEqual(SonyRemote.Event([0x02, 0xD5, 0x00]), .recording(false))
        XCTAssertEqual(SonyRemote.Event([0x02, 0x3F, 0x20]), .focus(acquired: true))
        XCTAssertEqual(SonyRemote.Event([0x01]), .other([0x01]))
    }

    func testZoomSpeedIsClamped() {
        XCTAssertEqual(SonyRemote.zoomTele(speed: 0x00), [0x02, 0x45, 0x10])
        XCTAssertEqual(SonyRemote.zoomWide(speed: 0xFF), [0x02, 0x47, 0x8F])
    }

    func testAdvertisement() {
        // freemote's example: pairing open, remote on.
        let open = SonyAdvertisement(manufacturerData: [0x2D, 0x01, 0x03, 0x00, 0x64, 0x00, 0x45, 0x31, 0x22, 0xEF, 0x00])
        XCTAssertEqual(open?.pairingOpen, true)
        XCTAssertEqual(open?.remoteEnabled, true)
        let closed = SonyAdvertisement(manufacturerData: [0x2D, 0x01, 0x03, 0x00, 0x64, 0x00, 0x45, 0x31, 0x22, 0xAF, 0x00])
        XCTAssertEqual(closed?.pairingOpen, false)
        XCTAssertNil(SonyAdvertisement(manufacturerData: [0xAA, 0x08, 0x21, 0x00]))
    }
}

final class ZoomRockerTests: XCTestCase {
    func testCentreDoesNothing() {
        var rocker = ZoomRocker()
        XCTAssertEqual(rocker.move(to: 0.05), [])
    }

    func testPushReleaseAndReverse() {
        var rocker = ZoomRocker(deadZone: 0.1, levels: 4, curve: 1)
        XCTAssertEqual(rocker.move(to: 0.2), [SonyRemote.zoomTele(speed: 0x10)])
        XCTAssertEqual(rocker.move(to: 0.21), []) // same level: nothing new to send
        XCTAssertEqual(rocker.move(to: 1.0), [SonyRemote.zoomTele(speed: 0x8F)])
        XCTAssertEqual(rocker.move(to: -1.0), [SonyRemote.zoomTeleStop, SonyRemote.zoomWide(speed: 0x8F)])
        XCTAssertEqual(rocker.release(), [SonyRemote.zoomWideStop])
        XCTAssertEqual(rocker.release(), [])
    }
}

final class RecordRelayTests: XCTestCase {
    let t0 = Date(timeIntervalSince1970: 0)

    func testFollowsTheSony() {
        var relay = RecordRelay()
        XCTAssertEqual(relay.sony(recording: false, at: t0), [])
        XCTAssertEqual(relay.pocket(recording: false, at: t0), [])
        XCTAssertEqual(relay.sony(recording: true, at: t0), [.startPocket])
        XCTAssertEqual(relay.pocket(recording: true, at: t0 + 0.4), [])
        XCTAssertEqual(relay.sony(recording: false, at: t0 + 10), [.stopPocket])
    }

    func testDoesNothingOnFirstReport() {
        var relay = RecordRelay()
        _ = relay.pocket(recording: false, at: t0)
        // Connected mid-take: an alert later, but no command.
        XCTAssertEqual(relay.sony(recording: true, at: t0), [])
    }

    func testRetriesThenAlerts() {
        var relay = RecordRelay(retryAfter: 1.5, alertAfter: 3)
        _ = relay.sony(recording: false, at: t0)
        _ = relay.pocket(recording: false, at: t0)
        XCTAssertEqual(relay.sony(recording: true, at: t0), [.startPocket])
        XCTAssertEqual(relay.tick(at: t0 + 1), [])
        XCTAssertEqual(relay.tick(at: t0 + 1.6), [.startPocket])
        XCTAssertEqual(relay.tick(at: t0 + 2), [])
        XCTAssertEqual(relay.tick(at: t0 + 3.1), [.alert("The Sony is recording and the Pocket isn't")])
        XCTAssertEqual(relay.pocket(recording: true, at: t0 + 4), [.clearAlert])
    }

    func testDisabledSendsNothing() {
        var relay = RecordRelay(enabled: false)
        _ = relay.sony(recording: false, at: t0)
        _ = relay.pocket(recording: false, at: t0)
        XCTAssertEqual(relay.sony(recording: true, at: t0), [])
        XCTAssertEqual(relay.tick(at: t0 + 10), [])
    }
}

final class SonyPTPTests: XCTestCase {
    /// One property, frame rate (a UInt16), currently 30p, with 60p, 30p and 24p offered.
    func testParsesPropertyList() throws {
        var data: [UInt8] = Bytes.u32(1) // one property
        data += Bytes.u32(0)
        data += Bytes.u16(SonyCode.frameRate)
        data += Bytes.u16(4) // UInt16
        data += [1, 1] // settable, enabled
        data += Bytes.u16(3) // default 60p
        data += Bytes.u16(5) // current 30p
        data.append(2) // a list of choices
        data += Bytes.u16(3) // three of them
        for choice: UInt16 in [3, 5, 7] { data += Bytes.u16(choice) }
        let properties = try SonyPTP.parseProperties(data)
        XCTAssertEqual(properties[SonyCode.frameRate]?.value, 5)
        XCTAssertEqual(properties[SonyCode.frameRate]?.choices, [3, 5, 7])
        XCTAssertEqual(SonyValues.describe(SonyCode.frameRate, 5), "30p")
    }

    func testRejectsTruncatedList() {
        XCTAssertThrowsError(try SonyPTP.parseProperties(Bytes.u32(1) + Bytes.u32(0) + [0x86, 0xD2]))
    }

    func testOpenSendsHandshake() throws {
        let fake = FakeChannels()
        // Init command ack: connection number, guid, then the model name in UTF-16.
        var ack: [UInt8] = Bytes.u32(1) // connection number
        ack += [UInt8](repeating: 0, count: 16) // the camera's GUID
        for unit in "ILCE-7M5".utf16 { ack += Bytes.u16(unit) }
        ack += [0, 0]
        fake.queue(0, kind: 2, body: ack)
        fake.queue(1, kind: 4, body: [])
        for _ in 0..<7 { fake.queue(0, kind: 7, body: Bytes.u16(SonyPTP.ok) + Bytes.u32(0)) } // device info, session, 5 SDIO steps
        // The settings read: one data packet then the response.
        fake.queue(0, kind: 12, body: Bytes.u32(8) + Bytes.u32(0) + Bytes.u32(0)) // transaction, then an empty list
        fake.queue(0, kind: 7, body: Bytes.u16(SonyPTP.ok))
        let session = SonyPTPSession(channels: fake)
        try session.open()
        XCTAssertEqual(session.model, "a7 V")
        let eventRequest = try XCTUnwrap(fake.written[1]?.first)
        XCTAssertEqual(Bytes.u32(eventRequest, 4), 3) // init event request
    }
}

/// Plays back scripted packets and records what was written.
final class FakeChannels: PTPIPChannels {
    private var incoming: [Int: [UInt8]] = [0: [], 1: []]
    var written: [Int: [[UInt8]]] = [0: [], 1: []]

    func queue(_ channel: Int, kind: UInt32, body: [UInt8]) {
        incoming[channel, default: []] += Bytes.u32(UInt32(8 + body.count)) + Bytes.u32(kind) + body
    }

    func read(_ channel: Int, count: Int, timeoutMs: Int) throws -> [UInt8] {
        guard let buffer = incoming[channel], buffer.count >= count else { throw PTPError("fake ran dry on \(channel)") }
        incoming[channel] = Array(buffer.dropFirst(count))
        return Array(buffer.prefix(count))
    }

    func readAvailable(_ channel: Int) throws -> [UInt8] {
        let buffer = incoming[channel] ?? []
        incoming[channel] = []
        return buffer
    }

    func write(_ channel: Int, _ bytes: [UInt8]) throws {
        written[channel, default: []].append(bytes)
    }
}
