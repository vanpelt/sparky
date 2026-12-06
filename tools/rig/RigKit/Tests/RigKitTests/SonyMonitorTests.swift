@testable import RigKit
import XCTest

/// A camera that answers every operation with OK and remembers what it was sent.
private final class OKCamera: PTPIPChannels {
    var written: [[UInt8]] = []
    private var inbox: [UInt8] = []

    func read(_ channel: Int, count: Int, timeoutMs: Int) throws -> [UInt8] {
        if inbox.isEmpty { inbox = Self.packet(7, Bytes.u16(SonyPTP.ok) + Bytes.u32(1)) }
        let out = Array(inbox.prefix(count))
        inbox.removeFirst(out.count)
        return out
    }

    func readAvailable(_ channel: Int) throws -> [UInt8] { [] }

    func write(_ channel: Int, _ bytes: [UInt8]) throws { written.append(bytes) }

    static func packet(_ kind: UInt32, _ body: [UInt8]) -> [UInt8] {
        Bytes.u32(UInt32(8 + body.count)) + Bytes.u32(kind) + body
    }
}

final class SonyMonitorTests: XCTestCase {
    func testTouchPointIsOnTheCamerasGrid() {
        XCTAssertEqual(SonyTouch.point(x: 0, y: 0), 0)
        XCTAssertEqual(SonyTouch.point(x: 1, y: 1), 639 << 16 | 479)
        XCTAssertEqual(SonyTouch.point(x: 0.5, y: 0.5), 320 << 16 | 240)
        XCTAssertEqual(SonyTouch.point(x: -1, y: 2), 479, "clamped to the picture")
    }

    func testTouchFocusSendsTheTouchButtonWithThePoint() throws {
        let channels = OKCamera()
        let session = SonyPTPSession(channels: channels)
        XCTAssertEqual(try session.touchFocus(x: 1, y: 0), SonyPTP.ok)
        XCTAssertEqual(channels.written.count, 3, "request, start data, end data")
        let request = channels.written[0]
        XCTAssertEqual(Bytes.u32(request, 4), 6, "operation request")
        XCTAssertEqual(Bytes.u32(request, 8), 2, "with data out")
        XCTAssertEqual(Bytes.u16(request, 12), 0x9207)
        XCTAssertEqual(Bytes.u32(request, 18), UInt32(SonyCode.touch))
        let end = channels.written[2]
        XCTAssertEqual(Bytes.u32(end, 4), 12, "end data")
        XCTAssertEqual(Array(end[12...]), Bytes.u32(639 << 16))
    }

    func testFocusStepIsASignedShort() throws {
        let channels = OKCamera()
        let session = SonyPTPSession(channels: channels)
        try session.focusStep(-20)
        XCTAssertEqual(Array(channels.written[2][12...]), [0xF9, 0xFF], "-7, clamped")
    }

    func testLiveViewJPEGFromHeader() {
        let jpeg: [UInt8] = [0xFF, 0xD8, 1, 2, 0xFF, 0xD9]
        // A header that points past a decoy start marker in its own bytes.
        var data = Bytes.u32(16) + Bytes.u32(UInt32(jpeg.count)) + [0xFF, 0xD8, 0, 0, 0, 0, 0, 0]
        data += jpeg + [0, 0]
        XCTAssertEqual(SonyLiveView.jpeg(data).map(Array.init), jpeg)
    }

    func testLiveViewJPEGBySearchingWhenTheHeaderIsOdd() {
        let data: [UInt8] = [9, 9, 9, 9, 9, 9, 9, 9, 0xFF, 0xD8, 7]
        XCTAssertEqual(SonyLiveView.jpeg(data).map(Array.init), [0xFF, 0xD8, 7])
        XCTAssertNil(SonyLiveView.jpeg([1, 2, 3]))
    }

    func testValueNames() {
        XCTAssertEqual(SonyValues.describe(SonyCode.shutter, 1 << 16 | 50), "1/50")
        XCTAssertEqual(SonyValues.describe(SonyCode.shutter, 20 << 16 | 10), "2\"")
        XCTAssertEqual(SonyValues.describe(SonyCode.shutter, 3 << 16 | 10), "0.3\"")
        XCTAssertEqual(SonyValues.describe(SonyCode.aperture, 400), "f/4")
        XCTAssertEqual(SonyValues.describe(SonyCode.aperture, 560), "f/5.6")
        XCTAssertEqual(SonyValues.describe(SonyCode.iso, 800), "800")
        XCTAssertEqual(SonyValues.describe(SonyCode.iso, 0x1FF_FFFF), "Auto")
        XCTAssertEqual(SonyValues.describe(SonyCode.exposure, -700), "-0.7")
        XCTAssertEqual(SonyValues.describe(SonyCode.exposure, 0), "±0")
        XCTAssertEqual(SonyValues.describe(SonyCode.focusMode, 0x8004), "AF-C")
        XCTAssertEqual(SonyValues.describe(SonyCode.cardTime, 5_400), "1h 30m")
    }

    func testMovieModes() {
        XCTAssertTrue(SonyValues.isMovieMode(0x78053), "Movie M, with its group number")
        XCTAssertFalse(SonyValues.isMovieMode(1), "M on the photo side")
        XCTAssertFalse(SonyValues.isMovieMode(0x8070))
    }
}
