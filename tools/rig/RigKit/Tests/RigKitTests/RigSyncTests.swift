@testable import RigKit
import XCTest

final class RigSyncTests: XCTestCase {
    private func sony(fps: Int64, choices: [Int64] = [3, 5, 7], format: Int64 = 0xB) -> [UInt16: SonyProperty] {
        [SonyCode.frameRate: SonyProperty(code: SonyCode.frameRate, value: fps, choices: choices),
         SonyCode.movieFormat: SonyProperty(code: SonyCode.movieFormat, value: format)]
    }

    /// fpsIndex 1 = 24, 3 = 30; resolution 16 = 4K 16:9, 109 = 4K 9:16, 10 = 1080p.
    private func pocket(fps: UInt8, resolution: UInt8 = 16) -> OsmoStatus {
        OsmoStatus(mode: 0x01, status: 0x01, resolution: resolution, fpsIndex: fps)
    }

    func testMatchingFrameRateIsInSync() {
        let rows = RigSync.rows(sony: sony(fps: 7), pocket: pocket(fps: 1))
        XCTAssertEqual(rows.first?.state, .match)
        XCTAssertEqual(rows.first?.sony, "24p")
        XCTAssertTrue(RigSync.drift(rows).isEmpty)
    }

    func testDifferentFrameRateOffersToMoveTheSony() {
        let rows = RigSync.rows(sony: sony(fps: 7), pocket: pocket(fps: 3))
        let fps = rows[0]
        XCTAssertEqual(fps.state, .differ)
        XCTAssertEqual(fps.fix, RigSync.Fix(code: SonyCode.frameRate, value: 5, label: "30p"))
        XCTAssertEqual(RigSync.drift(rows).map(\.id), ["fps"])
    }

    func testNoFixWhenTheSonyCantShootThatRate() {
        let fps = RigSync.rows(sony: sony(fps: 7, choices: [7]), pocket: pocket(fps: 3))[0]
        XCTAssertNil(fps.fix)
        XCTAssertEqual(fps.hint, "The a7 V can't shoot 30p here. Set the Pocket to 24p on its screen.")
    }

    func testResolutionAndFramingDifferWithoutDrift() {
        let rows = RigSync.rows(sony: sony(fps: 7), pocket: pocket(fps: 1, resolution: 66))
        XCTAssertEqual(rows[1].state, .differ) // 4K vs HD
        XCTAssertEqual(rows[2].pocket, "9:16")
        XCTAssertEqual(rows[2].hint, "The Pocket is shooting vertical.")
        XCTAssertTrue(RigSync.drift(rows).isEmpty)
    }

    func testUnknownUntilBothReport() {
        let rows = RigSync.rows(sony: [:], pocket: pocket(fps: 1))
        XCTAssertEqual(rows.map(\.state), [.unknown, .unknown, .match])
        XCTAssertEqual(rows[0].pocket, "24p")
        XCTAssertNil(rows[0].sony)
    }
}
