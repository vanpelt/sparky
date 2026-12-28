import XCTest
@testable import PrfectApp

final class RemoteHostTests: XCTestCase {
    func testTerminalColors() {
        XCTAssertEqual(Remotes.statusText("  \u{1b}[32m✓\u{1b}[m signed\r"), "✓ signed")
        XCTAssertEqual(Remotes.statusText("\u{1b}[1;31m✗\u{1b}[0m error [42]"), "✗ error [42]")
    }

    @MainActor
    func testRemoteCatalogWithoutLocalDaemon() async throws {
        let local = Daemon()
        let remote = Daemon(host: "home-lab")
        remote.connected = true
        let data = Data(#"{"version":"test","pid":123,"server":"https://example.org","ready":true,"strict":true,"sessions":[],"events":[],"catalog":[{"id":3,"name":"GitHub","hosts":["api.github.com"]}]}"#.utf8)
        remote.snapshot = try JSONDecoder().decode(Snapshot.self, from: data)
        XCTAssertTrue(CredentialsView.source(local: local, following: [remote], selected: nil) === remote)
        local.connected = true
        local.snapshot = remote.snapshot
        XCTAssertTrue(CredentialsView.source(local: local, following: [remote], selected: remote.place) === remote)
        XCTAssertTrue(CredentialsView.source(local: local, following: [], selected: remote.place) === local)
        XCTAssertNotEqual(SessionRef(host: nil, key: "work"), SessionRef(host: remote.host, key: "work"))
    }
}
