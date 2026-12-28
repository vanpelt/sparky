import XCTest
@testable import PrfectApp

final class HookTests: XCTestCase {
    @MainActor
    func testSetupPrompt() async throws {
        let data = Data(#"{"skill":{"installed":true,"partial":false,"path":"skill"},"claude":{"installed":false,"partial":true,"path":"settings"}}"#.utf8)
        var items = try JSONDecoder().decode([String: HookStatus].self, from: data)
        XCTAssertFalse(HookStore.needsSetup([:]))
        XCTAssertTrue(HookStore.needsSetup(items))
        for name in ["codex", "claude", "zsh", "bash"] {
            items[name] = HookStatus(installed: true, partial: false, path: name, problem: nil)
            XCTAssertFalse(HookStore.needsSetup(items))
            items[name] = nil
        }
    }
}
