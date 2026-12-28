import XCTest
@testable import PrfectApp

final class AddCredentialTests: XCTestCase {
    func testOAuthDescribesWhatTheToolReceives() {
        var entry = CatalogEntry(id: 4, name: "Cloudflare", hosts: ["api.cloudflare.com"],
                                 env: "CLOUDFLARE_API_TOKEN", sign: "oauth",
                                 base_url_env: "CLOUDFLARE_API_BASE_URL")
        XCTAssertEqual(entry.lentAs, "A placeholder and a local base URL")
        entry.base_url_env = nil
        XCTAssertEqual(entry.lentAs, "A placeholder")
        entry.env = nil
        XCTAssertEqual(entry.lentAs, "No credentials")
    }

    @MainActor
    func testWranglerPreferred() async throws {
        let data = Data(#"{"wrangler":true,"presets":[],"github":{},"aws":{},"google":{}}"#.utf8)
        let sources = try JSONDecoder().decode(AddSources.self, from: data)
        let finding = AuditStore.Finding(area: "keychain", where: "Cloudflare · work", what: "token",
            move: "prfect add cloudflare --from-keychain Cloudflare --keychain-account work", lends: true)
        XCTAssertEqual(FoundItem.from([finding], sources: sources).map(\.source), [.wrangler])
        let draft = CredDraft()
        draft.reset(.cloudflare, sources: sources)
        XCTAssertNil(draft.problem(sources))
        XCTAssertEqual(draft.command.args, ["add", "cloudflare", "--from-wrangler"])
        XCTAssertNil(draft.command.stdin)
        draft.source = .paste
        XCTAssertNotNil(draft.problem(sources))
    }

    @MainActor
    func testKeychainUsesExactItem() async throws {
        let command = #"prfect add openai --from-keychain 'OpenAI API Token' --keychain-account 'Pat'\''s Mac'"#
        let item = try XCTUnwrap(FoundItem.parse(command, sources: nil))
        let draft = CredDraft()
        draft.reset(item.kind, source: item.source, sources: nil)
        XCTAssertNil(draft.problem(nil))
        XCTAssertEqual(draft.command.args, ["add", "openai", "--from-keychain", "OpenAI API Token", "--keychain-account", "Pat's Mac"])
        XCTAssertNil(draft.command.stdin)
    }
}
