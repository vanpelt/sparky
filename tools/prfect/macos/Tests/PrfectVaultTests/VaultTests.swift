import CryptoKit
import LocalAuthentication
import XCTest
@testable import PrfectVault

/// Software keys in place of the enclave's, for tests that aren't about the
/// enclave itself.
@available(macOS 26.0, *)
struct SoftwareRecipient: BoxRecipient {
    var p256 = P256.KeyAgreement.PrivateKey()
    var mlkem = try! MLKEM768.PrivateKey()
    var publicKeys: BoxPublicKeys { BoxPublicKeys(p256: p256.publicKey, mlkem: mlkem.publicKey) }
    func agree(with eph: P256.KeyAgreement.PublicKey) throws -> SharedSecret { try p256.sharedSecretFromKeyAgreement(with: eph) }
    func decapsulate(_ ct: Data) throws -> SymmetricKey { try mlkem.decapsulate(ct) }
}

/// Counts the Touch ID prompts a test would have shown.
final class FakeTouchID: Authenticator, @unchecked Sendable {
    private let lock = NSLock()
    private var _prompts: [String] = []
    var refuse = false
    var prompts: [String] { lock.withLock { _prompts } }
    func authenticate(reason: String) async throws -> LAContext? {
        lock.withLock { _prompts.append(reason) }
        if refuse { throw VaultError.denied("not approved") }
        return nil
    }
}

func secret(_ s: String) throws -> SecureBuffer { try SecureBuffer(copying: Data(s.utf8)) }
func string(_ b: SecureBuffer) -> String { b.withUnsafeBytes { String(decoding: $0, as: UTF8.self) } }

final class SecureBufferTests: XCTestCase {
    func testHoldsACopy() throws {
        var src = Data("sk-test-123".utf8)
        let b = try SecureBuffer(copying: src)
        src.resetBytes(in: 0 ..< src.count)
        XCTAssertEqual(string(b), "sk-test-123")
        XCTAssertEqual(b.count, 11)
    }

    func testBase64URLMatchesFoundation() throws {
        for n in 0 ..< 70 {
            let bytes = Data((0 ..< n).map { UInt8(($0 * 37 + n) & 255) })
            var out = Data()
            try SecureBuffer(copying: bytes).appendBase64URL(to: &out)
            let want = bytes.base64EncodedString().replacingOccurrences(of: "+", with: "-")
                .replacingOccurrences(of: "/", with: "_").replacingOccurrences(of: "=", with: "")
            XCTAssertEqual(String(decoding: out, as: UTF8.self), want, "\(n) bytes")
        }
    }

    func testEmptyAndLarge() throws {
        XCTAssertEqual(try SecureBuffer(count: 0).count, 0)
        let big = try SecureBuffer(count: 3 * Int(getpagesize()) + 5) // spans pages, still one locked region
        big.withUnsafeMutableBytes { $0[$0.count - 1] = 7 }
        big.withUnsafeBytes { XCTAssertEqual($0[$0.count - 1], 7) }
    }
}

@available(macOS 26.0, *)
final class BoxTests: XCTestCase {
    let aad = Data("prfect/v1/credential/7".utf8)

    func testRoundTrip() throws {
        let r = SoftwareRecipient()
        let box = try Box.seal(try secret("ghp_hunter2"), to: r.publicKeys, aad: aad)
        XCTAssertEqual(box.count, 1 + 65 + 1088 + 12 + 11 + 16)
        XCTAssertEqual(string(try Box.open(box, with: r, aad: aad)), "ghp_hunter2")
    }

    func testRefusesTamperingSwapsAndOtherKeys() throws {
        let r = SoftwareRecipient()
        let box = try Box.seal(try secret("ghp_hunter2"), to: r.publicKeys, aad: aad)
        for i in [1, 70, 1 + 65 + 1088 + 3, box.count - 1] { // ephemeral key, ML-KEM ciphertext, nonce, tag
            var bad = box
            bad[i] ^= 1
            XCTAssertThrowsError(try Box.open(bad, with: r, aad: aad), "a flipped byte at \(i) opened")
        }
        XCTAssertThrowsError(try Box.open(box, with: r, aad: Data("prfect/v1/credential/8".utf8)), "another credential's box opened")
        XCTAssertThrowsError(try Box.open(box, with: SoftwareRecipient(), aad: aad), "another Mac's keys opened it")
        XCTAssertThrowsError(try Box.open(Data([2]) + box.dropFirst(), with: r, aad: aad), "an unknown version opened")
    }

    /// Both halves count: a box whose ML-KEM half was made for other keys
    /// doesn't open, though its P-256 half would.
    func testNeedsBothHalves() throws {
        let r = SoftwareRecipient(), other = SoftwareRecipient()
        let mixed = BoxPublicKeys(p256: r.publicKeys.p256, mlkem: other.publicKeys.mlkem)
        let box = try Box.seal(try secret("x"), to: mixed, aad: aad)
        XCTAssertThrowsError(try Box.open(box, with: r, aad: aad))
    }

    /// The real thing: keys in this Mac's Secure Enclave (the catalog tier,
    /// which doesn't ask for Touch ID, so the test runs unattended).
    func testSecureEnclave() throws {
        try XCTSkipUnless(SecureEnclave.isAvailable, "no Secure Enclave here")
        let r = try EnclaveRecipient.create(.catalog)
        let box = try Box.seal(try secret("from the enclave"), to: r.publicKeys, aad: aad)
        let again = try EnclaveRecipient.load(p256: r.p256.dataRepresentation, mlkem: r.mlkem.dataRepresentation, context: nil)
        XCTAssertEqual(string(try Box.open(box, with: again, aad: aad)), "from the enclave")
        XCTAssertEqual(r.publicKeys.rawRepresentation.count, 1 + 65 + 1184)
    }
}

final class GrantsTests: XCTestCase {
    let t0 = Date(timeIntervalSince1970: 1_800_000_000)

    func testScopes() {
        var g = Grants()
        XCTAssertEqual(g.decide(session: "a", alwaysAsk: false, now: t0), .ask("nothing unlocked for session a"))
        let a = g.add(.session("a"), for: 3600, now: t0)
        XCTAssertEqual(g.decide(session: "a", alwaysAsk: false, now: t0), .open(a))
        XCTAssertEqual(g.decide(session: "b", alwaysAsk: false, now: t0), .ask("nothing unlocked for session b"))
        let d = g.add(.device, for: 600, now: t0)
        XCTAssertEqual(g.decide(session: "b", alwaysAsk: false, now: t0), .open(d))
        XCTAssertEqual(g.decide(session: "a", alwaysAsk: false, now: t0), .open(a), "the longer grant is named")
    }

    func testAlwaysAskWinsOverAnyGrant() {
        var g = Grants()
        _ = g.add(.device, for: 3600, now: t0)
        XCTAssertEqual(g.decide(session: "a", alwaysAsk: true, now: t0), .ask("this secret asks every time"))
    }

    func testExpiryAndRevoke() {
        var g = Grants()
        _ = g.add(.session("a"), for: 60, now: t0)
        XCTAssertEqual(g.decide(session: "a", alwaysAsk: false, now: t0 + 60), .ask("nothing unlocked for session a"), "a grant ends at its deadline")
        XCTAssertFalse(g.expire(now: t0 + 61))
        _ = g.add(.session("a"), for: 60, now: t0)
        _ = g.add(.session("a"), for: 10, now: t0) // unlocking again replaces, it doesn't stack
        XCTAssertEqual(g.all.count, 1)
        XCTAssertEqual(g.all[0].until, t0 + 10)
        g.revoke(.session("a"))
        XCTAssertTrue(g.all.isEmpty)
    }
}

@available(macOS 26.0, *)
final class VaultTests: XCTestCase {
    var dir: URL!
    var clock = Date(timeIntervalSince1970: 1_800_000_000)
    var touch: FakeTouchID!
    var vault: Vault!

    override func setUpWithError() throws {
        dir = FileManager.default.temporaryDirectory.appendingPathComponent("prfect-vault-\(UUID().uuidString)")
        touch = FakeTouchID()
        let keys: [KeyTier: SoftwareRecipient] = [.catalog: SoftwareRecipient(), .secrets: SoftwareRecipient()]
        vault = Vault(directory: dir, authenticator: touch, now: { [unowned self] in clock }) { tier, _ in keys[tier]! }
        try vault.replace([
            (CatalogItem(id: 1, name: "OpenAI", hosts: ["api.openai.com"], env: "OPENAI_API_KEY"), try secret("sk-one")),
            (CatalogItem(id: 2, name: "Prod DB", hosts: ["db.example.com"], alwaysAsk: true), try secret("pg-two")),
        ])
    }

    override func tearDown() { try? FileManager.default.removeItem(at: dir) }

    func testCatalogNeedsNoTouchIDAndHoldsNoSecret() throws {
        XCTAssertEqual(try vault.catalog().map(\.name), ["OpenAI", "Prod DB"])
        XCTAssertTrue(touch.prompts.isEmpty)
        let raw = try Data(contentsOf: dir.appendingPathComponent("catalog.box"))
        XCTAssertNil(raw.range(of: Data("OpenAI".utf8)), "the catalog is sealed on disk")
        for f in try FileManager.default.contentsOfDirectory(atPath: dir.appendingPathComponent("boxes").path) {
            let b = try Data(contentsOf: dir.appendingPathComponent("boxes/\(f)"))
            XCTAssertNil(b.range(of: Data("sk-one".utf8)))
        }
    }

    /// The point of unlocking for a while: one Touch ID, then the session's
    /// requests open without asking, and others' don't.
    func testUnlockASessionForAWhile() async throws {
        let first = try await vault.open(1, session: "rex-a", reason: "lend OpenAI")
        XCTAssertEqual(string(first), "sk-one")
        XCTAssertEqual(touch.prompts.count, 1, "nothing unlocked: it asks")

        try await vault.unlock(.session("rex-a"), for: 3600, reason: "unlock for rex-a")
        XCTAssertEqual(touch.prompts.count, 2)
        for _ in 0 ..< 3 { _ = try await vault.open(1, session: "rex-a", reason: "lend OpenAI") }
        XCTAssertEqual(touch.prompts.count, 2, "within the hour, rex-a asks no more")

        _ = try await vault.open(1, session: "rex-b", reason: "lend OpenAI")
        XCTAssertEqual(touch.prompts.count, 3, "another session still asks")

        _ = try await vault.open(2, session: "rex-a", reason: "lend Prod DB")
        XCTAssertEqual(touch.prompts.count, 4, "a secret marked to always ask, asks")

        clock += 3601
        _ = try await vault.open(1, session: "rex-a", reason: "lend OpenAI")
        XCTAssertEqual(touch.prompts.count, 5, "after the hour it asks again")
        XCTAssertTrue(vault.activeGrants.isEmpty)
    }

    func testDeviceUnlockAndLockingEndsIt() async throws {
        try await vault.unlock(.device, for: 600, reason: "unlock this Mac")
        _ = try await vault.open(1, session: "any", reason: "r")
        _ = try await vault.open(1, session: "other", reason: "r")
        XCTAssertEqual(touch.prompts.count, 1)
        vault.lockAll() // the screen locked
        _ = try await vault.open(1, session: "any", reason: "r")
        XCTAssertEqual(touch.prompts.count, 2)
    }

    func testRefusedTouchIDOpensNothing() async throws {
        touch.refuse = true
        do {
            _ = try await vault.open(1, session: "a", reason: "r")
            XCTFail("opened without approval")
        } catch VaultError.denied {}
        do {
            try await vault.unlock(.device, for: 600, reason: "r")
            XCTFail("unlocked without approval")
        } catch VaultError.denied {}
        XCTAssertTrue(vault.activeGrants.isEmpty)
    }

    /// What a refresh does: boxes your tab sealed (here, the frozen one in
    /// testdata, made by web/crypto.js sealDeviceBox), stored as they are.
    /// Each opens as its own credential and no other; always-ask carries over.
    func testStoresTheTabsBoxes() async throws {
        let r = try SoftwareRecipient.tabVector()
        let keys: [KeyTier: SoftwareRecipient] = [.catalog: SoftwareRecipient(), .secrets: r.recipient]
        let v = Vault(directory: dir, authenticator: touch, now: { [unowned self] in clock }) { tier, _ in keys[tier]! }
        XCTAssertEqual(try v.publicKeys(.secrets).rawRepresentation, r.pub)
        try v.store([(CatalogItem(id: 7, name: "GitHub", hosts: ["api.github.com"]), r.box),
                     (CatalogItem(id: 2, name: "Prod DB", hosts: ["db.example.com"]), r.box)])
        try v.setAlwaysAsk(2, true)
        try v.store([(CatalogItem(id: 7, name: "GitHub", hosts: ["api.github.com"]), r.box),
                     (CatalogItem(id: 2, name: "Prod DB", hosts: ["db.example.com"]), r.box)])
        XCTAssertEqual(try v.catalog().map(\.alwaysAsk), [false, true], "always-ask is this Mac's, kept across a refresh")
        let opened = try await v.open(7, session: "a", reason: "r")
        XCTAssertEqual(string(opened), r.plaintext)
        do {
            _ = try await v.open(2, session: "a", reason: "r")
            XCTFail("credential 7's box opened as credential 2")
        } catch {}
        XCTAssertThrowsError(try v.store([(CatalogItem(id: 3, name: "x", hosts: []), Data([1, 2, 3]))]))
    }

    func testCovering() async throws {
        XCTAssertNil(vault.covering(1, session: "a"))
        try await vault.unlock(.session("a"), for: 3600, reason: "r")
        XCTAssertNotNil(vault.covering(1, session: "a"))
        XCTAssertNil(vault.covering(1, session: "b"))
        XCTAssertNil(vault.covering(2, session: "a"), "Prod DB always asks")
        clock += 3601
        XCTAssertNil(vault.covering(1, session: "a"))
    }

    func testRefreshDropsRemovedAndSweepDropsUnused() async throws {
        try vault.replace([(CatalogItem(id: 1, name: "OpenAI", hosts: ["api.openai.com"]), try secret("sk-new"))])
        XCTAssertEqual(try vault.catalog().map(\.id), [1])
        do {
            _ = try await vault.open(2, session: "a", reason: "r")
            XCTFail("a removed credential opened")
        } catch VaultError.missing {}
        let fresh = try await vault.open(1, session: "a", reason: "r")
        XCTAssertEqual(string(fresh), "sk-new")

        clock += 31 * 86400
        XCTAssertEqual(vault.sweep(), [1], "unused for over 30 days")
        try vault.forget()
        XCTAssertFalse(FileManager.default.fileExists(atPath: dir.path))
    }
}

/// testdata/device-box.json (vault_test.go): fixed keys, and a box the tab's
/// sealDeviceBox made for them, so the Swift and JS sides can't drift apart.
@available(macOS 26.0, *)
struct TabVector {
    let recipient: SoftwareRecipient
    let pub: Data
    let box: Data
    let plaintext: String
}

@available(macOS 26.0, *)
extension SoftwareRecipient {
    static func tabVector() throws -> TabVector {
        let url = URL(fileURLWithPath: #filePath)
            .deletingLastPathComponent().deletingLastPathComponent().deletingLastPathComponent().deletingLastPathComponent()
            .appendingPathComponent("testdata/device-box.json")
        let v = try JSONDecoder().decode([String: String].self, from: Data(contentsOf: url))
        func hex(_ k: String) -> Data {
            let s = Array(v[k]!.utf8)
            return Data(stride(from: 0, to: s.count, by: 2).map { UInt8(String(decoding: s[$0 ..< $0 + 2], as: UTF8.self), radix: 16)! })
        }
        var r = SoftwareRecipient()
        r.p256 = try P256.KeyAgreement.PrivateKey(rawRepresentation: hex("p256_priv"))
        r.mlkem = try MLKEM768.PrivateKey(seedRepresentation: hex("mlkem_seed"), publicKey: nil)
        return TabVector(recipient: r, pub: hex("pub"), box: hex("box"), plaintext: v["plaintext"]!)
    }
}
