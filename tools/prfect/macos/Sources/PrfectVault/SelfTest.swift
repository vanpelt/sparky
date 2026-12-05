import CryptoKit
import Foundation

/// `PrfectApp --vault-selftest`: checks, inside the signed app, what tests
/// can't (they aren't signed with the profile): the enclave keys go into
/// prfect's keychain group and come back, and a box sealed to them opens.
/// Uses the catalog tier (no Touch ID) and a throwaway service name.
@available(macOS 26.0, *)
public enum VaultSelfTest {
    public static func run() -> Bool {
        let store = KeychainKeyStore(service: "sh.cvp.prfect.vault.selftest")
        defer { try? store.removeAll() }
        do {
            let r = try store.recipient(.catalog, context: nil)
            let again = try store.recipient(.catalog, context: nil) // read back from the keychain
            guard again.publicKeys.rawRepresentation == r.publicKeys.rawRepresentation else {
                print("FAIL: the keys read back aren't the ones written"); return false
            }
            let aad = Data("prfect/v1/selftest".utf8)
            let box = try Box.seal(try SecureBuffer(copying: Data("hello from the vault".utf8)), to: r.publicKeys, aad: aad)
            let plain = try Box.open(box, with: again, aad: aad)
            let ok = plain.withUnsafeBytes { String(decoding: $0, as: UTF8.self) } == "hello from the vault"
            print(ok ? "ok: enclave keys in keychain group \(KeychainKeyStore.accessGroup); a box sealed to them opened" : "FAIL: the box opened to the wrong bytes")
            return ok
        } catch {
            print("FAIL: \(error)")
            return false
        }
    }
}
