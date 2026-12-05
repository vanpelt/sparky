import CryptoKit
import Foundation
import LocalAuthentication
import Security

/// Which enclave keys a box is sealed to.
public enum KeyTier: String, CaseIterable, Sendable {
    /// The catalog: names, hosts, variable names. No secret, so no Touch ID:
    /// prfectd gets its list at login without a prompt.
    case catalog
    /// The secrets. The enclave itself requires user presence to use these
    /// keys, unless a context you already authenticated is passed along.
    case secrets
}

/// A pair of Secure Enclave keys (P-256 key agreement, ML-KEM-768) that
/// boxes of one tier are sealed to. The private keys never leave the
/// enclave: what this holds are handles, wrapped by the enclave, useless
/// on any other Mac.
@available(macOS 26.0, *)
struct EnclaveRecipient: BoxRecipient {
    let p256: SecureEnclave.P256.KeyAgreement.PrivateKey
    let mlkem: SecureEnclave.MLKEM768.PrivateKey

    var publicKeys: BoxPublicKeys { BoxPublicKeys(p256: p256.publicKey, mlkem: mlkem.publicKey) }

    func agree(with eph: P256.KeyAgreement.PublicKey) throws -> SharedSecret {
        try p256.sharedSecretFromKeyAgreement(with: eph)
    }

    func decapsulate(_ ct: Data) throws -> SymmetricKey {
        try mlkem.decapsulate(ct)
    }

    static func accessControl(_ tier: KeyTier) throws -> SecAccessControl {
        var flags: SecAccessControlCreateFlags = [.privateKeyUsage]
        if tier == .secrets { flags.insert(.userPresence) }
        var err: Unmanaged<CFError>?
        // AfterFirstUnlock, not WhenUnlocked: the enclave refuses to make an
        // ML-KEM key in the WhenUnlocked class (macOS 27.2: -25308, AKS
        // -536870174), though P-256 takes either. The secrets tier loses
        // nothing: .userPresence asks for you whatever the class. The
        // catalog's keys work while the screen is locked, which a list of
        // names is fine to. Locking the screen still ends every grant (the
        // app calls lockAll).
        guard let ac = SecAccessControlCreateWithFlags(nil, kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly, flags, &err) else {
            throw VaultError.enclave("access control: \(err!.takeRetainedValue())")
        }
        return ac
    }

    static func create(_ tier: KeyTier) throws -> EnclaveRecipient {
        let ac = try accessControl(tier)
        return EnclaveRecipient(
            p256: try SecureEnclave.P256.KeyAgreement.PrivateKey(compactRepresentable: false, accessControl: ac),
            mlkem: try SecureEnclave.MLKEM768.PrivateKey(accessControl: ac))
    }

    /// The handles, opened with context: an authenticated context lets the
    /// enclave use a .userPresence key without asking again.
    static func load(p256 a: Data, mlkem b: Data, context: LAContext?) throws -> EnclaveRecipient {
        EnclaveRecipient(
            p256: try SecureEnclave.P256.KeyAgreement.PrivateKey(dataRepresentation: a, authenticationContext: context),
            mlkem: try SecureEnclave.MLKEM768.PrivateKey(dataRepresentation: b, authenticationContext: context))
    }
}

/// Where the enclave key handles are kept.
///
/// PROTOTYPE: files (0600) in the vault's folder. A handle in a file works
/// for any process of yours that reads it (the enclave still asks for your
/// finger for the secrets tier, but in that process's name). The design
/// keeps them in the data protection keychain under prfect's access group
/// (`QCUUU7QVF7.sh.cvp.prfect`), which only apps signed by our team with
/// that entitlement can use; that needs a provisioning profile, so it comes
/// with native sign-in (docs/VAULT-APP.md, "Signing in natively").
protocol KeyStore {
    func read(_ name: String) throws -> Data?
    func write(_ name: String, _ data: Data) throws
    func removeAll() throws
}

struct FileKeyStore: KeyStore {
    let dir: URL

    func read(_ name: String) throws -> Data? {
        let u = dir.appendingPathComponent(name)
        return FileManager.default.fileExists(atPath: u.path) ? try Data(contentsOf: u) : nil
    }

    func write(_ name: String, _ data: Data) throws {
        try FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true, attributes: [.posixPermissions: 0o700])
        let u = dir.appendingPathComponent(name)
        try data.write(to: u, options: [.atomic])
        try FileManager.default.setAttributes([.posixPermissions: 0o600], ofItemAtPath: u.path)
    }

    func removeAll() throws {
        for tier in KeyTier.allCases {
            for alg in ["p256", "mlkem"] {
                try? FileManager.default.removeItem(at: dir.appendingPathComponent("\(tier.rawValue).\(alg).key"))
            }
        }
    }
}

@available(macOS 26.0, *)
extension KeyStore {
    /// The tier's keys, made the first time.
    func recipient(_ tier: KeyTier, context: LAContext?) throws -> EnclaveRecipient {
        let a = "\(tier.rawValue).p256.key", b = "\(tier.rawValue).mlkem.key"
        if let pa = try read(a), let pb = try read(b) {
            return try EnclaveRecipient.load(p256: pa, mlkem: pb, context: context)
        }
        let r = try EnclaveRecipient.create(tier)
        try write(a, r.p256.dataRepresentation)
        try write(b, r.mlkem.dataRepresentation)
        return try EnclaveRecipient.load(p256: r.p256.dataRepresentation, mlkem: r.mlkem.dataRepresentation, context: context)
    }
}

public enum VaultError: Error, CustomStringConvertible {
    case memory(String), box(String), enclave(String), denied(String), missing(String)

    public var description: String {
        switch self {
        case .memory(let s): return "locked memory: \(s)"
        case .box(let s): return "box: \(s)"
        case .enclave(let s): return "Secure Enclave: \(s)"
        case .denied(let s): return s
        case .missing(let s): return s
        }
    }
}
