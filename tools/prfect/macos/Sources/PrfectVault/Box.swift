import CryptoKit
import Foundation

/// A device box: one credential, sealed to keys only this Mac's Secure
/// Enclave can use (docs/VAULT-APP.md).
///
/// It's a hybrid, as X-Wing is: a P-256 key agreement and an ML-KEM-768
/// encapsulation, both to enclave keys, combined so that opening needs both.
/// CryptoKit's X-Wing HPKE takes software keys only, so the combination is
/// ours:
///
///     ssX = ECDH(eph, P-256 recipient)          enclave key agreement
///     ssM, ctM = ML-KEM-768.encap(recipient)    enclave decapsulation
///     key = HKDF-SHA256(ikm: ssM ‖ ssX,
///                       salt: SHA-256(label ‖ ephX ‖ ctM ‖ pkX ‖ pkM),
///                       info: label)
///     box = 0x01 ‖ ephX (65) ‖ ctM (1088) ‖ AES-256-GCM(key, plaintext, aad)
///
/// Binding both public keys and both ciphertexts into the salt is what
/// X-Wing's combiner does (with SHA3): a box made for one pair of keys
/// can't be opened as if made for another. aad names what's inside (the
/// credential's id and kind), so a box can't be swapped for another's.
enum Box {
    static let version: UInt8 = 1
    static let label = Data("prfect/v1/device-box".utf8)
    static let ephLength = 65      // x9.63 uncompressed P-256
    static let ctLength = 1088     // ML-KEM-768 ciphertext

    /// Seals plaintext to a recipient's public keys. Needs no enclave: the
    /// tab or the CLI could make boxes too, given the Mac's public keys.
    @available(macOS 26.0, *)
    static func seal(_ plaintext: SecureBuffer, to r: BoxPublicKeys, aad: Data) throws -> Data {
        let eph = P256.KeyAgreement.PrivateKey()
        let ssX = try eph.sharedSecretFromKeyAgreement(with: r.p256)
        let enc = try r.mlkem.encapsulate()
        let ephX = eph.publicKey.x963Representation
        let key = try combine(ssM: enc.sharedSecret, ssX: ssX, ephX: ephX, ctM: enc.encapsulated, to: r)
        let sealed = try plaintext.withUnsafeBytes { try AES.GCM.seal($0, using: key, authenticating: aad) }
        guard let combined = sealed.combined else { throw VaultError.box("AES-GCM gave no combined form") }
        var out = Data([version])
        out += ephX
        out += enc.encapsulated
        out += combined
        return out
    }

    /// Opens a box with the recipient's private keys (in the enclave, which
    /// may ask for Touch ID, per the keys' access control and the context).
    @available(macOS 26.0, *)
    static func open(_ box: Data, with r: BoxRecipient, aad: Data) throws -> SecureBuffer {
        let head = 1 + ephLength + ctLength
        guard box.count > head + 12 + 16, box.first == version else { throw VaultError.box("not a version 1 box") }
        let ephX = box.subdata(in: 1 ..< 1 + ephLength)
        let ctM = box.subdata(in: 1 + ephLength ..< head)
        let eph = try P256.KeyAgreement.PublicKey(x963Representation: ephX)
        let ssX = try r.agree(with: eph)
        let ssM = try r.decapsulate(ctM)
        let key = try combine(ssM: ssM, ssX: ssX, ephX: ephX, ctM: ctM, to: r.publicKeys)
        var plain = try AES.GCM.open(AES.GCM.SealedBox(combined: box.subdata(in: head ..< box.count)), using: key, authenticating: aad)
        defer { Wipe.data(&plain) }
        return try SecureBuffer(copying: plain)
    }

    @available(macOS 26.0, *)
    private static func combine(ssM: SymmetricKey, ssX: SharedSecret, ephX: Data, ctM: Data, to r: BoxPublicKeys) throws -> SymmetricKey {
        let ikm = try SecureBuffer(count: 64)
        ikm.withUnsafeMutableBytes { out in
            ssM.withUnsafeBytes { m in out.baseAddress!.copyMemory(from: m.baseAddress!, byteCount: 32) }
            ssX.withUnsafeBytes { x in (out.baseAddress! + 32).copyMemory(from: x.baseAddress!, byteCount: 32) }
        }
        var transcript = SHA256()
        transcript.update(data: label)
        transcript.update(data: ephX)
        transcript.update(data: ctM)
        transcript.update(data: r.p256.x963Representation)
        transcript.update(data: r.mlkem.rawRepresentation)
        let salt = Data(transcript.finalize())
        return ikm.withUnsafeBytes { bytes in
            HKDF<SHA256>.deriveKey(inputKeyMaterial: SymmetricKey(data: bytes), salt: salt, info: label, outputByteCount: 32)
        }
    }
}

/// The public half of a box recipient: what sealing needs.
@available(macOS 26.0, *)
public struct BoxPublicKeys {
    public let p256: P256.KeyAgreement.PublicKey
    public let mlkem: MLKEM768.PublicKey

    /// The form other devices would get it in (the tab, the CLI), vouched
    /// for by this Mac's device key: 0x01 ‖ P-256 x963 ‖ ML-KEM-768 raw.
    public var rawRepresentation: Data {
        var d = Data([1])
        d += p256.x963Representation
        d += mlkem.rawRepresentation
        return d
    }
}

/// What can open a box: two private keys, in the enclave or (tests only)
/// in software.
@available(macOS 26.0, *)
protocol BoxRecipient {
    var publicKeys: BoxPublicKeys { get }
    func agree(with eph: P256.KeyAgreement.PublicKey) throws -> SharedSecret
    func decapsulate(_ ct: Data) throws -> SymmetricKey
}
