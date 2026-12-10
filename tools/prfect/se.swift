// prfect-se: the device key for `prfect login`, kept in the Secure Enclave.
// Embedded in the Go binary (device.go) and compiled with swiftc on first use.
//
// The private key is generated inside the Secure Enclave and never leaves it.
// What we store on disk is CryptoKit's dataRepresentation: an opaque handle
// that only this Mac's Secure Enclave can use. Copying the file to another
// machine gets an attacker nothing.
//
//   prfect-se create [--touchid] [--after-first-unlock]
//                                   -> {"pub": b64, "key": b64}   (pub: x9.63, 65 bytes)
//   prfect-se sign  < {"key": b64, "msg": b64[, "reason": text]}  -> {"sig": b64} (raw r||s, ECDSA P-256 / SHA-256)
//   prfect-se check                 -> exit 0 if this Mac has a Secure Enclave
//   prfect-se biometry              -> exit 0 if Touch ID is available now
//   prfect-se peer  < {"token": b64, "requirement": text}  -> {"identifier": id}, exit 1 if the
//                                     process with that audit token isn't validly signed to the requirement
import CryptoKit
import Foundation
import LocalAuthentication
import Security

func fail(_ msg: String) -> Never {
  FileHandle.standardError.write(Data((msg + "\n").utf8))
  exit(1)
}

func emit(_ obj: [String: String]) {
  let data = try! JSONSerialization.data(withJSONObject: obj)
  FileHandle.standardOutput.write(data)
}

let args = CommandLine.arguments.dropFirst()
guard SecureEnclave.isAvailable else { fail("no Secure Enclave on this machine") }

switch args.first {
case "check":
  exit(0)

case "biometry":
  // Exit 0 if Touch ID is there to use: a Mac mini without a Touch ID
  // keyboard has a Secure Enclave but would ask for the login password,
  // on its own screen (approve.go).
  var err: NSError?
  exit(LAContext().canEvaluatePolicy(.deviceOwnerAuthenticationWithBiometrics, error: &err) ? 0 : 1)

case "create":
  // .privateKeyUsage: the key can sign, but never be exported. --touchid adds
  // a user-presence check to every signature. --after-first-unlock makes a
  // remote key (remotekey.go): it signs while the screen is locked, once
  // someone has unlocked this Mac since it booted. A device key otherwise
  // signs only while the screen is unlocked.
  var flags: SecAccessControlCreateFlags = [.privateKeyUsage]
  if args.contains("--touchid") { flags.insert(.userPresence) }
  let accessible = args.contains("--after-first-unlock")
    ? kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly : kSecAttrAccessibleWhenUnlockedThisDeviceOnly
  var err: Unmanaged<CFError>?
  guard let ac = SecAccessControlCreateWithFlags(nil, accessible, flags, &err) else {
    fail("access control: \(err!.takeRetainedValue())")
  }
  do {
    let key = try SecureEnclave.P256.Signing.PrivateKey(accessControl: ac)
    emit(["pub": key.publicKey.x963Representation.base64EncodedString(),
          "key": key.dataRepresentation.base64EncodedString()])
  } catch { fail("create: \(error)") }

case "sign":
  let input = FileHandle.standardInput.readDataToEndOfFile()
  guard let obj = try? JSONSerialization.jsonObject(with: input) as? [String: String],
        let keyData = Data(base64Encoded: obj["key"] ?? ""),
        let msg = Data(base64Encoded: obj["msg"] ?? "") else { fail("sign: bad input") }
  do {
    let ctx = LAContext()
    // reason: what the Touch ID prompt says ("approve GitHub for 1 hour…").
    ctx.localizedReason = obj["reason"] ?? "sign in to prfect"
    let key = try SecureEnclave.P256.Signing.PrivateKey(dataRepresentation: keyData, authenticationContext: ctx)
    let sig = try key.signature(for: msg)
    emit(["sig": sig.rawRepresentation.base64EncodedString()])
  } catch { fail("sign: \(error)") }

case "peer":
  // Who's on the other end of prfectd's socket (vault.go): the kernel's
  // audit token for the peer (LOCAL_PEERTOKEN), so a reused pid can't stand
  // in for it; its code is checked live, as running, against the requirement.
  let input = FileHandle.standardInput.readDataToEndOfFile()
  guard let obj = try? JSONSerialization.jsonObject(with: input) as? [String: String],
        let token = Data(base64Encoded: obj["token"] ?? ""), token.count == 32,
        let reqText = obj["requirement"] else { fail("peer: bad input") }
  var code: SecCode?
  guard SecCodeCopyGuestWithAttributes(nil, [kSecGuestAttributeAudit: token] as CFDictionary, [], &code) == errSecSuccess,
        let code else { fail("peer: no such process") }
  var req: SecRequirement?
  guard SecRequirementCreateWithString(reqText as CFString, [], &req) == errSecSuccess, let req else { fail("peer: bad requirement") }
  let st = SecCodeCheckValidity(code, SecCSFlags(rawValue: kSecCSStrictValidate), req)
  guard st == errSecSuccess else { fail("peer: not signed as required (\(st))") }
  var stat: SecStaticCode?
  var info: CFDictionary?
  var id = "?"
  if SecCodeCopyStaticCode(code, [], &stat) == errSecSuccess, let stat,
     SecCodeCopySigningInformation(stat, [], &info) == errSecSuccess,
     let d = info as? [String: Any], let i = d[kSecCodeInfoIdentifier as String] as? String { id = i }
  emit(["identifier": id])

default:
  fail("usage: prfect-se create [--touchid] [--after-first-unlock] | sign | check | biometry | peer")
}
