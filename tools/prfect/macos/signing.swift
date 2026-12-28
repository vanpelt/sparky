// Run by build.sh before touching build/. Resolve to a unique certificate
// fingerprint so codesign uses exactly the identity that passed these checks.
import Foundation
import CryptoKit

func fail(_ message: String) -> Never {
    FileHandle.standardError.write(Data("Signing: \(message)\n".utf8))
    exit(1)
}

func security(_ args: [String]) -> Data {
    let task = Process(), pipe = Pipe()
    task.executableURL = URL(fileURLWithPath: "/usr/bin/security")
    task.arguments = args
    task.standardOutput = pipe
    do { try task.run() } catch { fail(error.localizedDescription) }
    let data = pipe.fileHandleForReading.readDataToEndOfFile()
    task.waitUntilExit()
    guard task.terminationStatus == 0 else { fail("security \(args[0]) failed") }
    return data
}

let env = ProcessInfo.processInfo.environment
let requested = env["PRFECT_SIGN_ID"] ?? ""
let notarize = CommandLine.arguments[1] == "yes"
let keychain = env["PRFECT_SIGN_KEYCHAIN"] ?? ""
let args = ["find-identity", "-v", "-p", "codesigning"] + (keychain.isEmpty ? [] : [keychain])
let listing = String(decoding: security(args), as: UTF8.self)
let identities = listing.split(separator: "\n").compactMap { line -> (hash: String, name: String)? in
    let fields = line.split(separator: "\"")
    guard fields.count >= 2, let hash = fields.first?.split(separator: " ").last, hash.count == 40 else { return nil }
    return (String(hash), String(fields[1]))
}
let automatic = requested.isEmpty && !notarize
let candidates = identities.filter {
    if requested.isEmpty {
        return $0.name.hasPrefix(notarize ? "Developer ID Application:" : "Apple Development:")
    }
    return $0.hash == requested.uppercased() || $0.name == requested
}
let override = env["PRFECT_PROFILE"] ?? ""
if requested == "-" || (automatic && candidates.isEmpty) {
    guard !notarize && override.isEmpty else { fail("ad hoc signing cannot use a profile or notarize") }
    print("adhoc\t-")
    exit(0)
}
guard let first = candidates.first else { fail("no matching signing identity with a private key. Check security find-identity -v -p codesigning") }
let release = first.name.hasPrefix("Developer ID Application:")
guard release || first.name.hasPrefix("Apple Development:") else { fail("expected Apple Development or Developer ID Application") }
guard release || !notarize else { fail("notarization needs Developer ID Application") }
let fm = FileManager.default
let local = "prfect-local.provisionprofile"
let dev = "prfect-dev.provisionprofile"
var path = override
if path.isEmpty {
    if release {
        path = keychain.isEmpty && fm.fileExists(atPath: local) ? local : "Resources/prfect-release.provisionprofile"
    } else if fm.fileExists(atPath: dev) {
        path = dev
    }
}

func plist(_ data: Data) -> [String: Any] {
    guard let object = try? PropertyListSerialization.propertyList(from: data, format: nil),
          let dict = object as? [String: Any] else { fail("invalid property list") }
    return dict
}

var matches = candidates
if !path.isEmpty {
    let profile = plist(security(["cms", "-D", "-i", path]))
    guard (profile["Platform"] as? [String])?.contains("OSX") == true else { fail("expected a macOS profile at \(path)") }
    if release && profile["ProvisionsAllDevices"] as? Bool != true { fail("expected a Developer ID profile at \(path)") }
    guard let expiry = profile["ExpirationDate"] as? Date, expiry > Date() else { fail("\(path) is expired or lacks an expiration date") }
    guard let certs = profile["DeveloperCertificates"] as? [Data],
          let grants = profile["Entitlements"] as? [String: Any] else { fail("incomplete profile at \(path)") }
    let allowed = certs.map { cert in
        Insecure.SHA1.hash(data: cert).map { String(format: "%02X", $0) }.joined()
    }
    matches = candidates.filter { allowed.contains($0.hash) }
    guard !matches.isEmpty else {
        fail("\(path) allows \(allowed.joined(separator: ", ")), selected \(candidates.map { $0.hash }.joined(separator: ", ")). Set PRFECT_PROFILE to a matching profile or install \(release ? local : dev) in macos/.")
    }
    guard let data = fm.contents(atPath: "Resources/prfect-vault.entitlements") else { fail("missing vault entitlements") }
    for (key, value) in plist(data) {
        if let exact = value as? String, grants[key] as? String == exact { continue }
        let patterns = grants[key] as? [String] ?? [grants[key] as? String ?? ""]
        guard let values = value as? [String], values.allSatisfy({ item in
            patterns.contains { $0 == item || ($0.hasSuffix("*") && item.hasPrefix($0.dropLast())) }
        }) else { fail("\(path) does not grant \(key) for prfect") }
    }
}
guard automatic || Set(matches.map { $0.hash }).count == 1 else { fail("multiple matching identities. Set PRFECT_SIGN_ID to a certificate fingerprint") }
print("\(release ? "release" : "dev")\t\(matches[0].hash)\t\(path)")
