import CoreLocation
import CoreWLAN
import Foundation

/// Finding and joining the camera's Wi-Fi network.
///
/// macOS only reveals network names to apps with Location access, so the
/// friendly path (spot the Pocket's network and offer to switch) needs that
/// permission. Without it Nod falls back to waiting for you to switch yourself.
enum WiFi {
    enum JoinResult: Equatable {
        case joined
        case notFound            // the access point isn't up (yet)
        case needsPassword       // not in the keychain, or the one we have is wrong
        case failed(String)
    }

    private static var interface: CWInterface? { CWWiFiClient.shared().interface() }

    static func looksLikeCamera(_ ssid: String) -> Bool {
        let name = ssid.lowercased()
        return name.hasPrefix("osmo") || name.hasPrefix("dji") || name.contains("pocket")
    }

    /// Names of nearby networks that look like a DJI camera, strongest first. Blocks while scanning.
    static func cameraNetworks() -> [String] {
        guard let networks = try? interface?.scanForNetworks(withName: nil) else { return [] }
        return networks
            .filter { $0.ssid.map(looksLikeCamera) ?? false }
            .sorted { $0.rssiValue > $1.rssiValue }
            .compactMap(\.ssid)
            .reduce(into: [String]()) { if !$0.contains($1) { $0.append($1) } }
    }

    static func currentSSID() -> String? { interface?.ssid() }

    /// Joins `ssid`. An empty password means "use whatever macOS remembers". Blocks.
    static func join(ssid: String, password: String) -> JoinResult {
        guard let interface else { return .failed("This Mac has no Wi-Fi.") }
        guard let network = (try? interface.scanForNetworks(withName: ssid))?.first(where: { $0.ssid == ssid }) else {
            return .notFound
        }
        do {
            try interface.associate(to: network, password: password.isEmpty ? nil : password)
            return .joined
        } catch {
            // Without a password, or with a wrong one, the fix is the same: ask for it.
            let text = error.localizedDescription.lowercased()
            let passwordTrouble = password.isEmpty || (error as NSError).code == -3924  // supplicant timeout: bad passphrase
                || text.contains("password") || text.contains("passphrase")
            return passwordTrouble ? .needsPassword : .failed(error.localizedDescription)
        }
    }

    /// The pre-CoreWLAN route, for when Location access is off: needs the exact name, reports nothing.
    static func joinBlind(ssid: String, password: String) {
        let process = Process()
        process.executableURL = URL(fileURLWithPath: "/usr/sbin/networksetup")
        process.arguments = ["-setairportnetwork", interface?.interfaceName ?? "en0", ssid] + (password.isEmpty ? [] : [password])
        process.standardOutput = Pipe()
        process.standardError = Pipe()
        try? process.run()
        process.waitUntilExit()
    }
}

/// Asks for Location access once, so Wi-Fi network names are visible.
@MainActor
final class LocationGate: NSObject, CLLocationManagerDelegate {
    private let manager = CLLocationManager()
    private var waiters: [CheckedContinuation<Bool, Never>] = []

    private func isAuthorized(_ status: CLAuthorizationStatus) -> Bool {
        status.rawValue >= CLAuthorizationStatus.authorizedAlways.rawValue  // always, or when in use
    }

    func authorize() async -> Bool {
        let status = manager.authorizationStatus
        guard status == .notDetermined else { return isAuthorized(status) }
        manager.delegate = self
        return await withCheckedContinuation { continuation in
            waiters.append(continuation)
            manager.requestWhenInUseAuthorization()
        }
    }

    /// Stop waiting on a permission dialog nobody answered.
    func cancel() { resume(false) }

    private func resume(_ value: Bool) {
        let pending = waiters
        waiters = []
        pending.forEach { $0.resume(returning: value) }
    }

    nonisolated func locationManagerDidChangeAuthorization(_ manager: CLLocationManager) {
        let status = manager.authorizationStatus
        guard status != .notDetermined else { return }
        Task { @MainActor in self.resume(self.isAuthorized(status)) }
    }
}
