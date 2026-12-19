import CoreLocation
import Foundation
import NetworkExtension

/// The Wi-Fi network the phone is on, so the Pocket can be sent to the same one without typing
/// its name. iOS gives the name (not the password) to an app with the Access Wi-Fi Information
/// entitlement once the user allows location.
final class PhoneNetwork: NSObject, ObservableObject, CLLocationManagerDelegate {
    /// nil until read, or when the phone isn't on Wi-Fi (or location was refused).
    @Published private(set) var ssid: String?
    @Published private(set) var locationRefused = false

    private let location = CLLocationManager()
    private var waiting: [(String?) -> Void] = []

    override init() {
        super.init()
        location.delegate = self
    }

    /// Reads the current network, asking for location the first time. Main thread.
    func refresh(_ done: ((String?) -> Void)? = nil) {
        if let done { waiting.append(done) }
        switch location.authorizationStatus {
        case .notDetermined:
            location.requestWhenInUseAuthorization()  // locationManagerDidChangeAuthorization reads it
        case .denied, .restricted:
            locationRefused = true
            finish(nil)
        default:
            locationRefused = false
            NEHotspotNetwork.fetchCurrent { [weak self] network in
                DispatchQueue.main.async { self?.finish(network?.ssid) }
            }
        }
    }

    func locationManagerDidChangeAuthorization(_ manager: CLLocationManager) {
        guard manager.authorizationStatus != .notDetermined else { return }
        DispatchQueue.main.async { self.refresh() }
    }

    private func finish(_ ssid: String?) {
        self.ssid = ssid
        let done = waiting
        waiting = []
        done.forEach { $0(ssid) }
    }
}
