import CoreBluetooth
import Foundation
import RigKit

/// One CBCentralManager for both cameras, on the main queue.
///
/// With the `bluetooth-central` background mode and a restore identifier, iOS keeps delivering
/// notifications while Rig is in the background or the phone is locked, and relaunches Rig to
/// restore these connections if it closed it for memory (not if you swipe Rig away).
final class BLEHub: NSObject, CBCentralManagerDelegate {
    enum Kind: String {
        case sony, pocket
    }

    struct Found: Identifiable, Equatable {
        let id: UUID
        let name: String
        let kind: Kind
        let detail: String
        let rssi: Int
    }

    let sony = SonyRemoteLink()
    let pocket = PocketLink()
    var onFound: ((Found) -> Void)?
    var onPower: ((String) -> Void)?
    var log: (String) -> Void = { _ in }

    private var central: CBCentralManager!
    private var discovered: [UUID: CBPeripheral] = [:]
    private var logged: Set<UUID> = []
    /// The Add a camera sheet is scanning; the watchdog leaves the scan to it.
    private var userScanning = false
    /// The watchdog's own short scan, until this time.
    private var checkUntil: Date?
    private var lastCheck = Date.distantPast
    /// When each camera's connect was last asked for: a fresh one is left to finish.
    private var connectAsked: [UUID: Date] = [:]

    override init() {
        super.init()
        pocket.onStale = { [weak self] in
            guard let self, let peripheral = self.pocket.peripheral else { return }
            // didDisconnect follows, and with it a fresh pending connect.
            self.central.cancelPeripheralConnection(peripheral)
        }
        central = CBCentralManager(delegate: self, queue: .main,
                                   options: [CBCentralManagerOptionRestoreIdentifierKey: "rig.central"])
    }

    func scan() {
        guard central.state == .poweredOn else { return }
        log("Scanning")
        userScanning = true
        central.scanForPeripherals(withServices: nil, options: nil)
    }

    func stopScan() {
        userScanning = false
        if checkUntil == nil { central.stopScan() }
    }

    /// Once a second, with Rig on screen. A connect left pending can sit forever, after iOS
    /// restores Rig or the camera drops away mid-connect. A camera that advertises isn't connected
    /// to anyone, so every 20 s, while a saved camera isn't connected, scan for 4 s; one heard
    /// advertising gets a fresh connect (see `didDiscover`).
    func watchdog(at now: Date) {
        guard central.state == .poweredOn else { return }
        if let until = checkUntil, now >= until {
            checkUntil = nil
            if !userScanning { central.stopScan() }
        }
        let missing = [Kind.sony, .pocket].filter { kind in
            guard savedID(kind) != nil else { return false }
            return (kind == .sony ? sony.peripheral : pocket.peripheral)?.state != .connected
        }
        guard !missing.isEmpty, checkUntil == nil, now.timeIntervalSince(lastCheck) >= 20 else { return }
        lastCheck = now
        checkUntil = now.addingTimeInterval(4)
        if !userScanning { central.scanForPeripherals(withServices: nil, options: nil) }
    }

    /// A saved camera is advertising, so it isn't connected to Rig: whatever connect is pending
    /// has stalled. Start it again.
    private func kick(_ peripheral: CBPeripheral) {
        guard let kind = kind(of: peripheral), peripheral.state != .connected else { return }
        let linked = kind == .sony ? sony.peripheral : pocket.peripheral
        let target = linked ?? peripheral
        if let asked = connectAsked[target.identifier], Date().timeIntervalSince(asked) < 10 { return }
        log("\(kind == .sony ? "a7 V" : "Pocket") is advertising but not connected (\(Self.name(target.state))); connecting again")
        central.cancelPeripheralConnection(target)
        attach(target, kind)
        connect(target)
    }

    private func connect(_ peripheral: CBPeripheral) {
        connectAsked[peripheral.identifier] = Date()
        central.connect(peripheral, options: nil)
    }

    static func name(_ state: CBPeripheralState) -> String {
        switch state {
        case .disconnected: "disconnected"
        case .connecting: "connect pending"
        case .connected: "connected"
        case .disconnecting: "disconnecting"
        @unknown default: "unknown"
        }
    }

    /// Remember this peripheral as the rig's Sony or Pocket and connect to it now and from now on.
    func use(_ id: UUID, as kind: Kind) {
        guard let peripheral = discovered[id] ?? central.retrievePeripherals(withIdentifiers: [id]).first else { return }
        UserDefaults.standard.set(id.uuidString, forKey: key(kind))
        attach(peripheral, kind)
        connect(peripheral)
    }

    func forget(_ kind: Kind) {
        UserDefaults.standard.removeObject(forKey: key(kind))
        let peripheral = kind == .sony ? sony.peripheral : pocket.peripheral
        if let peripheral { central.cancelPeripheralConnection(peripheral) }
    }

    /// A camera of this kind has been picked, so Rig reconnects to it whenever it's on.
    func hasSaved(_ kind: Kind) -> Bool { savedID(kind) != nil }

    private func key(_ kind: Kind) -> String { "rig.peripheral.\(kind.rawValue)" }

    private func savedID(_ kind: Kind) -> UUID? {
        UserDefaults.standard.string(forKey: key(kind)).flatMap(UUID.init(uuidString:))
    }

    private func kind(of peripheral: CBPeripheral) -> Kind? {
        if peripheral.identifier == savedID(.sony) { return .sony }
        if peripheral.identifier == savedID(.pocket) { return .pocket }
        return nil
    }

    private func attach(_ peripheral: CBPeripheral, _ kind: Kind) {
        switch kind {
        case .sony: sony.attach(peripheral)
        case .pocket: pocket.attach(peripheral)
        }
    }

    /// A pending connect never times out: iOS completes it whenever the camera comes into range,
    /// even with Rig in the background.
    private func reconnectSaved() {
        for kind in [Kind.sony, .pocket] {
            guard let id = savedID(kind), let peripheral = central.retrievePeripherals(withIdentifiers: [id]).first else { continue }
            log("\(kind == .sony ? "a7 V" : "Pocket") over Bluetooth: \(Self.name(peripheral.state))")
            attach(peripheral, kind)
            if peripheral.state == .disconnected { connect(peripheral) }
        }
    }

    // MARK: CBCentralManagerDelegate

    func centralManagerDidUpdateState(_ central: CBCentralManager) {
        switch central.state {
        case .poweredOn:
            onPower?("Bluetooth on")
            reconnectSaved()
        case .unauthorized: onPower?("Bluetooth not allowed for Rig (Settings › Rig)")
        case .poweredOff: onPower?("Bluetooth is off")
        default: onPower?("Bluetooth unavailable")
        }
    }

    func centralManager(_ central: CBCentralManager, willRestoreState state: [String: Any]) {
        let peripherals = state[CBCentralManagerRestoredStatePeripheralsKey] as? [CBPeripheral] ?? []
        log("Restored by iOS with \(peripherals.count) connection(s)")
        for peripheral in peripherals {
            if let kind = kind(of: peripheral) { attach(peripheral, kind) }
        }
    }

    func centralManager(_ central: CBCentralManager, didDiscover peripheral: CBPeripheral,
                        advertisementData: [String: Any], rssi: NSNumber) {
        guard let data = advertisementData[CBAdvertisementDataManufacturerDataKey] as? Data else { return }
        let bytes = [UInt8](data)
        let name = peripheral.name ?? advertisementData[CBAdvertisementDataLocalNameKey] as? String ?? "Unnamed"
        let found: Found
        if let sony = SonyAdvertisement(manufacturerData: bytes) {
            let detail = sony.pairingOpen ? "Open for pairing" : sony.remoteEnabled ? "Remote on" : "Bluetooth remote off"
            if logged.insert(peripheral.identifier).inserted { log("Sony advert \(name): \(Bytes.hex(bytes))") }
            found = Found(id: peripheral.identifier, name: name, kind: .sony, detail: detail, rssi: rssi.intValue)
        } else if OsmoModel.isDJI(manufacturerData: bytes) {
            let model = OsmoModel(manufacturerData: bytes).rawValue
            found = Found(id: peripheral.identifier, name: name, kind: .pocket, detail: model, rssi: rssi.intValue)
            if logged.insert(peripheral.identifier).inserted { log("DJI advert \(name): \(Bytes.hex(bytes))") }
        } else {
            return
        }
        discovered[peripheral.identifier] = peripheral
        if checkUntil != nil, kind(of: peripheral) != nil { kick(peripheral) }
        onFound?(found)
    }

    func centralManager(_ central: CBCentralManager, didConnect peripheral: CBPeripheral) {
        log("Connected to \(peripheral.name ?? "camera")")
        switch kind(of: peripheral) {
        case .some(.sony): sony.didConnect()
        case .some(.pocket): pocket.didConnect()
        case .none: central.cancelPeripheralConnection(peripheral)
        }
    }

    func centralManager(_ central: CBCentralManager, didDisconnectPeripheral peripheral: CBPeripheral, error: Error?) {
        log("Disconnected from \(peripheral.name ?? "camera")\(error.map { ": \($0.localizedDescription)" } ?? "")")
        guard let kind = kind(of: peripheral) else { return }
        switch kind {
        case .sony: sony.didDisconnect()
        case .pocket: pocket.didDisconnect()
        }
        connect(peripheral) // and wait for it to come back
    }

    func centralManager(_ central: CBCentralManager, didFailToConnect peripheral: CBPeripheral, error: Error?) {
        log("Couldn't connect to \(peripheral.name ?? "camera"): \(error?.localizedDescription ?? "no reason given")")
        if kind(of: peripheral) != nil { connect(peripheral) }
    }
}
