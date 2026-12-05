import CoreBluetooth
import Foundation
import RigKit

/// The Sony as a Bluetooth remote sees it: record, zoom and focus out; record state back in.
/// The first write to FF01 makes iOS ask to pair, with the camera in its pairing screen.
final class SonyRemoteLink: NSObject, CBPeripheralDelegate {
    private(set) var peripheral: CBPeripheral?
    private var command: CBCharacteristic?

    var onReady: ((Bool) -> Void)?
    var onEvent: ((SonyRemote.Event) -> Void)?
    var log: (String) -> Void = { _ in }

    var isReady: Bool { command != nil }

    func attach(_ peripheral: CBPeripheral) {
        self.peripheral = peripheral
        peripheral.delegate = self
        if peripheral.state == .connected { didConnect() }
    }

    func didConnect() {
        peripheral?.discoverServices([CBUUID(string: SonyRemote.service)])
    }

    func didDisconnect() {
        command = nil
        onReady?(false)
    }

    func send(_ bytes: [UInt8]) {
        guard let peripheral, let command else {
            log("Sony remote not ready; dropped \(Bytes.hex(bytes))")
            return
        }
        let type: CBCharacteristicWriteType = command.properties.contains(.write) ? .withResponse : .withoutResponse
        peripheral.writeValue(Data(bytes), for: command, type: type)
    }

    /// Record is a toggle: this starts a stopped camera and stops a recording one.
    func pressRecord() {
        log("Sony ← record press")
        SonyRemote.recordToggle.forEach(send)
    }

    // MARK: CBPeripheralDelegate

    func peripheral(_ peripheral: CBPeripheral, didDiscoverServices error: Error?) {
        guard let service = peripheral.services?.first(where: { $0.uuid == CBUUID(string: SonyRemote.service) }) else {
            log("No remote service on the Sony. Is Bluetooth Rmt Ctrl on?")
            return
        }
        peripheral.discoverCharacteristics([CBUUID(string: SonyRemote.commandCharacteristic),
                                            CBUUID(string: SonyRemote.notifyCharacteristic)], for: service)
    }

    func peripheral(_ peripheral: CBPeripheral, didDiscoverCharacteristicsFor service: CBService, error: Error?) {
        for characteristic in service.characteristics ?? [] {
            log("Sony characteristic \(characteristic.uuid.uuidString) props \(characteristic.properties.rawValue)")
            if characteristic.uuid == CBUUID(string: SonyRemote.commandCharacteristic) { command = characteristic }
            if characteristic.uuid == CBUUID(string: SonyRemote.notifyCharacteristic) {
                peripheral.setNotifyValue(true, for: characteristic)
            }
        }
        onReady?(command != nil)
    }

    func peripheral(_ peripheral: CBPeripheral, didUpdateNotificationStateFor characteristic: CBCharacteristic, error: Error?) {
        if let error {
            log("Sony FF02 notify: \(error.localizedDescription). If iOS didn't ask to pair, put the camera in Pairing and tap Press Record.")
        } else {
            log("Sony FF02 notifications \(characteristic.isNotifying ? "on" : "off")")
        }
    }

    func peripheral(_ peripheral: CBPeripheral, didWriteValueFor characteristic: CBCharacteristic, error: Error?) {
        if let error { log("Sony write failed: \(error.localizedDescription)") }
    }

    func peripheral(_ peripheral: CBPeripheral, didUpdateValueFor characteristic: CBCharacteristic, error: Error?) {
        guard let value = characteristic.value else { return }
        let bytes = [UInt8](value)
        log("Sony FF02 \(Bytes.hex(bytes))") // Spike S2: does the body's own record button show up here?
        onEvent?(SonyRemote.Event(bytes))
    }
}
