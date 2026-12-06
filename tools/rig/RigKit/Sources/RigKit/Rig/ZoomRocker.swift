import Foundation

/// Turns a spring-return rocker into Sony power-zoom commands: centre is stop, further out is
/// faster. Works the same for the rocker on the phone's screen and a physical one on an ESP32.
///
/// Speeds are quantised into `levels` steps and a command is only sent when the step changes,
/// so dragging doesn't flood the BLE link.
public struct ZoomRocker {
    public enum Direction: Equatable { case tele, wide }

    public var deadZone: Double
    public var levels: Int
    /// Above 1, small deflections give finer control near the slowest speed.
    public var curve: Double

    public private(set) var direction: Direction?
    public private(set) var level = 0

    public init(deadZone: Double = 0.12, levels: Int = 8, curve: Double = 1.6) {
        self.deadZone = deadZone
        self.levels = max(1, levels)
        self.curve = curve
    }

    /// `position` runs from −1 (full wide) through 0 (centre) to +1 (full tele).
    /// Returns the BLE writes to send, if any.
    public mutating func move(to position: Double) -> [[UInt8]] {
        let clamped = min(max(position, -1), 1)
        let magnitude = abs(clamped)
        guard magnitude > deadZone else { return release() }

        let newDirection: Direction = clamped > 0 ? .tele : .wide
        let scaled = pow((magnitude - deadZone) / (1 - deadZone), curve)
        let newLevel = min(levels, max(1, Int((scaled * Double(levels)).rounded(.up))))
        guard newDirection != direction || newLevel != level else { return [] }

        var writes: [[UInt8]] = []
        if let direction, direction != newDirection { writes.append(stop(direction)) }
        direction = newDirection
        level = newLevel
        writes.append(newDirection == .tele ? SonyRemote.zoomTele(speed: speed) : SonyRemote.zoomWide(speed: speed))
        return writes
    }

    public mutating func release() -> [[UInt8]] {
        guard let direction else { return [] }
        self.direction = nil
        level = 0
        return [stop(direction)]
    }

    /// The speed byte for the current level: level 1 is the slowest the camera takes, the top
    /// level is the fastest.
    public var speed: UInt8 {
        let low = Double(SonyRemote.zoomSpeeds.lowerBound), high = Double(SonyRemote.zoomSpeeds.upperBound)
        guard levels > 1 else { return UInt8(high) }
        let fraction = Double(max(level, 1) - 1) / Double(levels - 1)
        return UInt8((low + fraction * (high - low)).rounded())
    }

    private func stop(_ direction: Direction) -> [UInt8] {
        direction == .tele ? SonyRemote.zoomTeleStop : SonyRemote.zoomWideStop
    }
}
