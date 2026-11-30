import Foundation

public enum Camera: String, Codable, CaseIterable, Sendable {
    case dji, iphone, sony

    public var label: String {
        switch self {
        case .dji: "DJI"
        case .iphone: "iPhone"
        case .sony: "Sony"
        }
    }
}

/// One recording: an original in the Drive mount plus what Dailies knows about it.
public struct Clip: Codable, Sendable {
    /// Drive item id (the `com.google.drivefs.item-id#S` xattr), else the path.
    public var id: String
    public var camera: Camera
    public var name: String
    /// Path of the original on the Drive mount.
    public var path: String
    /// Camera-made proxy next to the original (DJI `.LRF`, Sony `S03.MP4`), if any.
    public var cameraProxyPath: String?
    public var size: Int64
    public var modified: Date

    /// Capture start (UTC instant) and the camera's UTC offset at the time, in seconds.
    public var start: Date
    public var utcOffset: Int
    public var duration: Double
    public var frameRate: Double
    public var frames: Int
    public var width: Int
    public var height: Int
    /// Display rotation in degrees from the track transform (iPhone portrait clips are -90).
    public var rotation: Int
    public var codec: String
    /// Log curve as the file states it: "Apple Log" (iPhone), "D-Log" (DJI `ColorGammaSxS`), …
    public var log: String?
    public var timecode: String?
    public var model: String?
    public var audioTracks: Int
    /// What probing cost: bytes Drive materialised for this file while it was read.
    public var probeBytes: Int64?

    public var end: Date { start.addingTimeInterval(duration) }

    /// Calendar day in the camera's own time zone, "yyyy-MM-dd".
    public var day: String { Clip.dayFormatter.string(from: start.addingTimeInterval(Double(utcOffset))) }

    /// Wall-clock time in the camera's own time zone, "HH:mm:ss".
    public var localTime: String { Clip.timeFormatter.string(from: start.addingTimeInterval(Double(utcOffset))) }

    public static let dayFormatter: DateFormatter = utcFormatter("yyyy-MM-dd")
    public static let timeFormatter: DateFormatter = utcFormatter("HH:mm:ss")

    static func utcFormatter(_ format: String) -> DateFormatter {
        let f = DateFormatter()
        f.locale = Locale(identifier: "en_US_POSIX")
        f.timeZone = TimeZone(identifier: "UTC")
        f.dateFormat = format
        return f
    }
}

public extension Int64 {
    var gb: String { String(format: "%.2f GB", Double(self) / 1e9) }
    var mb: String { String(format: "%.0f MB", Double(self) / 1e6) }
    var human: String { self >= 1_000_000_000 ? gb : mb }
}
