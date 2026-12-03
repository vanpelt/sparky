import Foundation

/// One day's clips across cameras, split into scenes.
public struct Shoot {
    public var day: String
    public var clips: [Clip]
    public var scenes: [Scene]

    public struct Scene {
        public var index: Int
        public var clips: [Clip]
        public var start: Date { clips.first!.start }
        public var end: Date { clips.map(\.end).max()! }
    }

    /// A new scene starts when nothing has been rolling for more than `gap` seconds.
    public init(day: String, clips: [Clip], gap: TimeInterval = 300) {
        self.day = day
        self.clips = clips.sorted { $0.start < $1.start }
        var scenes: [Scene] = []
        var lastEnd = Date.distantPast
        for c in self.clips {
            if scenes.isEmpty || c.start.timeIntervalSince(lastEnd) > gap {
                scenes.append(Scene(index: scenes.count + 1, clips: []))
            }
            scenes[scenes.count - 1].clips.append(c)
            lastEnd = max(lastEnd, c.end)
        }
        self.scenes = scenes
    }

    /// `~/Movies/Dailies/<day>/`: proxies per camera and the manifest.
    public static func folder(_ day: String) -> URL {
        FileManager.default.homeDirectoryForCurrentUser.appendingPathComponent("Movies/Dailies/\(day)")
    }

    public static func proxyPath(_ clip: Clip) -> String {
        folder(clip.day).appendingPathComponent("\(clip.camera.rawValue)/\((clip.name as NSString).deletingPathExtension).mov").path
    }

    public static func hasProxy(_ clip: Clip) -> Bool {
        FileManager.default.fileExists(atPath: proxyPath(clip))
    }

    /// Scene of each clip id.
    public var sceneOf: [String: Int] {
        Dictionary(uniqueKeysWithValues: scenes.flatMap { s in s.clips.map { ($0.id, s.index) } })
    }
}

/// What `resolve.py import-shoot` builds from.
public struct Manifest: Codable {
    public var version = 1
    public var shoot: String
    public var project: String
    public var timeline: String
    public var frameRate: String
    public var width: Int
    public var height: Int
    public var scenes: [SceneEntry]
    public var clips: [ClipEntry]

    public struct SceneEntry: Codable {
        public var index: Int
        public var start: String
        public var end: String
        public var clips: [String]
    }

    public struct ClipEntry: Codable {
        public var id: String
        public var camera: String
        public var name: String
        public var original: String
        public var proxy: String?
        public var start: Date
        public var localTime: String
        public var duration: Double
        public var frameRate: Double
        public var frames: Int
        public var log: String?
        public var scene: Int
    }

    public init(shoot: Shoot, frameRate fps: String? = nil) {
        self.shoot = shoot.day
        project = "Dailies \(shoot.day)"
        timeline = "Dailies \(shoot.day)"
        frameRate = fps ?? Manifest.timelineRate(shoot.clips)
        width = 3840
        height = 2160
        let sceneOf = shoot.sceneOf
        scenes = shoot.scenes.map { s in
            SceneEntry(index: s.index, start: s.clips.first!.localTime,
                       end: Clip.timeFormatter.string(from: s.end.addingTimeInterval(Double(s.clips.first!.utcOffset))),
                       clips: s.clips.map(\.id))
        }
        clips = shoot.clips.map { c in
            ClipEntry(id: c.id, camera: c.camera.rawValue, name: c.name, original: c.path,
                      proxy: Shoot.hasProxy(c) ? Shoot.proxyPath(c) : nil, start: c.start, localTime: c.localTime,
                      duration: c.duration, frameRate: c.frameRate, frames: c.frames, log: c.log, scene: sceneOf[c.id]!)
        }
    }

    /// The frame rate of the camera with the most footage, halved from 50p and up (59.94 → 29.97):
    /// clips at other rates still play at speed in the timeline.
    public static func timelineRate(_ clips: [Clip]) -> String {
        var byRate: [Double: Double] = [:]
        for c in clips { byRate[c.frameRate >= 47 ? c.frameRate / 2 : c.frameRate, default: 0] += c.duration }
        let r = byRate.max { $0.value < $1.value }?.key ?? 30
        let names: [(Double, String)] = [(24000 / 1001, "23.976"), (30000 / 1001, "29.97"), (24, "24"), (25, "25"), (30, "30")]
        return names.first { abs($0.0 - r) < 0.01 }?.1 ?? String(format: "%g", r)
    }

    public func write(to url: URL) throws {
        let enc = JSONEncoder()
        enc.outputFormatting = [.prettyPrinted, .sortedKeys, .withoutEscapingSlashes]
        enc.dateEncodingStrategy = .iso8601
        try FileManager.default.createDirectory(at: url.deletingLastPathComponent(), withIntermediateDirectories: true)
        try enc.encode(self).write(to: url, options: .atomic)
    }
}
