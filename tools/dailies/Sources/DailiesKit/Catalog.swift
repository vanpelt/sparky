import Foundation

/// A camera's folder on the Drive mount and how to read its files.
public struct Source: Sendable {
    public var camera: Camera
    /// Relative to My Drive.
    public var folder: String

    public static let defaults: [Source] = [
        Source(camera: .dji, folder: "DJI Device/OsmoPocket4JP"),
        Source(camera: .iphone, folder: "IPhone ProRes"),
    ]

    /// (original, camera proxy) paths. DJI keeps one folder per day (`yyyymmdd`), so a day filter
    /// avoids listing the rest; the iPhone folder is flat and its files are dated by probing.
    func files(in drive: URL, day: String?) -> [(String, String?)] {
        let root = drive.appendingPathComponent(folder).path
        let fm = FileManager.default
        func list(_ dir: String) -> [String] { ((try? fm.contentsOfDirectory(atPath: dir)) ?? []).sorted() }
        switch camera {
        case .dji:
            let days = list(root).filter { $0.count == 8 && Int($0) != nil }
                .filter { day == nil || $0 == day!.replacingOccurrences(of: "-", with: "") }
            return days.flatMap { d -> [(String, String?)] in
                let dir = "\(root)/\(d)", names = list(dir)
                return names.filter { $0.hasPrefix("DJI_") && $0.uppercased().hasSuffix(".MP4") }.map { n in
                    let base = (n as NSString).deletingPathExtension
                    let lrf = names.first { ($0 as NSString).deletingPathExtension == base && $0.uppercased().hasSuffix(".LRF") }
                    return ("\(dir)/\(n)", lrf.map { "\(dir)/\($0)" })
                }
            }
        case .iphone:
            return list(root).filter { $0.hasPrefix("IMG_") && $0.uppercased().hasSuffix(".MOV") }.map { ("\(root)/\($0)", nil) }
        case .sony:
            return []  // M3
        }
    }

    func clip(path: String, cameraProxy: String?, media m: Probe.Media) throws -> Clip {
        let name = (path as NSString).lastPathComponent
        var start: Date, offset: Int
        var log = m.log, model: String?
        switch camera {
        case .dji:
            // DJI_<yyyyMMddHHmmss local>_<nnnn>_D.MP4; creation_time is the same instant in UTC.
            let parts = name.split(separator: "_")
            guard parts.count >= 3, let local = Source.compact.date(from: String(parts[1])) else {
                throw DailiesError("can't read the start time in \(name)")
            }
            if let utc = m.creationDate {
                // The filename's local time is the start (creation_time can be a second later);
                // creation_time only tells us the camera's UTC offset.
                offset = Int((local.timeIntervalSince(utc) / 900).rounded()) * 900
                start = local.addingTimeInterval(Double(-offset))
            } else {
                offset = TimeZone.current.secondsFromGMT(for: local)
                start = local.addingTimeInterval(Double(-offset))
            }
            log = m.metadata["com.dji.camera.ColorGammaSxS"].map { $0.trimmingCharacters(in: .whitespaces) } ?? log
            model = m.metadata["com.dji.camera.CameraModel"]
        case .iphone, .sony:
            // "2026-11-29T16:34:40-0500": local time with its offset.
            if let s = m.metadata["com.apple.quicktime.creationdate"], let d = Source.iso.date(from: s) {
                start = d
                offset = Source.offset(in: s) ?? TimeZone.current.secondsFromGMT(for: d)
            } else if let d = m.creationDate {
                start = d
                offset = TimeZone.current.secondsFromGMT(for: d)
            } else {
                throw DailiesError("no creation date in \(name)")
            }
            model = m.metadata["com.apple.quicktime.model"]
        }
        // Drive's item id if Drive has the file (what clips catalogued before the R2 drive were keyed by), else
        // the path in the R2 drive, which doesn't change when the file moves between R2 and Drive.
        let id = Footage.onDrive(path).flatMap(DriveFile.itemID) ?? Footage.key(path) ?? path
        return Clip(id: id, camera: camera, name: name, path: path,
                    cameraProxyPath: cameraProxy, size: DriveFile.size(path), modified: Source.modified(path),
                    start: start, utcOffset: offset, duration: m.duration, frameRate: m.frameRate, frames: m.frames,
                    width: m.width, height: m.height, rotation: m.rotation, codec: m.codec, log: log,
                    timecode: m.timecode?.string, model: model, audioTracks: m.audioTracks, probeBytes: nil)
    }

    static let compact: DateFormatter = Clip.utcFormatter("yyyyMMddHHmmss")
    static let iso: ISO8601DateFormatter = ISO8601DateFormatter()

    static func offset(in s: String) -> Int? {
        guard let r = s.range(of: #"[+-]\d{2}:?\d{2}$"#, options: .regularExpression) else { return nil }
        let digits = s[r].filter(\.isNumber)
        let h = Int(digits.prefix(2))!, m = Int(digits.suffix(2))!
        return (s[r].first == "-" ? -1 : 1) * (h * 3600 + m * 60)
    }

    static func modified(_ path: String) -> Date {
        ((try? FileManager.default.attributesOfItem(atPath: path))?[.modificationDate] as? Date) ?? .distantPast
    }
}

/// Everything Dailies has probed, kept in `~/Library/Application Support/Dailies/catalog.json`.
public struct Catalog: Codable {
    public var clips: [String: Clip] = [:]

    /// `~/Library/Application Support/Dailies`
    public static var supportDirectory: URL {
        // $DAILIES_SUPPORT_DIR: a scratch catalog, to try a build without touching the real one
        let dir = ProcessInfo.processInfo.environment["DAILIES_SUPPORT_DIR"].map { URL(fileURLWithPath: $0) }
            ?? FileManager.default.urls(for: .applicationSupportDirectory, in: .userDomainMask)[0]
            .appendingPathComponent("Dailies")
        try? FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)
        return dir
    }

    public static var url: URL { supportDirectory.appendingPathComponent("catalog.json") }

    public static func load() -> Catalog {
        guard let data = try? Data(contentsOf: url) else { return Catalog() }
        let dec = JSONDecoder()
        dec.dateDecodingStrategy = .iso8601
        var c = (try? dec.decode(Catalog.self, from: data)) ?? Catalog()
        if c.moveToR2Drive() > 0 { try? c.save() }
        return c
    }

    /// Clips catalogued through Drive for desktop (`…/My Drive/<key>`) now live at `<R2 drive>/<key>`: the R2 drive
    /// shows the same folders at the same paths. Ids stay as they are (selects and analyses refer to them).
    /// Returns how many clips moved.
    @discardableResult
    public mutating func moveToR2Drive() -> Int {
        guard let drive = try? DriveFile.myDrive().path else { return 0 }
        var moved = 0
        for (id, var c) in clips {
            guard let p = Footage.fromDrive(c.path, drive: drive) else { continue }
            c.path = p
            c.cameraProxyPath = Footage.fromDrive(c.cameraProxyPath, drive: drive) ?? c.cameraProxyPath
            clips[id] = c
            moved += 1
        }
        return moved
    }

    public func save() throws {
        let enc = JSONEncoder()
        enc.outputFormatting = [.prettyPrinted, .sortedKeys]
        enc.dateEncodingStrategy = .iso8601
        try enc.encode(self).write(to: Catalog.url, options: .atomic)
    }

    public struct ScanReport { public var probed = 0, reused = 0, failed: [String] = [], probeBytes: Int64 = 0 }

    /// List the sources, probe anything new or changed, and remember it. Unchanged files (same
    /// size and modification date) are not read again.
    public mutating func scan(sources: [Source] = Source.defaults, day: String? = nil,
                              log: (String) -> Void = { _ in }) async throws -> ScanReport {
        let drive = try Footage.scanRoot()
        var byPath: [String: Clip] = [:]
        for c in clips.values { byPath[c.path] = c }
        var report = ScanReport()
        for source in sources {
            for (path, proxy) in source.files(in: drive, day: day) {
                // Camera originals don't change in place; the merged drive's modification times can change when a
                // file moves between R2 and Drive, so the size alone says it is the clip already probed.
                if var known = byPath[path], known.size == DriveFile.size(path) {
                    known.cameraProxyPath = proxy
                    clips[known.id] = known
                    report.reused += 1
                    continue
                }
                // Probe through Drive for desktop when Drive has the file: a few MB of ranged reads, where the R2
                // drive's read-ahead would fetch hundreds.
                let read = Footage.fastPath(path)
                let before = DriveFile.cached(read)
                do {
                    let media = try await Probe.media(URL(fileURLWithPath: read))
                    var clip = try source.clip(path: path, cameraProxy: proxy, media: media)
                    clip.probeBytes = max(0, DriveFile.cached(read) - before)
                    report.probeBytes += clip.probeBytes!
                    clips[clip.id] = clip
                    report.probed += 1
                    log("probed \(clip.name): \(clip.day) \(clip.localTime) \(String(format: "%.1f", clip.duration)) s, read \(clip.probeBytes!.mb)")
                } catch {
                    report.failed.append("\((path as NSString).lastPathComponent): \(error)")
                }
            }
        }
        try save()
        return report
    }

    public func clips(on day: String) -> [Clip] {
        clips.values.filter { $0.day == day }.sorted { $0.start < $1.start }
    }
}
