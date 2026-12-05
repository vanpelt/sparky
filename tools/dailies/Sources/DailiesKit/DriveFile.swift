import Foundation

/// Files on the Google Drive for desktop mount (a File Provider domain in streaming mode).
///
/// Measured in M0: reads through the mount fetch only the byte ranges asked for, but slowly
/// (~29 Mbit/s when AVFoundation decodes through it); asking Drive for the whole file runs at
/// ~340–590 Mbit/s. Partly cached files still report "not downloaded", so the honest measure of
/// what is on disk is the allocated size (`du`).
public enum DriveFile {
    /// `~/Library/CloudStorage/GoogleDrive-*/My Drive`, or `$DAILIES_DRIVE`.
    public static func myDrive() throws -> URL {
        if let env = ProcessInfo.processInfo.environment["DAILIES_DRIVE"] {
            return URL(fileURLWithPath: env)
        }
        let root = FileManager.default.homeDirectoryForCurrentUser.appendingPathComponent("Library/CloudStorage")
        let entries = (try? FileManager.default.contentsOfDirectory(atPath: root.path)) ?? []
        guard let drive = entries.sorted().first(where: { $0.hasPrefix("GoogleDrive-") }) else {
            throw DailiesError("no Google Drive for desktop mount under \(root.path); set DAILIES_DRIVE")
        }
        return root.appendingPathComponent(drive).appendingPathComponent("My Drive")
    }

    /// The path is on the Drive for desktop mount (so download/evict apply).
    public static func isOnDrive(_ path: String) -> Bool {
        guard let drive = try? myDrive().path else { return false }
        return path.hasPrefix(drive + "/")
    }

    /// Drive's own id for the file, from the xattr Drive for desktop sets on every item.
    public static func itemID(_ path: String) -> String? {
        let name = "com.google.drivefs.item-id#S"
        let len = getxattr(path, name, nil, 0, 0, 0)
        guard len > 0 else { return nil }
        var buf = [UInt8](repeating: 0, count: len)
        guard getxattr(path, name, &buf, len, 0, 0) == len else { return nil }
        return String(decoding: buf, as: UTF8.self)
    }

    /// Bytes of the file actually on local disk.
    public static func cached(_ path: String) -> Int64 {
        var st = stat()
        guard stat(path, &st) == 0 else { return 0 }
        return Int64(st.st_blocks) * 512
    }

    public static func size(_ path: String) -> Int64 {
        var st = stat()
        guard stat(path, &st) == 0 else { return 0 }
        return Int64(st.st_size)
    }

    public static func isFullyCached(_ path: String) -> Bool {
        let s = size(path)
        return s > 0 && cached(path) >= s
    }

    /// Ask Drive to download the whole file (non-blocking).
    public static func requestDownload(_ path: String) throws {
        try FileManager.default.startDownloadingUbiquitousItem(at: URL(fileURLWithPath: path))
    }

    /// Ask Drive for the whole file and wait until it is on disk.
    public static func download(_ path: String, timeout: TimeInterval = 1800,
                                progress: ((Int64, Int64) -> Void)? = nil) throws {
        let total = size(path)
        if isFullyCached(path) { return }
        try requestDownload(path)
        let t0 = Date()
        var last = Date.distantPast
        while !isFullyCached(path) {
            if Date().timeIntervalSince(t0) > timeout {
                throw DailiesError("timed out downloading \(path) (\(cached(path).human) of \(total.human))")
            }
            if let progress, Date().timeIntervalSince(last) > 2 {
                progress(cached(path), total)
                last = Date()
            }
            Thread.sleep(forTimeInterval: 0.5)
        }
    }

    /// Remove the local copy; the file stays in Drive. Fails with EBUSY while an app has it open.
    public static func evict(_ path: String) throws {
        if cached(path) == 0 { return }
        do {
            try FileManager.default.evictUbiquitousItem(at: URL(fileURLWithPath: path))
        } catch {
            let busy = (error as NSError).userInfo[NSUnderlyingErrorKey].map { ($0 as! NSError).code == Int(EBUSY) } ?? false
            throw DailiesError(busy ? "in use by another app (Resolve?), still cached: \((path as NSString).lastPathComponent)"
                                    : "evict \((path as NSString).lastPathComponent): \(error.localizedDescription)")
        }
    }
}

public struct DailiesError: Error, CustomStringConvertible {
    public let description: String
    public init(_ description: String) { self.description = description }
}
