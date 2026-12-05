import Foundation

/// Where Dailies finds footage: the R2 drive (`~/r2`, `dailies-cloud mount`), which shows the Drive inbox folders,
/// the Drive cold folder and R2 merged at one set of paths. A clip's path there never changes when it moves between
/// hot (R2) and cold (Drive), so it is what the catalog, manifests and Resolve link to. Its path relative to the
/// mount (`IPhone ProRes/IMG_1048.MOV`) is its key in the bucket and in the tier commands.
///
/// Reading a whole file is faster through Drive for desktop when the file is in a Drive inbox folder (whole-file
/// download at 340-590 Mbit/s, metadata reads of a few MB without rclone's read-ahead), so `fastPath` prefers that.
public enum Footage {
    /// The saved mount point (`~/r2` by default).
    public static var root: URL { CloudSettings.load().mountURL }

    /// The R2 drive is mounted at `root` (anything served at that path: dailies-cloud's mount shows as nfs/fuse).
    public static var isMounted: Bool {
        var s = statfs()
        guard statfs(root.path, &s) == 0 else { return false }
        let on = withUnsafePointer(to: &s.f_mntonname) {
            $0.withMemoryRebound(to: CChar.self, capacity: Int(MAXPATHLEN)) { String(cString: $0) }
        }
        return URL(fileURLWithPath: on).standardized.path == root.standardized.path
    }

    /// The library root for scanning: the R2 drive, which must be mounted.
    public static func scanRoot() throws -> URL {
        guard isMounted else {
            throw DailiesError("the R2 drive isn't mounted at \(root.path): mount it (R2 Drive → Mount) to scan")
        }
        return root
    }

    /// `path`'s key: relative to the R2 drive, or (for clips catalogued before the move) to My Drive.
    public static func key(_ path: String) -> String? {
        for base in [root.path] + ((try? DriveFile.myDrive().path).map { [$0] } ?? []) {
            let b = base.hasSuffix("/") ? base : base + "/"
            if path.hasPrefix(b) { return String(path.dropFirst(b.count)) }
        }
        return nil
    }

    /// The same file through Drive for desktop, if Drive has it (an inbox folder file).
    public static func onDrive(_ path: String) -> String? {
        guard let k = key(path), let drive = try? DriveFile.myDrive() else { return nil }
        let p = drive.appendingPathComponent(k).path
        return FileManager.default.fileExists(atPath: p) ? p : nil
    }

    /// The quickest way to read the whole file or its metadata: Drive for desktop if Drive has it, else the R2 drive.
    public static func fastPath(_ path: String) -> String { onDrive(path) ?? path }

    /// A My Drive path rewritten to the R2 drive (same key), or nil if it isn't under My Drive.
    static func fromDrive(_ path: String?, drive: String) -> String? {
        guard let path else { return nil }
        let b = drive.hasSuffix("/") ? drive : drive + "/"
        guard path.hasPrefix(b) else { return nil }
        return root.appendingPathComponent(String(path.dropFirst(b.count))).path
    }
}
