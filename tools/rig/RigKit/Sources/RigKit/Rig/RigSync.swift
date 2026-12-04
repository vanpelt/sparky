/// Lines the two cameras' settings up side by side and says which ones differ.
///
/// Frame rate is the one that matters: footage at 24p and 30p won't cut together. Resolution and
/// framing are shown too, but a B-camera in 1080p or vertical can be on purpose, so they never
/// count as out of sync. Only the Sony can be changed from Rig (over Wi-Fi), so a fix always moves
/// the Sony to the Pocket's setting.
public enum RigSync {
    public enum State: Equatable {
        case match, differ, unknown
    }

    /// A Sony setting that brings it in line with the Pocket.
    public struct Fix: Equatable {
        public let code: UInt16
        public let value: Int64
        /// What the Sony will be set to, e.g. "30p".
        public let label: String
    }

    public struct Row: Equatable, Identifiable {
        public let id: String
        public let title: String
        public let sony: String?
        public let pocket: String?
        public let state: State
        /// Out of sync when it differs. The others are worth knowing but can be deliberate.
        public let important: Bool
        public let fix: Fix?
        /// What to do when there's no fix Rig can make.
        public let hint: String?
    }

    public static func rows(sony: [UInt16: SonyProperty], pocket: OsmoStatus?) -> [Row] {
        [frameRate(sony, pocket), resolution(sony, pocket), framing(pocket)]
    }

    /// The important rows that differ: what "out of sync" means.
    public static func drift(_ rows: [Row]) -> [Row] {
        rows.filter { $0.important && $0.state == .differ }
    }

    // MARK: Rows

    static func frameRate(_ sony: [UInt16: SonyProperty], _ pocket: OsmoStatus?) -> Row {
        let property = sony[SonyCode.frameRate]
        let sonyRate = property.flatMap { SonyValues.framesPerSecond[$0.value] }
        let pocketRate = pocket?.framesPerSecond
        let state = compare(sonyRate, pocketRate)
        var fix: Fix?
        var hint: String?
        if state == .differ, let property, let pocketRate {
            if let value = property.choices.first(where: { SonyValues.framesPerSecond[$0] == pocketRate }) {
                fix = Fix(code: SonyCode.frameRate, value: value, label: "\(pocketRate)p")
            } else if let sonyRate {
                hint = "The a7 V can't shoot \(pocketRate)p here. Set the Pocket to \(sonyRate)p on its screen."
            }
        }
        return Row(id: "fps", title: "Frame rate", sony: sonyRate.map { "\($0)p" }, pocket: pocketRate.map { "\($0)p" },
                   state: state, important: true, fix: fix, hint: hint)
    }

    static func resolution(_ sony: [UInt16: SonyProperty], _ pocket: OsmoStatus?) -> Row {
        let sonyClass = sony[SonyCode.movieFormat].flatMap { sonyResolution[$0.value] }
        let pocketClass = pocket.flatMap { pocketResolution[$0.resolution] }
        return Row(id: "resolution", title: "Resolution", sony: sonyClass, pocket: pocketClass,
                   state: compare(sonyClass, pocketClass), important: false, fix: nil, hint: nil)
    }

    /// The Sony always shoots 16:9 video; the Pocket can shoot 4:3 or vertical.
    static func framing(_ pocket: OsmoStatus?) -> Row {
        let aspect = pocket.flatMap { pocketAspect[$0.resolution] }
        return Row(id: "framing", title: "Framing", sony: aspect == nil ? nil : "16:9", pocket: aspect,
                   state: compare(aspect == nil ? nil : "16:9", aspect), important: false, fix: nil,
                   hint: aspect == "9:16" ? "The Pocket is shooting vertical." : nil)
    }

    private static func compare<T: Equatable>(_ a: T?, _ b: T?) -> State {
        guard let a, let b else { return .unknown }
        return a == b ? .match : .differ
    }

    // MARK: Tables

    /// XAVC formats by the size they record.
    static let sonyResolution: [Int64: String] = [0xB: "4K", 0x8: "4K", 0xE: "4K", 0x9: "HD", 0xF: "HD"]
    /// The Pocket's resolution codes (`OsmoStatus.resolutionName`), by size.
    public static let pocketResolution: [UInt8: String] = [16: "4K", 103: "4K", 109: "4K", 45: "2.7K", 67: "2.7K", 95: "2.7K",
                                                    10: "HD", 66: "HD"]
    static let pocketAspect: [UInt8: String] = [16: "16:9", 45: "16:9", 10: "16:9", 103: "4:3", 95: "4:3",
                                                109: "9:16", 67: "9:16", 66: "9:16"]
}
