/// What's wrong with the Pocket on its own: asleep, not in Video, low battery or card. Settings
/// the two cameras should share (frame rate and so on) are `RigSync`'s.
public enum RigCheck {
    public struct Issue: Equatable, Identifiable {
        public let id: String
        public let text: String
    }

    public static func issues(pocket: OsmoStatus?) -> [Issue] {
        var found: [Issue] = []
        guard let pocket else { return found }
        if pocket.isAsleep {
            found.append(Issue(id: "pocket-asleep", text: "The Pocket is asleep"))
        }
        if pocket.mode != 0x01, pocket.mode != 0x28 {
            found.append(Issue(id: "pocket-mode", text: "The Pocket is in \(pocket.modeName), not Video"))
        }
        if let battery = pocket.battery, battery < 15 {
            found.append(Issue(id: "pocket-battery", text: "Pocket battery \(battery)%"))
        }
        if let seconds = pocket.remainingSeconds, seconds > 0, seconds < 300 {
            found.append(Issue(id: "pocket-space", text: "Pocket has \(seconds / 60) min of space left"))
        }
        return found
    }
}
