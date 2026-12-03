/// Compares the two cameras against each other and lists what's off. Only fields both cameras
/// report are compared. Until the Pocket's setting commands are known (Spike S5), it's a checklist:
/// the Sony can be fixed from the app, the Pocket only by hand.
public enum RigCheck {
    public struct Issue: Equatable, Identifiable {
        public let id: String
        public let text: String
    }

    public static func issues(sony: [UInt16: Int64], pocket: OsmoStatus?) -> [Issue] {
        var found: [Issue] = []
        guard let pocket else { return found }
        if pocket.isAsleep {
            found.append(Issue(id: "pocket-asleep", text: "The Pocket is asleep"))
        }
        if pocket.mode != 0x01, pocket.mode != 0x28 {
            found.append(Issue(id: "pocket-mode", text: "The Pocket is in \(pocket.modeName), not Video"))
        }
        if let sonyRate = sony[SonyCode.frameRate].flatMap({ SonyValues.framesPerSecond[$0] }),
           let pocketRate = pocket.framesPerSecond, sonyRate != pocketRate {
            found.append(Issue(id: "fps", text: "Frame rate: Sony \(sonyRate)p, Pocket \(pocketRate)p"))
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
