import Foundation
import RigKit

/// The Pocket 4 answers DJI's Do Record with OK over Bluetooth when it's sent to 0x08, but no clip
/// appears. This tries the other ways of sending it, one at a time, each labelled on screen, so
/// whoever is watching the Pocket can say which step (if any) really starts a clip. Everything
/// the Pocket says back lands in the log.
struct PocketProbe {
    struct Prelude {
        var target: UInt16
        var type: UInt32
        var payload: [UInt8]
        var label: String
    }

    struct Step {
        var label: String
        var prelude: [Prelude] = []
        var answerRequests = false
        var mimoKeepAlive = false
        var nanoKeepAlive = false
        /// The Nano client's extra messages: `01/21` before start, `01/22` and `02/7C [00]` around stop.
        var nanoExtras = false
        var recordTarget: UInt16
    }

    /// Camera-set 0x8E with flags 0x40: Moblin's and Nod's key/value command.
    static func set8E(_ target: UInt16, _ payload: [UInt8], _ label: String) -> Prelude {
        Prelude(target: target, type: 0x8E_0240, payload: payload, label: label)
    }

    static let steps: [Step] = [
        Step(label: "Do Record to the camera (01)", recordTarget: 0x0102),
        Step(label: "Moblin's clean-up, then Do Record to 08",
             prelude: [set8E(0x0802, [0x01, 0x01, 0x1A, 0x00, 0x01, 0x02], "0x8E 01 01 1A 00 01 02 to 08")],
             recordTarget: 0x0802),
        Step(label: "Mimo's camera heartbeat, then Do Record to the camera (01)",
             prelude: [set8E(0x0102, [0x00, 0x01, 0x14, 0x00], "0x8E 00 01 14 00 to 01"),
                       set8E(0x0802, [0x00, 0x01, 0x14, 0x00], "0x8E 00 01 14 00 to 08")],
             recordTarget: 0x0102),
        Step(label: "Answer the Pocket's requests, then Do Record to 08", answerRequests: true, recordTarget: 0x0802),
        Step(label: "Do Record to the handle (04)", answerRequests: true, recordTarget: 0x0402),
        Step(label: "Do Record to the Wi-Fi module (07)", answerRequests: true, recordTarget: 0x0702),
        Step(label: "Do Record to the camera (01), answering requests", answerRequests: true, recordTarget: 0x0102),
        Step(label: "Register like Mimo + heartbeats, then Do Record to the camera (01)", answerRequests: true,
             mimoKeepAlive: true, recordTarget: 0x0102),
        Step(label: "Register like Mimo + heartbeats, then Do Record to 08", answerRequests: true,
             mimoKeepAlive: true, recordTarget: 0x0802),
        Step(label: "Osmo Nano + Mimo handshake, then Do Record to the camera (01)", answerRequests: true,
             mimoKeepAlive: true, nanoKeepAlive: true, nanoExtras: true, recordTarget: 0x0102),
        Step(label: "Osmo Nano + Mimo handshake, then Do Record to 08", answerRequests: true,
             mimoKeepAlive: true, nanoKeepAlive: true, nanoExtras: true, recordTarget: 0x0802),
    ]

    /// Seconds: prelude → start, start → stop, stop → next step.
    static let settle = 1.5, rolling = 5.0, rest = 4.0
    static var duration: Int { Int(Double(steps.count) * (settle + rolling + rest)) }
}

extension Rig {
    /// `from` is the 1-based step to start at.
    func runPocketProbe(from first: Int = 1) {
        guard pocketConnected, pocketProbe == nil else { return }
        log("Pocket probe: steps \(first)–\(PocketProbe.steps.count). Watch the Pocket's screen.")
        probeStep(max(0, first - 1))
    }

    private func probeStep(_ index: Int) {
        let steps = PocketProbe.steps
        guard index < steps.count, pocketConnected else {
            hub.pocket.answerRequests = false
            hub.pocket.mimoKeepAlive = false
            hub.pocket.nanoKeepAlive = false
            pocketProbe = nil
            log("Pocket probe: done")
            return
        }
        let step = steps[index], pocket = hub.pocket
        pocketProbe = "Step \(index + 1) of \(steps.count): \(step.label)"
        log("Pocket probe step \(index + 1): \(step.label)")
        pocket.answerRequests = step.answerRequests
        if pocket.mimoKeepAlive != step.mimoKeepAlive { pocket.mimoKeepAlive = step.mimoKeepAlive }
        if pocket.nanoKeepAlive != step.nanoKeepAlive { pocket.nanoKeepAlive = step.nanoKeepAlive }
        for prelude in step.prelude {
            pocket.sendDUML(target: prelude.target, type: prelude.type, payload: prelude.payload, prelude.label)
        }
        let main = DispatchQueue.main
        // Give the registration and heartbeats a few seconds before the first record command.
        let fresh = index == 0 || steps[index - 1].mimoKeepAlive != step.mimoKeepAlive
            || steps[index - 1].nanoKeepAlive != step.nanoKeepAlive
        let settle = (step.mimoKeepAlive || step.nanoKeepAlive) && fresh ? 4 : PocketProbe.settle
        main.asyncAfter(deadline: .now() + settle) {
            if step.nanoExtras { pocket.sendDUML(target: 0x0102, type: 0x21_0140, payload: [], "01/21 to 01") }
            pocket.record(start: true, target: step.recordTarget)
            main.asyncAfter(deadline: .now() + PocketProbe.rolling) {
                if step.nanoExtras { pocket.sendDUML(target: 0x0102, type: 0x22_0140, payload: [], "01/22 to 01") }
                pocket.record(start: false, target: step.recordTarget)
                if step.nanoExtras { pocket.sendDUML(target: 0x0102, type: 0x7C_0240, payload: [0], "02/7C 00 to 01") }
                main.asyncAfter(deadline: .now() + PocketProbe.rest) { self.probeStep(index + 1) }
            }
        }
    }
}

/// Reads every key of camera-set 0x8E, the key/value command Moblin and Mimo use ("get" is
/// `00 01 <key LE16>`, "set" is `01 01 <key LE16> 01 <value>`). Reading changes nothing, so a scan
/// with the Pocket idle and another while it records (started on the Pocket itself) shows which
/// key holds the record state, and so which key to set.
struct PocketKeyScan {
    /// 0x08 answers every key the same way; the camera (0x01) has real keys up to about 0x4E and
    /// answers E3 (no such key) past it. Reading faster than ~15 a second loses answers.
    static let targets: [UInt16] = [0x0102]
    static let keys = 0..<0x50
    static let interval = 0.08
    static var duration: Int { Int(Double(targets.count * keys.count) * interval) + 3 }
}

extension Rig {
    func runPocketKeyScan() {
        guard pocketConnected, pocketProbe == nil else { return }
        let pocket = hub.pocket
        var pending: [UInt16: (target: UInt16, key: Int)] = [:]
        var answers: [String] = []
        var requests: [(UInt16, Int)] = []
        for target in PocketKeyScan.targets { for key in PocketKeyScan.keys { requests.append((target, key)) } }
        log("Pocket key scan: \(requests.count) reads, about \(PocketKeyScan.duration) s")
        pocketProbe = "Reading the Pocket's settings…"
        pocket.onResponse = { frame in
            guard frame.cmdSet == 0x02, frame.cmdID == 0x8E, let asked = pending.removeValue(forKey: frame.id) else { return false }
            answers.append(String(format: "%02X:%04X %@", asked.target >> 8, asked.key, Bytes.hex(frame.payload)))
            return true
        }
        func step(_ index: Int) {
            guard index < requests.count, self.pocketConnected else {
                DispatchQueue.main.asyncAfter(deadline: .now() + 2) {
                    pocket.onResponse = nil
                    self.log("Pocket key scan: \(answers.count) answers")
                    for line in answers { self.log("KEY \(line)") }
                    self.pocketProbe = nil
                }
                return
            }
            let (target, key) = requests[index]
            let id = pocket.sendDUML(target: target, type: 0x8E_0240, payload: [0x00, 0x01, UInt8(key & 0xFF), UInt8(key >> 8)])
            pending[id] = (target, key)
            DispatchQueue.main.asyncAfter(deadline: .now() + PocketKeyScan.interval) { step(index + 1) }
        }
        step(0)
    }
}
