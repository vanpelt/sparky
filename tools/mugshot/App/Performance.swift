import Foundation

struct Performance {
  struct Prompt {
    let id: String
    let request: String
    let category: String
    let start: Double
    let end: Double
  }
  static let plan: [Prompt] = {
    var prompts = [Prompt]()
    func add(_ category: String, _ seconds: Double, _ list: [(String, String)]) {
      for (id, request) in list {
        let start = prompts.last?.end ?? 0
        prompts.append(
          Prompt(id: id, request: request, category: category, start: start, end: start + seconds))
      }
    }
    add("baseline", 3, [("neutral", "Relax your face")])
    add(
      "expression", 3,
      [
        ("smileLight", "A little smile"), ("smileClosed", "Smile with your lips closed"),
        ("smileTeeth", "Big smile, show your teeth"), ("frownLight", "A slight frown"),
        ("sadLight", "Look a little sad"), ("sadStrong", "Very sad, pull the corners down"),
        ("surpriseLight", "Look a little surprised"),
        ("surpriseStrong", "Really surprised, open your mouth"),
        ("browsRaised", "Raise your eyebrows"), ("browsFurrowed", "Furrow your eyebrows"),
        ("angryStrong", "Look very angry"), ("eyesClosed", "Close both eyes"),
        ("winkLeft", "Wink your left eye"), ("winkRight", "Wink your right eye"),
        ("cheekPuff", "Puff your cheeks"), ("jawOpen", "Open your jaw wide"),
        ("lipPucker", "Pucker your lips"),
      ])
    add(
      "speech", 1.5,
      [
        ("speechAh", "Say ah"), ("speechEe", "Say eee"), ("speechOh", "Say oh"),
        ("speechOo", "Say ooh"), ("speechF", "Say eff"), ("speechM", "Say em"),
      ])
    add(
      "gaze", 2,
      [
        ("gazeUp", "Eyes up"), ("gazeDown", "Eyes down"),
        ("gazeLeft", "Eyes to your left"), ("gazeRight", "Eyes to your right"),
      ])
    add("freestyle", 12, [("freestyle", "Talk and laugh naturally")])
    return prompts
  }()
  static let duration = Int(plan.last!.end)
  static var clock: String { String(format: "%d:%02d", duration / 60, duration % 60) }
  let index: Int
  let offset: Double
  var prompt: Prompt { Self.plan[index] }
  var request: String { prompt.request }
  var phase: String {
    if prompt.category == "freestyle" { return offset < 2 ? "ready" : "freestyle" }
    return prompt.category == "baseline" ? "neutral" : "prompt"
  }
  init(_ elapsed: Double) {
    let i = Self.plan.firstIndex { $0.end > elapsed } ?? Self.plan.count - 1
    index = i
    offset = max(0, elapsed - Self.plan[i].start)
  }
  var countdown: Double? {
    guard prompt.category == "freestyle" else { return nil }
    return max(0, (phase == "ready" ? 2 : prompt.end - prompt.start) - offset)
  }
  var display: String { "\(index+1)/\(Self.plan.count) · \(request)" }
}

// Record the instruction active at RGB time, independently of tracking success.
struct PerformanceLog {
  private(set) var segments = [[String: Any]]()
  private var counts = Array(repeating: 0, count: Performance.plan.count)
  private var tracked = Array(repeating: 0, count: Performance.plan.count)
  mutating func record(_ stage: Performance, number: Int, timestamp: Double, faceTracked: Bool)
    -> [String: Any]
  {
    let i = stage.index
    counts[i] += 1
    if faceTracked { tracked[i] += 1 }
    if segments.last?["index"] as? Int != i || segments.last?["phase"] as? String != stage.phase {
      segments.append([
        "index": i, "id": stage.prompt.id, "requested": stage.request, "phase": stage.phase,
        "firstFrame": number, "firstTimestamp": timestamp, "trackedFrames": 0,
      ])
    }
    let last = segments.count - 1
    segments[last]["lastFrame"] = number
    segments[last]["lastTimestamp"] = timestamp
    if faceTracked {
      let n = segments[last]["trackedFrames"] as? Int ?? 0
      segments[last]["trackedFrames"] = n + 1
    }
    return [
      "expressionCue": stage.request, "expressionPhase": stage.phase, "expressionIndex": i,
      "expressionID": stage.prompt.id, "expressionCategory": stage.prompt.category,
      "secondsSincePromptStart": stage.offset,
    ]
  }
  func manifest(elapsed: Double) -> [String: Any] {
    let prompts: [[String: Any]] = Performance.plan.enumerated().map { i, p in
      [
        "index": i, "id": p.id, "requested": p.request, "category": p.category,
        "startSeconds": p.start, "endSeconds": p.end, "frames": counts[i],
        "trackedFrames": tracked[i],
        "status": counts[i] == 0
          ? (elapsed < p.start ? "notReached" : "noFrames")
          : tracked[i] == 0 ? "untracked" : "tracked",
      ]
    }
    return [
      "version": 2, "prompts": prompts, "segments": segments,
      "timeBase":
        "Prompt windows are seconds from first RGB frame, end exclusive. Segment timestamps are RGB seconds. Frame numbers start at one. Labels denote requests, not detected expressions or audio onset.",
    ]
  }
}
