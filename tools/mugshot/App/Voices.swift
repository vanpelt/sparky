import AVFoundation
import SwiftUI

final class CueVoice {
  static let packs = ["im_nicola", "af_heart", "am_michael"]
  static let prompts: [String] = {
    guard let url = Bundle.main.url(forResource: "Cues", withExtension: "json"),
      let data = try? Data(contentsOf: url)
    else { return [] }
    return (try? JSONDecoder().decode([String].self, from: data)) ?? []
  }()
  static func installed() -> [AVSpeechSynthesisVoice] {
    AVSpeechSynthesisVoice.speechVoices().filter {
      $0.language.hasPrefix("en-") && $0.quality == .premium
        && !$0.voiceTraits.contains(.isNoveltyVoice) && !$0.voiceTraits.contains(.isPersonalVoice)
    }.sorted { $0.name < $1.name }
  }
  static func selected() -> String {
    let id = UserDefaults.standard.string(forKey: "cueVoice") ?? ""
    if packs.contains(id) || installed().contains(where: { $0.identifier == id }) { return id }
    return packs[0]
  }
  private var clip: AVAudioPlayer?
  private let speech = AVSpeechSynthesizer()
  var isSpeaking: Bool { clip?.isPlaying == true || speech.isSpeaking }
  func stop() {
    clip?.stop()
    speech.stopSpeaking(at: .immediate)
  }
  func play(_ text: String, id: String) {
    if !Self.packs.contains(id), let voice = AVSpeechSynthesisVoice(identifier: id),
      voice.quality == .premium
    {
      let line = AVSpeechUtterance(string: text)
      line.voice = voice
      speech.speak(line)
      return
    }
    let pack = Self.packs.contains(id) ? id : Self.packs[0]
    guard let index = Self.prompts.firstIndex(of: text),
      let url = Bundle.main.url(forResource: "\(pack)-\(index)", withExtension: "m4a")
    else { return }
    clip = try? AVAudioPlayer(contentsOf: url)
    clip?.play()
  }
}

struct VoiceOptions: View {
  @ObservedObject var camera: Capture
  @AppStorage("cueVoice") var selection = "im_nicola"
  @State var voices = CueVoice.installed()
  @Environment(\.scenePhase) var phase
  var body: some View {
    HStack {
      Picker("Voice", selection: $selection) {
        Text("Nicola · Italiano").tag("im_nicola")
        Text("Heart · Neural").tag("af_heart")
        Text("Michael · Neural").tag("am_michael")
        ForEach(voices, id: \.identifier) { v in
          Text("\(v.name) · \(v.language) Premium").tag(v.identifier)
        }
      }.pickerStyle(.menu)
      Spacer()
      Button("Preview", systemImage: "play.fill") { camera.previewVoice() }
    }.font(.subheadline)
      .onAppear { selection = CueVoice.selected() }
      .onChange(of: phase) { _, p in
        if p == .active {
          voices = CueVoice.installed()
          selection = CueVoice.selected()
        }
      }
  }
}
