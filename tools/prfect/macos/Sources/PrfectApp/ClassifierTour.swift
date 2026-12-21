import AppKit
import SwiftUI

/// prfect.app --tour-classifier <dir>: what the classifier and credential
/// health look like, from a made-up snapshot, light and dark, as PNGs.
/// Nothing runs: no prfectd, no relogin.
@MainActor
enum ClassifierTour {
    static let json = """
    {"version":"tour","pid":1,"server":"https://prfect.example","ready":true,"strict":true,"classifying":true,"events":[],
     "catalog":[
      {"id":3,"name":"GitHub","hosts":["api.github.com","github.com","uploads.github.com"],"env":"GH_TOKEN"},
      {"id":5,"name":"OpenAI","hosts":["api.openai.com"],"env":"OPENAI_API_KEY","base_url":"https://api.openai.com/v1","base_url_env":"OPENAI_BASE_URL"},
      {"id":9,"name":"Google (me@example.com)","hosts":["oauth2.googleapis.com"],"sign":"google","project":"sparky-dev"},
      {"id":12,"name":"Linear","hosts":["api.linear.app"],"env":"LINEAR_API_KEY","from":"infra"}],
     "health":[{"id":9,"name":"Google (me@example.com)","problem":"Google refused the token: invalid_grant reauth related error (invalid_rapt) (400)","since":"2026-12-20T08:12:00Z","fix":"relogin","hint":"its gcloud login expired: sign in again"}],
     "sessions":[{"key":"session:01a23dd3","label":"sparky","rex":true,"approver":"Touch ID on Chris's MacBook Pro","seen":"2026-12-20T10:02:00Z",
       "source":"vanpelt/sparky",
       "suggest":[
        {"id":"likely-stale","level":"caution","text":"Google (me@example.com) was used in 4 of the last 5 sessions from vanpelt/sparky, and its gcloud login expired: sign in again","cred":9,"action":"relogin"},
        {"id":"likely","level":"info","text":"GitHub was used in 5 of the last 5 sessions from vanpelt/sparky","cred":3,"action":"ready"}],
       "waiting":[{"key":"3:vanpelt/other","id":3,"name":"GitHub","label":"GitHub · vanpelt/other","hosts":["api.github.com","github.com"],"repo":"vanpelt/other",
         "command":"GET api.github.com/repos/vanpelt/other/pulls","who":"gh under Claude Code (runs any command without asking) in “agent”",
         "since":"2026-12-20T10:01:30Z","expires":"EXPIRES","pane":{"Label":"agent","App":"claude"},
         "verdict":{"ask":true,"summary":"gh under Claude Code (runs any command without asking)","pid":4242,"requester":"/opt/homebrew/Cellar/gh/2.70.0/bin/gh",
          "why":"…","agent":{"name":"Claude Code","pid":4100,"mode":"bypass","signed":true},
          "signals":[
           {"id":"packaged","level":"info","text":"gh was installed by Homebrew"},
           {"id":"agent","level":"info","text":"Claude Code started it (signed by Anthropic PBC)"},
           {"id":"agent-bypass","level":"ask","text":"Claude Code runs commands without asking you (--dangerously-skip-permissions)"},
           {"id":"agent-command","level":"info","text":"Claude Code's last command: gh pr list -R vanpelt/other"},
           {"id":"seen","level":"info","text":"gh was lent GitHub 31 times before, last 2h ago"},
           {"id":"repo-new","level":"ask","text":"the session started in vanpelt/sparky and now wants vanpelt/other: allowing it lets later sessions from vanpelt/sparky reach it too"}]}}],
       "leases":[{"key":"3:vanpelt/sparky","id":3,"name":"GitHub","label":"GitHub · vanpelt/sparky","hosts":["api.github.com"],"repo":"vanpelt/sparky",
         "for":"claude in “agent”","who":"gh under Claude Code (asks before running commands)","granted":"2026-12-20T09:40:00Z","requests":14},
        {"key":"5","id":5,"name":"OpenAI","label":"OpenAI","hosts":["api.openai.com"],"for":"python3 in “shell”","who":"python3.13 eval.py under Claude Code (asks before running commands)","granted":"2026-12-20T09:50:00Z","requests":3}],
       "events":[{"at":"2026-12-20T09:40:00Z","ok":true,"text":"GitHub · vanpelt/sparky approved for this session, from your prfect tab ← gh under Claude Code (asks before running commands) in “agent”"},
        {"at":"2026-12-20T10:01:30Z","ok":false,"text":"asking for GitHub · vanpelt/other, because Claude Code runs commands without asking you (--dangerously-skip-permissions) ← gh under Claude Code in “agent”"}]}]}
    """

    static func run(into dir: String) async {
        let out = URL(fileURLWithPath: dir)
        try? FileManager.default.createDirectory(at: out, withIntermediateDirectories: true)
        let daemon = Daemon()
        daemon.connected = true
        do {
            let expires = ISO8601DateFormatter().string(from: Date.now.addingTimeInterval(8 * 60 + 20))
            daemon.snapshot = try JSONDecoder.prfect.decode(Snapshot.self, from: Data(json.replacingOccurrences(of: "EXPIRES", with: expires).utf8))
        } catch {
            print("the tour's snapshot didn't decode: \(error)"); exit(1)
        }
        guard let s = daemon.snapshot, let session = s.sessions.first, let req = session.waiting.first else { exit(1) }
        let bg = Color(nsColor: .windowBackgroundColor)
        for dark in [false, true] {
            let sfx = dark ? "-dark" : ""
            await AddCredentialTour.render(
                ScrollView { RequestCard(session: session, request: req, primary: true).padding(20) }.frame(width: 640)
                    .environment(daemon).background(bg),
                size: NSSize(width: 640, height: 520), dark: dark, to: out.appendingPathComponent("1-request\(sfx).png"))
            await AddCredentialTour.render(
                SessionDetail(session: session).environment(daemon).background(bg),
                size: NSSize(width: 640, height: 1240), dark: dark, to: out.appendingPathComponent("2-session\(sfx).png"))
            await AddCredentialTour.render(
                NavigationStack { CredentialsView() }.environment(daemon).environment(Router()).background(bg),
                size: NSSize(width: 860, height: 560), dark: dark, to: out.appendingPathComponent("3-credentials\(sfx).png"))
            let day = Date(timeIntervalSince1970: 1_797_000_000)
            await AddCredentialTour.render(
                Form { RememberedRepos(preview: [
                    RepoLink(source: "vanpelt/sparky", other: "vanpelt/other", at: day),
                    RepoLink(source: "vanpelt/sparky", other: "wandb/docs", at: day.addingTimeInterval(-86400 * 3)),
                ]) }.formStyle(.grouped).background(bg),
                size: NSSize(width: 520, height: 260), dark: dark, to: out.appendingPathComponent("4-remembered\(sfx).png"))
        }
        exit(0)
    }
}
