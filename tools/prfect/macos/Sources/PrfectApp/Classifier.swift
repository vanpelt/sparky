import Observation
import SwiftUI

// What prfect's classifier says (classify.go), and signing in again for a
// credential that stopped working (health.go): the views the requests,
// sessions, credentials and settings share.

/// Who's asking, and when the classifier wants you asked, why.
struct VerdictView: View {
    let verdict: Verdict
    /// Show the reassuring clues too (the detail), not just the reasons.
    var full = true

    var body: some View {
        VStack(alignment: .leading, spacing: 8) {
            if let s = verdict.summary, !s.isEmpty {
                Label(s, systemImage: verdict.ask ? "exclamationmark.shield.fill" : "checkmark.shield.fill")
                    .foregroundStyle(verdict.ask ? Color.orange : Color.green)
                    .font(.callout.weight(.medium))
            }
            if verdict.ask, !verdict.reasons.isEmpty {
                VStack(alignment: .leading, spacing: 4) {
                    Text("Why prfect asks").font(.caption.weight(.semibold)).foregroundStyle(.secondary)
                    ForEach(verdict.reasons, id: \.self) { c in
                        ClueRow(clue: c)
                    }
                }
                .padding(10)
                .frame(maxWidth: .infinity, alignment: .leading)
                .background(Color.orange.opacity(0.08), in: RoundedRectangle(cornerRadius: 8))
                .overlay(RoundedRectangle(cornerRadius: 8).strokeBorder(Color.orange.opacity(0.3)))
            }
            if full, !verdict.infos.isEmpty {
                VStack(alignment: .leading, spacing: 2) {
                    ForEach(verdict.infos, id: \.self) { c in
                        Text("· " + c.text.capitalizedFirst).font(.caption).foregroundStyle(.secondary)
                            .fixedSize(horizontal: false, vertical: true)
                    }
                }
            }
        }
    }
}

struct ClueRow: View {
    let clue: Clue
    var body: some View {
        Label {
            Text(clue.text.capitalizedFirst).fixedSize(horizontal: false, vertical: true)
        } icon: {
            Image(systemName: clue.level == "ask" ? "xmark.octagon.fill" : "exclamationmark.triangle.fill")
                .foregroundStyle(clue.level == "ask" ? Color.red : Color.orange)
        }
        .font(.callout)
    }
}

/// Runs prfect relogin for a credential: gcloud or gh opens your browser,
/// then the new login is sealed in the old one's place.
@MainActor @Observable
final class Relogin {
    static let shared = Relogin()
    private(set) var running = Set<Int64>()
    private(set) var results: [Int64: CLI.Result] = [:]

    func start(_ id: Int64) {
        guard !running.contains(id) else { return }
        running.insert(id)
        results[id] = nil
        Task {
            // A login shell: gcloud and gh are on its PATH, not the app's.
            let r = await Shell.run("'\(CLI.path.replacingOccurrences(of: "'", with: "'\\''"))' relogin '#\(id)'")
            running.remove(id)
            results[id] = r
        }
    }
}

struct ReloginButton: View {
    let id: Int64
    @State private var relogin = Relogin.shared

    var body: some View {
        HStack(spacing: 8) {
            if relogin.running.contains(id) {
                ProgressView().controlSize(.small)
                Text("Finish signing in in your browser…").font(.caption).foregroundStyle(.secondary)
            } else {
                Button("Sign In Again") { relogin.start(id) }
                if let r = relogin.results[id] {
                    Label(r.ok ? "Signed in: the new login is in your vault" : r.message,
                          systemImage: r.ok ? "checkmark.circle.fill" : "exclamationmark.triangle.fill")
                        .font(.caption).foregroundStyle(r.ok ? Color.green : Color.red)
                        .lineLimit(2).textSelection(.enabled)
                }
            }
        }
    }
}

/// The top of the credentials list: what stopped working.
struct HealthBanner: View {
    let health: [CredHealth]

    var body: some View {
        VStack(alignment: .leading, spacing: 10) {
            ForEach(health) { h in
                HStack(alignment: .top, spacing: 10) {
                    Image(systemName: "exclamationmark.triangle.fill").foregroundStyle(.orange).font(.title3)
                    VStack(alignment: .leading, spacing: 3) {
                        Text(h.name).font(.headline)
                        Text((h.hint ?? h.problem).capitalizedFirst)
                            .foregroundStyle(.secondary).fixedSize(horizontal: false, vertical: true)
                        Text("Since \(h.since.formatted(date: .abbreviated, time: .shortened))").font(.caption).foregroundStyle(.tertiary)
                    }
                    Spacer(minLength: 12)
                    if h.canRelogin { ReloginButton(id: h.id).fixedSize() }
                }
            }
        }
        .padding(12)
        .frame(maxWidth: .infinity, alignment: .leading)
        .background(Color.orange.opacity(0.08))
        .overlay(alignment: .bottom) { Divider() }
    }
}

/// What a session will likely want (classify.go: needsClassifier).
struct SuggestionRow: View {
    let clue: Clue
    var body: some View {
        HStack(alignment: .firstTextBaseline) {
            Image(systemName: clue.action == "relogin" ? "exclamationmark.triangle.fill" : "sparkles")
                .foregroundStyle(clue.action == "relogin" ? Color.orange : Color.secondary)
            Text(clue.text).fixedSize(horizontal: false, vertical: true)
            Spacer()
            if clue.action == "relogin", let id = clue.cred { ReloginButton(id: id).fixedSize() }
        }
    }
}

extension String {
    /// "the session started…" → "The session started…": clues are written
    /// to follow a colon in the log.
    /// A program's name ("gh") keeps its case.
    var capitalizedFirst: String {
        let first = prefix { $0 != " " && $0 != ":" }
        let words: Set<Substring> = ["the", "it", "its", "no", "nothing", "couldn't", "someone", "you", "google", "github"]
        return words.contains(first) ? prefix(1).uppercased() + dropFirst() : self
    }
}

// ---- what prfectd remembers ----

struct MemoryView: Decodable {
    var repo_links: [String: [String: Date]]?
    var health: [CredHealth]?
}

struct RepoLink: Identifiable, Hashable {
    var source: String
    var other: String
    var at: Date
    var id: String { source + " " + other }
}

/// Settings → Agents: the repositories you allowed sessions to reach past
/// the one they started in. Forget one, and the next session asks again.
struct RememberedRepos: View {
    @State private var links: [RepoLink] = []
    @State private var problem: String?
    var preview: [RepoLink]?

    var body: some View {
        Section {
            if links.isEmpty {
                Text(problem ?? "None yet. The first time an agent reaches past the repository its session started in, prfect asks you.")
                    .foregroundStyle(.secondary)
            }
            ForEach(links) { l in
                LabeledContent {
                    Button("Forget") { Task { await forget(l) } }
                } label: {
                    Text("\(l.source) → \(l.other)")
                    Text("Allowed \(l.at.formatted(date: .abbreviated, time: .omitted))").font(.caption).foregroundStyle(.secondary)
                }
            }
        } header: {
            Text("Remembered Repositories")
        } footer: {
            Text("Sessions that start in the first repository reach the second without asking.").foregroundStyle(.secondary)
        }
        .task { await load() }
    }

    private func load() async {
        if let preview { links = preview; return }
        let r = await CLI.run(["classify", "--memory", "--json"])
        guard r.ok, let m = try? JSONDecoder.prfect.decode(MemoryView.self, from: Data(r.out.utf8)) else {
            problem = r.ok ? nil : "prfectd isn't running: \(r.message)"
            return
        }
        links = (m.repo_links ?? [:]).flatMap { src, others in others.map { RepoLink(source: src, other: $0.key, at: $0.value) } }
            .sorted { ($0.source, $0.other) < ($1.source, $1.other) }
    }

    private func forget(_ l: RepoLink) async {
        let r = await CLI.run(["classify", "--forget", "\(l.source) \(l.other)"])
        problem = r.ok ? nil : r.message
        await load()
    }
}
