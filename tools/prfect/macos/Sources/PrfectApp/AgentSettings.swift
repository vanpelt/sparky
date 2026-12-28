import SwiftUI

struct HookStatus: Decodable {
    let installed: Bool
    let partial: Bool
    let path: String
    let problem: String?
}

@MainActor @Observable
final class HookStore {
    private(set) var items = [String: HookStatus]()
    private(set) var busy: String?
    private(set) var error: String?
    private(set) var note: String?
    private var revision = 0

    var needsSetup: Bool {
        Self.needsSetup(items)
    }

    static func needsSetup(_ items: [String: HookStatus]) -> Bool {
        !items.isEmpty && !items.contains { $0.key != "skill" && $0.value.installed }
    }

    func refresh() async {
        guard busy == nil else { return }
        await read()
    }

    private func read() async {
        revision += 1
        let current = revision
        let result = await CLI.run(["rex", "hook", "status"])
        guard current == revision else { return }
        guard result.ok, let status = try? JSONDecoder().decode([String: HookStatus].self, from: Data(result.out.utf8)) else {
            error = result.ok ? "Couldn’t read hook status." : result.message
            return
        }
        error = nil
        items = status
    }

    func change(_ key: String, remove: Bool, next: String) async {
        guard busy == nil else { return }
        busy = key
        note = nil
        let result = await CLI.run(["rex", "hook", key, remove ? "--uninstall" : "--install"])
        await read()
        busy = nil
        note = result.ok ? next : result.message
    }
}

struct AgentSettings: View {
    @Environment(Router.self) private var router
    private var store: HookStore { router.hooks }

    var body: some View {
        Form {
            if store.items.isEmpty && store.error == nil { ProgressView("Checking hooks…") }
            Section {
                Label(store.needsSetup ? "Choose a hook for this Mac" : "Hooks on this Mac",
                      systemImage: "puzzlepiece.extension").font(.headline)
                Text("Start with the tool you use. A hook connects it to prfect so you can approve credential requests here.").fixedSize(horizontal: false, vertical: true)
                if let message = store.error ?? store.note {
                    Text(message).foregroundStyle(.secondary).textSelection(.enabled)
                }
            }
            Section("Agents") {
                row("codex", "Codex", "Teaches Codex how to request credentials for individual commands. On next launch, open /hooks and trust the prfect SessionStart hook.",
                    next: "Restart Codex, then review prfect in /hooks and trust it. Start a new session to use it.")
                row("claude", "Claude Code", "Connects each Bash command and reports Claude’s permission mode. Works even if prfect starts later.",
                    next: "Restart Claude Code to pick up the hooks.")
            }
            Section {
                row("zsh", "Zsh", "Loads prfect at the prompt in new Rex panes.", next: "Open a new Zsh pane in Rex.")
                row("bash", "Bash", "Connects interactive and login shells in Rex.", next: "Open a new Bash pane in Rex.")
            } header: {
                Text("Shells in Rex")
            } footer: {
                Text("A shell hook alone works for commands and agents that inherit a connected prompt’s environment. Already running apps and sandboxes that filter it won’t pick it up. Use an agent hook when launching outside Rex.")
            }
            Section("Optional") {
                row("skill", "Claude skill", "Explains when to ask for access and how to handle a denial. A skill alone doesn’t connect Claude.", next: "Restart Claude Code to load the skill.")
            }
            RememberedRepos()
        }
        .formStyle(.grouped)
        .frame(minHeight: 400)
        .task { await store.refresh() }
    }

    @ViewBuilder private func row(_ key: String, _ name: String, _ description: String, next: String) -> some View {
        if let item = store.items[key] {
            HStack(alignment: .top, spacing: 12) {
                VStack(alignment: .leading, spacing: 4) {
                    HStack {
                        Text(name).fontWeight(.medium)
                        if item.installed {
                            Label("Configured", systemImage: "checkmark.circle.fill").foregroundStyle(.green).font(.caption)
                        } else if item.partial {
                            Text("Incomplete").foregroundStyle(.orange).font(.caption)
                        }
                    }
                    Text(item.problem ?? description).font(.callout).foregroundStyle(.secondary)
                        .fixedSize(horizontal: false, vertical: true)
                    Text(item.path.replacingOccurrences(of: NSHomeDirectory() + "/", with: "~/"))
                        .font(.caption.monospaced()).foregroundStyle(.secondary).textSelection(.enabled)
                }
                Spacer(minLength: 0)
                if store.busy == key {
                    ProgressView().controlSize(.small)
                } else if item.problem == nil {
                    VStack {
                        if !item.installed {
                            Button(item.partial ? "Repair" : "Install") {
                                Task { await store.change(key, remove: false, next: next) }
                            }
                        }
                        if item.installed || item.partial {
                            Button("Uninstall") {
                                Task { await store.change(key, remove: true, next: "Removed from \(name). Restart the shell or agent for this change to take effect.") }
                            }
                        }
                    }.disabled(store.busy != nil)
                }
            }.padding(.vertical, 4)
        }
    }
}
