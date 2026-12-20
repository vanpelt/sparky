import SwiftUI

/// The standard Settings window: General, Agents, Advanced.
struct SettingsView: View {
    var body: some View {
        TabView {
            GeneralSettings().tabItem { Label("General", systemImage: "gearshape") }
            AgentSettings().tabItem { Label("Agents", systemImage: "sparkles") }
            AdvancedSettings().tabItem { Label("Advanced", systemImage: "slider.horizontal.3") }
        }
        .frame(width: 520)
        .scenePadding()
    }
}

struct GeneralSettings: View {
    @Environment(Daemon.self) private var daemon
    @Environment(Updater.self) private var updater
    @State private var loginOn = LoginItem.enabled
    @State private var loginStatus = LoginItem.status
    @State private var failure: String?

    var body: some View {
        Form {
            Section {
                Toggle("Run prfectd at login", isOn: Binding(get: { loginOn }, set: { on in
                    do { try LoginItem.set(on) } catch { failure = error.localizedDescription }
                    loginOn = LoginItem.enabled
                    loginStatus = LoginItem.status
                }))
                .disabled(LoginItem.cliInstalled)
            } footer: {
                Text(LoginItem.cliInstalled
                     ? "prfectd runs from prfect daemon install. Turn it off there: prfect daemon uninstall."
                     : "prfectd lends your credentials to agents and shells on this Mac. Status: \(loginStatus).")
                    .foregroundStyle(.secondary)
            }
            Section("Approvals") {
                LabeledContent("Approve with", value: daemon.snapshot?.approver ?? "Your prfect tab")
                if let a = daemon.snapshot?.approving {
                    Text("\(a) is waiting for your prfect tab to allow it.").font(.caption).foregroundStyle(.secondary)
                }
            }
            UpdateSettings(updater: updater)
            if let failure { Text(failure).foregroundStyle(.red) }
        }
        .formStyle(.grouped)
    }
}

/// Updates: automatic by default, checked with prfect upgrade's checks.
struct UpdateSettings: View {
    @Bindable var updater: Updater

    var body: some View {
        Section {
            if updater.supported {
                Toggle("Install updates automatically", isOn: $updater.automatic)
                LabeledContent("Version \(updater.current)") {
                    if updater.installing {
                        ProgressView().controlSize(.small)
                    } else if updater.available, let v = updater.latest {
                        Button("Update to \(v)") { Task { await updater.install() } }
                    } else {
                        Button("Check Now") { Task { await updater.check() } }
                    }
                }
            } else {
                LabeledContent("Version", value: updater.current)
            }
        } header: {
            Text("Updates")
        } footer: {
            Group {
                if !updater.supported {
                    Text("A development build doesn't update itself.")
                } else if let p = updater.problem {
                    Text(p)
                } else if updater.available, let v = updater.latest {
                    Text("prfect \(v) is out. " + (updater.automatic ? "It installs when nothing's waiting for you." : ""))
                } else if let c = updater.checked {
                    Text("Up to date, checked \(c.formatted(.relative(presentation: .named))). Each update is checked like prfect upgrade: checksum, build provenance, signature and notarization.")
                }
            }
            .foregroundStyle(.secondary)
        }
    }
}

/// The hooks that make shells and agents use prfectd, checked on disk.
struct AgentSettings: View {
    @State private var state = HookState.read()
    @State private var note: String?

    var body: some View {
        Form {
            Section {
                row("Claude Code", "Its commands use prfectd (a SessionStart hook), and it tells prfectd its permission mode before each command (PreToolUse).", state.claude) {
                    await run(["rex", "hook", "claude", "--install"])
                }
                row("Agent skill", "Agents learn to ask with prfect want, and not to retry.", state.skill) {
                    let dir = FileManager.default.homeDirectoryForCurrentUser.appendingPathComponent(".claude/skills").path
                    await run(["rex", "skill", "--install", dir])
                }
                LabeledContent {
                    if state.shell {
                        Label("Installed", systemImage: "checkmark.circle.fill").foregroundStyle(.green)
                    } else {
                        Button("Copy Line") {
                            NSPasteboard.general.clearContents()
                            NSPasteboard.general.setString("eval \"$(prfect rex hook \(state.shellName))\"", forType: .string)
                            note = "Copied. Add it to ~/.\(state.shellName)rc."
                        }
                    }
                } label: {
                    Text("Shells in Rex")
                    Text("Panes pick prfectd up at their next prompt.").font(.caption).foregroundStyle(.secondary)
                }
            } footer: {
                if let note { Text(note).foregroundStyle(.secondary) }
            }
            RememberedRepos()
        }
        .formStyle(.grouped)
    }

    private func row(_ title: String, _ detail: String, _ done: Bool, install: @escaping () async -> Void) -> some View {
        LabeledContent {
            if done {
                Label("Installed", systemImage: "checkmark.circle.fill").foregroundStyle(.green)
            } else {
                Button("Install") { Task { await install() } }
            }
        } label: {
            Text(title)
            Text(detail).font(.caption).foregroundStyle(.secondary)
        }
    }

    private func run(_ args: [String]) async {
        let r = await CLI.run(args)
        note = r.ok ? nil : r.message
        state = HookState.read()
    }
}

struct HookState {
    var claude = false, skill = false, shell = false
    var shellName = "zsh"

    static func read() -> HookState {
        let home = FileManager.default.homeDirectoryForCurrentUser
        func text(_ p: String) -> String { (try? String(contentsOf: home.appendingPathComponent(p), encoding: .utf8)) ?? "" }
        var s = HookState()
        let claude = text(".claude/settings.json")
        s.claude = claude.contains("rex hook claude --session-start") && claude.contains("rex hook claude --report")
        s.skill = FileManager.default.fileExists(atPath: home.appendingPathComponent(".claude/skills/prfect/SKILL.md").path)
        s.shell = [".zshrc", ".bashrc", ".bash_profile", ".zprofile"].contains { text($0).contains("prfect rex hook") }
        s.shellName = (ProcessInfo.processInfo.environment["SHELL"] ?? "zsh").hasSuffix("bash") ? "bash" : "zsh"
        return s
    }
}

struct AdvancedSettings: View {
    @Environment(Daemon.self) private var daemon
    @State private var server = ""
    @State private var strict = true
    @State private var saved = false
    @State private var confirmRestart = false

    var body: some View {
        Form {
            Section {
                TextField("Vault server", text: $server, prompt: Text("https://prfect.cvp.sh"))
                Toggle("Refuse tokens prfect didn't lend", isOn: $strict)
            } footer: {
                Text("Strict: a request to a credential's hosts that carries some other token (a keychain login, say) is refused, so access goes through you.")
                    .foregroundStyle(.secondary)
            }
            Section {
                HStack {
                    if let s = daemon.snapshot {
                        Text("prfectd \(s.version) · pid \(s.pid)").font(.caption).foregroundStyle(.secondary)
                    }
                    Spacer()
                    Button("Save and Restart prfectd…") { confirmRestart = true }
                }
            }
        }
        .formStyle(.grouped)
        .task { await load() }
        .confirmationDialog("Restart prfectd?", isPresented: $confirmRestart) {
            Button("Restart", role: .destructive) { Task { await save() } }
        } message: {
            Text("Every lease in every session ends. Agents ask again when they next need something.")
        }
    }

    private func load() async {
        let r = await CLI.run(["daemon", "config"])
        struct C: Decodable { var server: String?; var strict: Bool? }
        if let c = try? JSONDecoder().decode(C.self, from: Data(r.out.utf8)) {
            server = c.server ?? daemon.snapshot?.server ?? ""
            strict = c.strict ?? true
        }
    }

    private func save() async {
        var args = ["daemon", "config", "--strict=\(strict)"]
        if !server.isEmpty { args += ["--server", server] }
        if (await CLI.run(args)).ok { LoginItem.restart() }
    }
}
