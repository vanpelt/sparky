import AppKit

/// Brings your prfect tab forward: the approval prompt lives in the tab that
/// answered prfectd, not at a URL, so a new tab wouldn't show it. The app
/// asks the browser (Apple Events; macOS asks you once per browser) to
/// select the vault's tab whose title starts with ● (a prompt is up in it),
/// in any browser, else the vault's tab in the browser that answered, and
/// raise its window. With no such tab, or a browser that can't be scripted,
/// it opens the vault.
enum TabFocus {
    /// Scriptable browsers by the name the tab reports (web/pair.js
    /// browserName): Chrome's covers the browsers built on it.
    private static let families: [String: [String]] = [
        "Safari": ["com.apple.Safari", "com.apple.SafariTechnologyPreview"],
        "Chrome": ["com.google.Chrome", "company.thebrowser.Browser", "com.brave.Browser", "com.vivaldi.Vivaldi", "org.chromium.Chromium", "com.google.Chrome.canary"],
        "Edge": ["com.microsoft.edgemac"],
    ]

    static func show(server: String, reported: String?) {
        let url = server.hasSuffix("/") ? server : server + "/"
        DispatchQueue.global().async {
            // The reported browser's family first, then any other running one.
            var order = families[reported ?? ""] ?? []
            for ids in families.values { order += ids.filter { !order.contains($0) } }
            let running = order.compactMap { id -> (String, Bool)? in
                guard let name = NSRunningApplication.runningApplications(withBundleIdentifier: id).first?.localizedName else { return nil }
                return (name, id.hasPrefix("com.apple.Safari"))
            }
            for waiting in [true, false] {
                for (name, safari) in running where focus(appName: name, safari: safari, prefix: url, waiting: waiting) { return }
            }
            DispatchQueue.main.async {
                if let u = URL(string: url) { NSWorkspace.shared.open(u) }
            }
        }
    }

    /// waiting: only a tab whose title starts with ● (web/app.js modal).
    private static func focus(appName: String, safari: Bool, prefix: String, waiting: Bool) -> Bool {
        let app = appName.replacingOccurrences(of: "\"", with: "")
        let p = prefix.replacingOccurrences(of: "\"", with: "")
        let select = safari ? "set current tab of w to t" : "set active tab index of w to i"
        let title = safari ? "name of t" : "title of t"
        let marked = waiting ? " and ((\(title) as text) starts with \"● \")" : ""
        let script = """
        tell application "\(app)"
            repeat with w in windows
                set i to 0
                repeat with t in tabs of w
                    set i to i + 1
                    if (URL of t as text) starts with "\(p)"\(marked) then
                        \(select)
                        set index of w to 1
                        activate
                        return true
                    end if
                end repeat
            end repeat
        end tell
        return false
        """
        var err: NSDictionary?
        let r = NSAppleScript(source: script)?.executeAndReturnError(&err)
        return err == nil && r?.booleanValue == true
    }
}
