import AppKit
import SwiftUI

/// prfect.app --tour-add-credential <dir>: the New Credential sheet at each
/// step, light and dark, as PNGs. Nothing is added: no step runs prfect add.
@MainActor
enum AddCredentialTour {
    struct Stop {
        var name: String
        var kind: CredKind?
        var source: CredSource = .paste
        var fill: ((CredDraft) async -> Void)?
        var done: (String?, [String])?
        var failure: String?
    }

    static func stops(key: URL?) -> [Stop] {
        [
            Stop(name: "1-gallery"),
            Stop(name: "2-openai", kind: .openai) { $0.secret = "sk-proj-abcdefghijklmnopqrstuvwxyz0123456789" },
            Stop(name: "3-openai-wrong-shape", kind: .openai) { $0.secret = "ghp_notanopenaikey00000000000000000" },
            Stop(name: "4-github", kind: .github),
            Stop(name: "5-github-paste", kind: .github, source: .paste) { $0.source = .paste },
            Stop(name: "6-env", kind: .anthropic, source: .env("ANTHROPIC_API_KEY")),
            Stop(name: "7-aws", kind: .aws) { $0.source = .paste; $0.keyID = "AKIAIOSFODNN7EXAMPLE"; $0.secret = "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY" },
            Stop(name: "8-google", kind: .google),
            Stop(name: "9-jwt", kind: .jwt) { d in
                d.appStoreConnect()
                d.claims[0].value = "69a6de7e-0000-47e3-e053-5b8c7c11a4d1"
                if let key { await d.inspect(key) }
            },
            Stop(name: "10-custom", kind: .custom) { d in
                d.name = "Linear"; d.hosts = "api.linear.app"; d.env = "LINEAR_API_KEY"; d.header = "Authorization: {secret}"; d.secret = "lin_api_xxxxxxxxxxxxxxxx"
            },
            Stop(name: "10b-oauth", kind: .oauth, source: .url("https://mcp.linear.app/mcp")),
            Stop(name: "11-failure", kind: .cloudflare, fill: { $0.secret = "abcdefabcdefabcdefabcdefabcdefabcdef1234" }, failure: "your prfect tab isn't open: open it and try again"),
            Stop(name: "12-done", kind: .aws, done: ("14", ["Commands get $AWS_ENDPOINT_URL and a placeholder key, so they need no certificate. Bedrock and SageMaker runtime get their own AWS_ENDPOINT_URL_*.",
                                                           "the key is still in ~/.aws/credentials: remove it there once prfect works for you.",
                                                           "prfectd has it: every session can ask for it now."])),
        ]
    }

    static func run(into dir: String) async {
        let out = URL(fileURLWithPath: dir)
        try? FileManager.default.createDirectory(at: out, withIntermediateDirectories: true)
        // App Store Connect's kind of key, made for the tour.
        let key = out.appendingPathComponent("AuthKey_TOUR123ABC.p8")
        let gen = Process()
        gen.executableURL = URL(fileURLWithPath: "/usr/bin/openssl")
        gen.arguments = ["genpkey", "-algorithm", "EC", "-pkeyopt", "ec_paramgen_curve:P-256", "-pkeyopt", "ec_param_enc:named_curve", "-out", key.path]
        try? gen.run(); gen.waitUntilExit()

        let daemon = Daemon()
        daemon.connected = true
        for stop in stops(key: key) {
            for dark in [false, true] where !(dark && !["1-gallery", "2-openai", "9-jwt", "10b-oauth", "12-done"].contains(stop.name)) {
                // The window's background: an offscreen render doesn't draw one.
                let view = AddCredentialSheet(tour: stop).environment(daemon).background(Color(nsColor: .windowBackgroundColor))
                let host = NSHostingView(rootView: view)
                host.frame = NSRect(x: 0, y: 0, width: 680, height: 620)
                let win = NSWindow(contentRect: host.frame, styleMask: [.titled], backing: .buffered, defer: false)
                win.appearance = NSAppearance(named: dark ? .darkAqua : .aqua)
                win.contentView = host
                win.setFrameOrigin(NSPoint(x: -4000, y: -4000)) // off screen
                win.orderFrontRegardless()
                try? await Task.sleep(for: .seconds(stop.name == "1-gallery" ? 6 : 2.5))
                host.layoutSubtreeIfNeeded()
                guard let rep = host.bitmapImageRepForCachingDisplay(in: host.bounds) else { continue }
                host.cacheDisplay(in: host.bounds, to: rep)
                let file = out.appendingPathComponent(stop.name + (dark ? "-dark" : "") + ".png")
                try? rep.representation(using: .png, properties: [:])?.write(to: file)
                print(file.path)
                win.orderOut(nil)
            }
        }
        // The list of credentials, one of each kind, from a made-up snapshot.
        let json = """
        {"version":"tour","pid":1,"server":"https://prfect.example","ready":true,"strict":false,"sessions":[],"events":[],"catalog":[
         {"id":3,"name":"GitHub","hosts":["api.github.com","github.com","uploads.github.com"],"env":"GH_TOKEN"},
         {"id":5,"name":"OpenAI","hosts":["api.openai.com"],"env":"OPENAI_API_KEY","base_url":"https://api.openai.com/v1","base_url_env":"OPENAI_BASE_URL"},
         {"id":8,"name":"AWS (work)","hosts":["*.amazonaws.com"],"env":"AWS_SECRET_ACCESS_KEY","sign":"aws-sigv4"},
         {"id":9,"name":"Google (deployer@proj.iam.gserviceaccount.com)","hosts":["oauth2.googleapis.com"],"sign":"google","project":"proj"},
         {"id":11,"name":"App Store Connect","hosts":["api.appstoreconnect.apple.com"],"sign":"jwt"},
         {"id":12,"name":"Linear","hosts":["api.linear.app"],"env":"LINEAR_API_KEY","from":"infra"}]}
        """
        daemon.snapshot = try? JSONDecoder.prfect.decode(Snapshot.self, from: Data(json.utf8))
        for dark in [false, true] {
            let view = NavigationStack { CredentialsView() }
                .environment(daemon).environment(Router())
                .background(Color(nsColor: .windowBackgroundColor))
            await render(view, size: NSSize(width: 860, height: 360), dark: dark, to: out.appendingPathComponent("13-list" + (dark ? "-dark" : "") + ".png"))
        }
        try? FileManager.default.removeItem(at: key)
        exit(0)
    }

    static func render(_ view: some View, size: NSSize, dark: Bool, to file: URL) async {
        let host = NSHostingView(rootView: view)
        host.frame = NSRect(origin: .zero, size: size)
        let win = NSWindow(contentRect: host.frame, styleMask: [.titled], backing: .buffered, defer: false)
        win.appearance = NSAppearance(named: dark ? .darkAqua : .aqua)
        win.contentView = host
        win.setFrameOrigin(NSPoint(x: -4000, y: -4000))
        win.orderFrontRegardless()
        try? await Task.sleep(for: .seconds(1.5))
        host.layoutSubtreeIfNeeded()
        guard let rep = host.bitmapImageRepForCachingDisplay(in: host.bounds) else { return }
        host.cacheDisplay(in: host.bounds, to: rep)
        try? rep.representation(using: .png, properties: [:])?.write(to: file)
        print(file.path)
        win.orderOut(nil)
    }
}
