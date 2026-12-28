import SwiftUI
import UniformTypeIdentifiers

// New Credential: pick a service (what's already on this Mac first), fill
// in a form made for its kind, see how agents will get it, add. The bundled
// prfect does the work (prfect add …): the secret goes to it on stdin, or
// it reads the file or login itself, so parsing and sealing stay in one
// place (add.go). prfect add-sources says what's on this Mac, never a
// secret.

// MARK: - What prfect add can take from this Mac

struct AddSources: Decodable {
    struct Preset: Decodable {
        var id: String
        var name: String
        var hosts: [String]
        var env: String?
        var header: String?
        var base_url: String?
        var base_url_env: String?
        var hint: String?
        var prefixes: [String]?
    }
    struct GitHub: Decodable { var gh_login: String?; var rotating: Bool?; var moved: Bool? }
    struct AWSProfile: Decodable, Hashable { var name: String; var key_id: String; var session: Bool? }
    struct AWS: Decodable { var file: String?; var profiles: [AWSProfile]?; var sso: [String]? }
    struct ADC: Decodable { var file: String; var type: String; var email: String?; var project: String?; var lends: Bool }
    struct Google: Decodable { var adc: ADC?; var account: String?; var project: String? }
    struct Key: Decodable { var algs: [String]?; var type: String?; var error: String? }

    var wrangler: Bool?
    var presets: [Preset]
    var github: GitHub
    var aws: AWS
    var google: Google
    var key: Key?

    func preset(_ id: String) -> Preset? { presets.first { $0.id == id } }

    static func load(key: URL? = nil) async -> AddSources? {
        var args = ["add-sources"]
        if let key { args += ["--key", key.path] }
        let r = await CLI.run(args)
        return try? JSONDecoder().decode(AddSources.self, from: Data(r.out.utf8))
    }
}

// MARK: - Kinds of credential, and how each looks

enum CredKind: String, CaseIterable, Identifiable {
    case openai, anthropic, github, npm, huggingface, aws, google, cloudflare, oauth, jwt, custom
    case netrc, gitCredentials = "git-credentials"
    var id: String { rawValue }

    enum Group: String, CaseIterable {
        case ai = "AI Models", code = "Code & Packages", cloud = "Cloud", other = "Anything Else"
    }

    var group: Group? {
        switch self {
        case .openai, .anthropic: .ai
        case .github, .npm, .huggingface: .code
        case .aws, .google, .cloudflare: .cloud
        case .oauth, .jwt, .custom: .other
        case .netrc, .gitCredentials: nil // only from what's on this Mac
        }
    }

    /// A plain token from prfect add's presets.
    var isPreset: Bool { [.openai, .anthropic, .github, .npm, .huggingface, .cloudflare].contains(self) }

    var style: ServiceStyle {
        switch self {
        case .openai: ServiceStyle(name: "OpenAI", symbol: "sparkles", tint: .teal, blurb: "By base URL, no certificate", keyURL: "https://platform.openai.com/api-keys")
        case .anthropic: ServiceStyle(name: "Anthropic", symbol: "staroflife", tint: .orange, blurb: "By base URL, no certificate", keyURL: "https://console.anthropic.com/settings/keys")
        case .github: ServiceStyle(name: "GitHub", symbol: "chevron.left.forwardslash.chevron.right", tint: .indigo, blurb: "One repository at a time", keyURL: "https://github.com/settings/tokens")
        case .npm: ServiceStyle(name: "npm", symbol: "shippingbox", tint: .red, blurb: "Registry token", keyURL: "https://www.npmjs.com/settings/~/tokens")
        case .huggingface: ServiceStyle(name: "Hugging Face", symbol: "face.smiling", tint: .yellow, blurb: "Hub token", keyURL: "https://huggingface.co/settings/tokens")
        case .aws: ServiceStyle(name: "AWS", symbol: "server.rack", tint: .orange, blurb: "Signed per request, no certificate", keyURL: "https://console.aws.amazon.com/iam/home#/security_credentials")
        case .google: ServiceStyle(name: "Google Cloud", symbol: "cloud", tint: .blue, blurb: "Access tokens, never the key", keyURL: "https://console.cloud.google.com/iam-admin/serviceaccounts")
        case .cloudflare: ServiceStyle(name: "Cloudflare", symbol: "bolt.horizontal.circle", tint: .orange, blurb: "Wrangler OAuth or API token", keyURL: "https://dash.cloudflare.com/profile/api-tokens")
        case .oauth: ServiceStyle(name: "MCP Server (OAuth)", symbol: "person.badge.key", tint: .green, blurb: "Sign in once, short-lived tokens", keyURL: nil)
        case .jwt: ServiceStyle(name: "Signed Tokens (JWT)", symbol: "signature", tint: .purple, blurb: "Minted per request from your key", keyURL: nil)
        case .custom: ServiceStyle(name: "Other API", symbol: "puzzlepiece.extension", tint: .gray, blurb: "Any key in a header or variable", keyURL: nil)
        case .netrc: ServiceStyle(name: ".netrc", symbol: "doc.text", tint: .brown, blurb: "Passwords by host", keyURL: nil)
        case .gitCredentials: ServiceStyle(name: "git credentials", symbol: "doc.text", tint: .brown, blurb: "git's stored passwords", keyURL: nil)
        }
    }
}

struct ServiceStyle {
    var name: String
    var symbol: String
    var tint: Color
    var blurb: String
    var keyURL: String?

    /// How a credential already in the vault looks, from what the catalog
    /// says about it (never its secret).
    static func of(_ e: CatalogEntry) -> ServiceStyle {
        if e.kind == "github-app" {
            return ServiceStyle(name: "GitHub App", symbol: "app.badge", tint: .indigo, blurb: "", keyURL: nil)
        }
        switch e.sign {
        case "aws-sigv4": return CredKind.aws.style
        case "google": return CredKind.google.style
        case "jwt": return CredKind.jwt.style
        case "oauth":
            if e.hosts.contains("api.github.com") { return CredKind.github.style }
            return e.hosts.contains("api.cloudflare.com") ? CredKind.cloudflare.style : CredKind.oauth.style
        default: break
        }
        let hosts = Set(e.hosts)
        for k in CredKind.allCases where k.isPreset {
            let h: [String] = switch k {
            case .openai: ["api.openai.com"]
            case .anthropic: ["api.anthropic.com"]
            case .github: ["api.github.com", "github.com"]
            case .npm: ["registry.npmjs.org"]
            case .huggingface: ["huggingface.co"]
            case .cloudflare: ["api.cloudflare.com"]
            default: []
            }
            if !hosts.isDisjoint(with: h) { return k.style }
        }
        return ServiceStyle(name: "API credential", symbol: "key", tint: .gray, blurb: "", keyURL: nil)
    }
}

/// A service's mark: its symbol on a tinted tile.
struct ServiceIcon: View {
    var style: ServiceStyle
    var size: CGFloat = 32

    // Simple Icons 13.21.0, bundled so opening the vault makes no network requests.
    private static let marks: [String: NSImage] = [
        "Cloudflare": "cloudflare", "OpenAI": "openai", "Anthropic": "anthropic",
        "GitHub": "github", "GitHub App": "github", "npm": "npm",
        "Hugging Face": "huggingface", "AWS": "amazonwebservices", "Google Cloud": "googlecloud"
    ].compactMapValues { slug in
        Bundle.main.url(forResource: slug, withExtension: "svg", subdirectory: "Logos")
            .flatMap { NSImage(contentsOf: $0) }
    }

    var body: some View {
        RoundedRectangle(cornerRadius: size * 0.26, style: .continuous)
            .fill(style.tint.gradient)
            .frame(width: size, height: size)
            .overlay {
                if let mark = Self.marks[style.name] {
                    Image(nsImage: mark).renderingMode(.template).resizable().scaledToFit()
                        .frame(width: size * 0.73, height: size * 0.73).foregroundStyle(.white)
                } else {
                    Image(systemName: style.symbol)
                        .font(.system(size: size * 0.48, weight: .semibold))
                        .foregroundStyle(.white)
                }
            }
            .shadow(color: style.tint.opacity(0.25), radius: 2, y: 1)
    }
}

// MARK: - Where the secret comes from

enum CredSource: Hashable {
    case wrangler, keychain(String, String)
    case paste
    case ghLogin, ghRotating, gitLogin       // github: gh's login, git's stored one
    case env(String)             // a variable in your shell (its startup files)
    case awsProfile(String)      // ~/.aws/credentials
    case gcloud                  // application default credentials
    case file                    // google, jwt: a key file
    case importFile              // netrc, git-credentials: the whole file
    case url(String)             // oauth: the server to sign in to (an MCP server in Claude Code's config)

    /// Takes the secret from where it was, leaving a placeholder there.
    var exclusive: Bool { self == .wrangler || self == .ghRotating }

    var moves: Bool {
        switch self {
        case .wrangler, .ghLogin, .ghRotating, .gitLogin, .env, .importFile: true
        default: false
        }
    }

    /// Whether adding kind from here moves it. AWS keys never move: prfect
    /// add aws leaves them where they are (and takes no --keep).
    func moves(for kind: CredKind) -> Bool { moves && kind != .aws }

    /// prfect add runs in your login shell, to see your shell's variables.
    var needsLoginShell: Bool { if case .env = self { true } else { false } }
}

/// Something prfect audit found that prfect add can take, as a card.
struct FoundItem: Identifiable {
    var kind: CredKind
    var source: CredSource
    var title: String
    var places: [String]
    var detail: String?          // what's there, when the place says too little
    var id: String { kind.rawValue + "|" + "\(source)" }

    /// The cards for the audit's findings: one per move (gh's login is in
    /// the keychain and hosts.yml, say, and moves once).
    static func from(_ findings: [AuditStore.Finding], sources: AddSources?) -> [FoundItem] {
        var out: [FoundItem] = []
        for f in findings where f.lends == true {
            guard let move = f.move, var item = parse(move, sources: sources) else { continue }
            if item.source == .wrangler && sources?.wrangler == false { continue }
            if let i = out.firstIndex(where: { $0.id == item.id }) {
                out[i].places.append(f.where)
            } else {
                item.places = [f.where]
                if item.source == .importFile { item.detail = f.what }
                out.append(item)
            }
        }
        if sources?.wrangler == true {
            out.removeAll { item in
                if case .keychain = item.source { return item.kind == .cloudflare }
                return false
            }
            if !out.contains(where: { $0.source == .wrangler }) {
                out.insert(FoundItem(kind: .cloudflare, source: .wrangler, title: "Cloudflare · Wrangler OAuth",
                                     places: ["Default Wrangler login"]), at: 0)
            }
        }
        return out
    }

    /// Reads a suggested `prfect add …` command.
    static func parse(_ move: String, sources: AddSources?) -> FoundItem? {
        let w = shellWords(move)
        guard w.count >= 3, w[0] == "prfect", w[1] == "add", let kind = CredKind(rawValue: w[2]) else { return nil }
        func after(_ flag: String) -> String? {
            guard let i = w.firstIndex(of: flag), i + 1 < w.count else { return nil }
            return w[i + 1]
        }
        let source: CredSource
        var title = kind.style.name
        if kind == .oauth, w.count >= 4 {
            let u = w[3]
            return FoundItem(kind: kind, source: .url(u), title: URL(string: u)?.host() ?? u, places: [])
        }
        if kind == .cloudflare, w.contains("--from-wrangler") {
            source = .wrangler
            title = "Cloudflare · Wrangler OAuth"
        } else if let service = after("--from-keychain"), let account = after("--keychain-account") {
            source = .keychain(service, account)
            title += " · Keychain"
        } else if let v = after("--from-env") {
            source = kind == .aws ? .env("AWS_ACCESS_KEY_ID") : .env(kind == .custom ? (after("--env") ?? v) : v)
            title = kind == .aws ? "AWS keys in your shell" : "$" + (kind == .custom ? (after("--env") ?? v) : v)
        } else if w.contains("--from-gh") {
            source = w.contains("--expiring") || sources?.github.rotating == true ? .ghRotating : .ghLogin
            title = (source == .ghRotating ? "Rotating gh login" : "gh login") + (sources?.github.gh_login.map { " · \($0)" } ?? "")
        } else if w.contains("--from-git") {
            source = .gitLogin
            title = "git's GitHub login"
        } else if let p = after("--profile") {
            source = .awsProfile(p)
            title = "AWS profile “\(p)”"
        } else if w.contains("--from-gcloud") {
            source = .gcloud
            title = sources?.google.adc?.email ?? sources?.google.account.map { "gcloud · \($0)" } ?? "gcloud login"
        } else if kind == .netrc || kind == .gitCredentials {
            source = .importFile
            title = kind == .netrc ? "Passwords in ~/.netrc" : "Passwords in ~/.git-credentials"
        } else {
            return nil
        }
        return FoundItem(kind: kind, source: source, title: title, places: [])
    }
}

/// Splits a command the way a shell would, without running anything:
/// 'single' and "double" quotes, and backslash escapes ('work team' is one
/// word; 'it'\''s' is it's).
func shellWords(_ s: String) -> [String] {
    var words: [String] = []
    var cur = ""
    var inWord = false
    var quote: Character?
    var escape = false
    for ch in s {
        if escape {
            cur.append(ch); escape = false; inWord = true
            continue
        }
        switch (quote, ch) {
        case ("'", "'"), ("\"", "\""):
            quote = nil
        case ("'", _):
            cur.append(ch)
        case ("\"", "\\"), (nil, "\\"):
            escape = true
        case ("\"", _):
            cur.append(ch)
        case (nil, "'"), (nil, "\""):
            quote = ch; inWord = true
        case (nil, " "), (nil, "\t"), (nil, "\n"):
            if inWord { words.append(cur); cur = ""; inWord = false }
        default:
            cur.append(ch); inWord = true
        }
    }
    if inWord { words.append(cur) }
    return words
}

// MARK: - The draft: everything the forms fill in

@MainActor @Observable
final class CredDraft {
    var kind: CredKind = .openai
    var source: CredSource = .paste
    var name = ""
    var secret = ""
    // custom (and jwt)
    var hosts = ""
    var env = ""
    var header = "Authorization: Bearer {secret}"
    var baseURL = ""
    var baseURLEnv = ""
    // aws
    var keyID = ""
    // google
    var project = ""
    // google and jwt: the key file
    var file: URL?
    var fileInfo: String?    // what it is (a service account's email, a key's type)
    var fileError: String?
    // jwt
    var algs: [String] = []
    var alg = "ES256"
    var kid = ""
    var kidFromFile: String?  // the kid taken from an AuthKey_<id>.p8 name, so a new file replaces it
    var claims: [Claim] = [Claim(name: "iss", value: "")]
    var ttl = 5             // minutes
    var keep = false        // leave the original where it was
    // oauth
    var url = ""

    struct Claim: Identifiable {
        var id = UUID()
        var name: String
        var value: String
    }

    /// Starts over for kind, from source.
    func reset(_ kind: CredKind, source: CredSource = .paste, sources: AddSources?) {
        self.kind = kind
        self.source = source
        name = ""; secret = ""; hosts = ""; env = ""; baseURL = ""; baseURLEnv = ""
        header = "Authorization: Bearer {secret}"
        keyID = ""; project = ""; file = nil; fileInfo = nil; fileError = nil
        algs = []; alg = "ES256"; kid = ""; kidFromFile = nil; claims = [Claim(name: "iss", value: "")]; ttl = 5; keep = false
        url = ""
        switch (kind, source) {
        case (.oauth, .url(let u)):
            url = u
        case (.custom, .env(let v)):
            env = v
        case (.aws, .paste):
            if let p = sources?.aws.profiles?.first { self.source = .awsProfile(p.name) }
        case (.google, .paste):
            self.source = sources?.google.adc?.lends == true ? .gcloud : .file
        case (.cloudflare, .paste) where sources?.wrangler == true:
            self.source = .wrangler
        case (.github, .paste):
            if let login = sources?.github.gh_login, sources?.github.moved != true, !login.isEmpty { self.source = sources?.github.rotating == true ? .ghRotating : .ghLogin }
        case (.jwt, _):
            self.source = .file
        default: break
        }
    }

    /// App Store Connect's API keys, filled in.
    func appStoreConnect() {
        name = "App Store Connect"
        hosts = "api.appstoreconnect.apple.com"
        header = "Authorization: Bearer {secret}"
        alg = "ES256"
        claims = [Claim(name: "iss", value: ""), Claim(name: "aud", value: "appstoreconnect-v1")]
        ttl = 20
    }

    var hostList: [String] {
        hosts.split(whereSeparator: { $0 == "," || $0 == " " || $0 == "\n" }).map(String.init).filter { !$0.isEmpty }
    }

    /// Why Add is off, if it is.
    func problem(_ s: AddSources?) -> String? {
        switch kind {
        case .oauth:
            let u = URL(string: url.trimmingCharacters(in: .whitespaces))
            if url.isEmpty { return "Give the server's URL" }
            if u?.scheme != "https" || u?.host() == nil { return "The URL is https://…" }
        case .custom:
            if name.isEmpty { return "Name it" }
            if hostList.isEmpty { return "Say which hosts it's for" }
            if env.isEmpty && header.isEmpty { return "Give a variable, a header, or both" }
            if !header.isEmpty && !header.contains("{secret}") { return "The header needs {secret} where the key goes" }
            if !baseURL.isEmpty && (!baseURL.hasPrefix("https://") || baseURLEnv.isEmpty) { return "A base URL is https://, with the variable tools read it from" }
        case .jwt:
            if name.isEmpty { return "Name it" }
            if hostList.isEmpty { return "Say which hosts it's for" }
            if file == nil { return "Choose the private key" }
            if fileError != nil && alg != "HS256" { return fileError }
            if !header.contains("{secret}") { return "The header needs {secret} where the token goes" }
            if claims.contains(where: { $0.name.isEmpty != $0.value.isEmpty }) { return "Every claim needs a name and a value" }
            if claims.contains(where: { $0.name == "iat" || $0.name == "exp" }) { return "iat and exp are made for each token" }
        case .aws:
            if source == .paste && (keyID.isEmpty || secret.isEmpty) { return "Paste both halves of the key" }
            if case .awsProfile(let p) = source, p.isEmpty { return "Choose a profile" }
        case .google:
            if source == .file && file == nil { return "Choose the service account key" }
            if source == .file, let e = fileError { return e }
            if source == .gcloud && s?.google.adc?.lends != true { return "Run gcloud auth application-default login first" }
        default:
            if source == .paste && secret.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty { return "Paste the key" }
        }
        return nil
    }

    /// The prfect add command: its arguments, and what goes on stdin.
    var command: (args: [String], stdin: Data?) {
        if kind == .oauth { // it signs in, in your browser: nothing to paste
            var a = ["add", "oauth", url.trimmingCharacters(in: .whitespaces)]
            if !name.isEmpty { a += ["--name", name] }
            return (a, nil)
        }
        var a = ["add", kind.rawValue]
        var stdin: Data?
        if !name.isEmpty && kind != .netrc && kind != .gitCredentials { a += ["--name", name] }
        switch kind {
        case .custom, .jwt:
            a += ["--hosts", hostList.joined(separator: ",")]
            if !env.isEmpty { a += ["--env", env] }
            if !header.isEmpty { a += ["--header", header] }
            if !baseURL.isEmpty { a += ["--base-url", baseURL, "--base-url-env", baseURLEnv] }
        default: break
        }
        switch source {
        case .paste:
            if kind == .aws { a += ["--key-id", keyID.trimmingCharacters(in: .whitespacesAndNewlines)] }
            stdin = Data(secret.utf8)
        case .wrangler: a.append("--from-wrangler")
        case .keychain(let service, let account): a += ["--from-keychain", service, "--keychain-account", account]
        case .ghLogin: a.append("--from-gh")
        case .ghRotating: a += ["--from-gh", "--expiring"]
        case .gitLogin: a.append("--from-git")
        case .env(let v): a += ["--from-env", kind == .aws ? "AWS_SECRET_ACCESS_KEY" : v]
        case .awsProfile(let p): a += ["--profile", p]
        case .gcloud: a.append("--from-gcloud")
        case .file: if let file { a += ["--file", file.path] }
        case .importFile, .url: break
        }
        if kind == .google && !project.isEmpty { a += ["--project", project] }
        if kind == .jwt {
            a += ["--alg", alg, "--ttl", "\(ttl)m"]
            if !kid.isEmpty { a += ["--kid", kid] }
            for c in claims where !c.name.isEmpty { a += ["--claim", "\(c.name)=\(c.value)"] }
        }
        if keep && !source.exclusive && source.moves(for: kind) { a.append("--keep") }
        return (a, stdin)
    }

    /// Looks at the key file the form was given: what's in it, never kept.
    func inspect(_ url: URL) async {
        file = url
        fileInfo = nil
        fileError = nil
        let kind = self.kind
        // Another file, or another service, may be chosen while this one is
        // looked at: only the latest inspection writes.
        let current = { [weak self] in self?.file == url && self?.kind == kind }
        switch kind {
        case .google:
            struct SA: Decodable { var type: String?; var client_email: String?; var project_id: String? }
            guard let d = try? Data(contentsOf: url), let sa = try? JSONDecoder().decode(SA.self, from: d) else {
                fileError = "That isn't a Google key file (JSON)"
                return
            }
            guard sa.type == "service_account", let email = sa.client_email else {
                fileError = sa.type == "authorized_user" ? "That's a user login: use “gcloud login” instead" : "Not a service account key (\(sa.type ?? "no type"))"
                return
            }
            fileInfo = email + (sa.project_id.map { " · " + $0 } ?? "")
        case .jwt:
            // App Store Connect names its keys AuthKey_<key ID>.p8.
            let base = url.deletingPathExtension().lastPathComponent
            if base.hasPrefix("AuthKey_") && (kid.isEmpty || kid == kidFromFile) {
                kid = String(base.dropFirst("AuthKey_".count))
                kidFromFile = kid
            }
            // Not PEM: HS256's shared secret, which prfect add takes as is.
            if let d = try? Data(contentsOf: url), !d.isEmpty, !String(decoding: d.prefix(64), as: UTF8.self).contains("-----BEGIN") {
                algs = ["HS256"]; alg = "HS256"
                fileInfo = "A shared secret (HS256), \(d.count) bytes"
                return
            }
            let k = await AddSources.load(key: url)?.key
            guard current() else { return }
            guard let k else {
                fileError = "Couldn't read the key"
                return
            }
            if let e = k.error {
                fileError = e
            } else {
                algs = k.algs ?? []
                if let first = algs.first { alg = first }
                fileInfo = k.type
            }
        default: break
        }
    }
}

// MARK: - The sheet

struct AddCredentialSheet: View {
    enum Step: Equatable {
        case gallery, form, done(id: String?, notes: [String])
    }

    var start: CredKind?
    /// --tour-add-credential: where to start, filled in (AddCredentialTour).
    var tour: AddCredentialTour.Stop?
    @Environment(\.dismiss) private var dismiss
    @Environment(Daemon.self) private var daemon
    @State private var step = Step.gallery
    @State private var draft = CredDraft()
    @State private var sources: AddSources?
    @State private var audit = AuditStore.shared
    @State private var running = false
    @State private var failure: String?
    @State private var search = ""

    var body: some View {
        VStack(spacing: 0) {
            header
            Divider()
            Group {
                switch step {
                case .gallery:
                    Gallery(found: found, search: $search, pick: pick)
                case .form:
                    // While it's sealed, the draft stays as it was sent.
                    CredentialForm(draft: draft, sources: sources).disabled(running)
                case .done(let id, let notes):
                    Done(style: draft.kind.style, name: draft.name.isEmpty ? draft.kind.style.name : draft.name, id: id, notes: notes)
                }
            }
            .frame(maxWidth: .infinity, maxHeight: .infinity)
            Divider()
            footer
        }
        .frame(width: 680, height: 620)
        .task {
            if let start { pick(start, .paste) }
            sources = await AddSources.load() // quick; the audit can take a while
            if step == .form && draft.source == .paste && draft.secret.isEmpty && draft.name.isEmpty && draft.kind == .cloudflare && sources?.wrangler == true {
                draft.source = .wrangler
            } else if let start, step == .form, draft.kind == start, draft.secret.isEmpty {
                draft.reset(start, sources: sources)
            }
            await audit.refreshIfStale()
            if let tour {
                if let k = tour.kind {
                    draft.reset(k, source: tour.source, sources: sources)
                    await tour.fill?(draft)
                    step = .form
                }
                if let d = tour.done { step = .done(id: d.0, notes: d.1) }
                failure = tour.failure
            }
        }
    }

    private var found: [FoundItem] {
        FoundItem.from(audit.findings ?? [], sources: sources)
            .filter { item in !(audit.results.contains { id, r in r.ok && item.places.contains { id.hasSuffix("|" + $0) } }) }
    }

    private func pick(_ kind: CredKind, _ source: CredSource) {
        draft.reset(kind, source: source, sources: sources)
        failure = nil
        withAnimation(.snappy(duration: 0.2)) { step = .form }
    }

    // MARK: header and footer

    private var header: some View {
        HStack(spacing: 12) {
            if step == .form {
                Button { withAnimation(.snappy(duration: 0.2)) { step = .gallery } } label: {
                    Image(systemName: "chevron.left").frame(width: 20, height: 20)
                }
                .buttonStyle(.borderless)
                .help("All services")
                .disabled(running)
                .keyboardShortcut("[", modifiers: .command)
                ServiceIcon(style: draft.kind.style, size: 30)
            } else {
                Image(systemName: "key.horizontal.fill")
                    .font(.system(size: 18, weight: .semibold))
                    .foregroundStyle(.tint)
                    .frame(width: 30, height: 30)
            }
            VStack(alignment: .leading, spacing: 1) {
                Text(step == .form ? draft.kind.style.name : "Add a Credential").font(.headline)
                Text(subtitle).font(.callout).foregroundStyle(.secondary).lineLimit(1)
            }
            Spacer()
            if step == .form, let url = draft.kind.style.keyURL.flatMap(URL.init(string:)), draft.source == .paste || draft.kind == .google {
                Link(destination: url) {
                    Label(draft.kind == .google ? "Service accounts" : "Get a key", systemImage: "arrow.up.right.square")
                }
                .font(.callout)
            }
        }
        .padding(.horizontal, 18)
        .padding(.vertical, 12)
    }

    private var subtitle: String {
        switch step {
        case .gallery: "Agents get a placeholder. prfect adds the secret to their requests once you approve."
        case .form: draft.kind.style.blurb
        case .done: "Sealed for your vault"
        }
    }

    private var footer: some View {
        HStack(spacing: 10) {
            if running {
                ProgressView().controlSize(.small)
                Text(draft.kind == .oauth ? "Sign in in your browser…" : "Sealing…").foregroundStyle(.secondary)
            } else if let failure {
                Label(failure, systemImage: "exclamationmark.triangle.fill")
                    .foregroundStyle(.red)
                    .lineLimit(2)
                    .help(failure)
            } else if step == .form, let p = blocker {
                Text(p).foregroundStyle(.secondary).lineLimit(1)
            } else if step == .gallery {
                Text("Secrets are sealed on this Mac; only your prfect tab can open them.")
                    .font(.callout).foregroundStyle(.secondary)
            }
            Spacer()
            switch step {
            case .gallery:
                Button("Cancel", role: .cancel) { dismiss() }.keyboardShortcut(.cancelAction)
            case .form:
                Button("Cancel", role: .cancel) { dismiss() }.keyboardShortcut(.cancelAction).disabled(running)
                Button(draft.kind == .oauth ? "Sign In" : draft.source.moves(for: draft.kind) ? "Move into prfect" : "Add Credential") { Task { await add() } }
                    .keyboardShortcut(.defaultAction)
                    .buttonStyle(.borderedProminent)
                    .disabled(blocker != nil || running)
            case .done:
                Button("Add Another") {
                    failure = nil
                    withAnimation(.snappy(duration: 0.2)) { step = .gallery }
                }
                Button("Done") { dismiss() }.keyboardShortcut(.defaultAction).buttonStyle(.borderedProminent)
            }
        }
        .controlSize(.large)
        .padding(.horizontal, 18)
        .padding(.vertical, 12)
    }

    /// Why Add is off: the form's own reasons, or prfectd for a move (what
    /// moved leaves a placeholder, and only prfectd lends the real one).
    private var blocker: String? {
        if let p = draft.problem(sources) { return p }
        if draft.source.moves(for: draft.kind) && (draft.source.exclusive || !draft.keep) && !daemon.connected { return "Moving it needs prfectd running on this Mac" }
        return nil
    }

    // MARK: adding

    private func add() async {
        running = true
        failure = nil
        defer { running = false }
        let (args, stdin) = draft.command
        let r: CLI.Result
        if draft.source.needsLoginShell {
            let cmd = "NO_COLOR=1 " + ([CLI.path] + args).map(shellQuote).joined(separator: " ")
            r = await Shell.run(cmd)
        } else {
            r = await CLI.run(args, stdin: stdin)
        }
        draft.secret = ""
        guard r.ok else {
            failure = r.message
            return
        }
        let id = r.out.firstMatch(of: #/as #(\d+)/#).map { String($0.1) }
        // prfect add's own lines: warnings ("! …") and indented notes. A
        // login shell may print its own things too; those aren't kept.
        let notes = r.err.split(separator: "\n").compactMap { line -> String? in
            let l = String(line)
            guard l.hasPrefix("! ") || l.hasPrefix("  ") else { return nil }
            let t = l.hasPrefix("! ") ? String(l.dropFirst(2)) : l.trimmingCharacters(in: .whitespaces)
            return t.isEmpty ? nil : t.prefix(1).uppercased() + t.dropFirst()
        }
        withAnimation(.snappy(duration: 0.2)) { step = .done(id: id, notes: notes) }
        Task { await audit.check() } // what moved is gone from the findings
    }

    private func shellQuote(_ s: String) -> String { "'" + s.replacingOccurrences(of: "'", with: "'\\''") + "'" }
}

// MARK: - Step 1: the services

private struct Gallery: View {
    var found: [FoundItem]
    @Binding var search: String
    var pick: (CredKind, CredSource) -> Void

    var body: some View {
        ScrollView {
            VStack(alignment: .leading, spacing: 18) {
                HStack {
                    Image(systemName: "magnifyingglass").foregroundStyle(.secondary)
                    TextField("Search services", text: $search).textFieldStyle(.plain)
                }
                .padding(.horizontal, 10)
                .padding(.vertical, 7)
                .background(.quaternary.opacity(0.6), in: RoundedRectangle(cornerRadius: 8))

                let foundHere = found.filter { matches($0.kind) || $0.title.localizedCaseInsensitiveContains(search) }
                if !foundHere.isEmpty {
                    section("On This Mac", footnote: "Choose a login to review how prfect will import it and what stays on this Mac.", wide: true) {
                        ForEach(foundHere) { item in
                            FoundCard(item: item) { pick(item.kind, item.source) }
                        }
                    }
                }
                ForEach(CredKind.Group.allCases, id: \.self) { group in
                    let kinds = CredKind.allCases.filter { $0.group == group && matches($0) }
                    if !kinds.isEmpty {
                        section(group.rawValue) {
                            ForEach(kinds) { kind in
                                ServiceCard(kind: kind) { pick(kind, .paste) }
                            }
                        }
                    }
                }
            }
            .padding(18)
        }
    }

    private func matches(_ k: CredKind) -> Bool {
        search.isEmpty || k.style.name.localizedCaseInsensitiveContains(search) || k.style.blurb.localizedCaseInsensitiveContains(search)
            || k.group?.rawValue.localizedCaseInsensitiveContains(search) == true
    }

    private func section<C: View>(_ title: String, footnote: String? = nil, wide: Bool = false, @ViewBuilder _ content: () -> C) -> some View {
        VStack(alignment: .leading, spacing: 8) {
            Text(title).font(.subheadline.weight(.semibold)).foregroundStyle(.secondary)
            LazyVGrid(columns: [GridItem(.adaptive(minimum: wide ? 280 : 186), spacing: 10, alignment: .top)], spacing: 10) { content() }
            if let footnote {
                Text(footnote).font(.caption).foregroundStyle(.secondary).fixedSize(horizontal: false, vertical: true)
            }
        }
    }
}

private struct CardBackground: ViewModifier {
    var tint: Color?
    @State private var hover = false

    func body(content: Content) -> some View {
        content
            .padding(10)
            .frame(maxWidth: .infinity, alignment: .leading)
            .background {
                RoundedRectangle(cornerRadius: 10, style: .continuous)
                    .fill(hover ? AnyShapeStyle(.quaternary) : AnyShapeStyle(.quaternary.opacity(0.45)))
            }
            .overlay {
                RoundedRectangle(cornerRadius: 10, style: .continuous)
                    .strokeBorder(tint.map { AnyShapeStyle($0.opacity(0.5)) } ?? AnyShapeStyle(.separator.opacity(0.6)), lineWidth: 1)
            }
            .contentShape(RoundedRectangle(cornerRadius: 10))
            .onHover { hover = $0 }
    }
}

private struct ServiceCard: View {
    var kind: CredKind
    var action: () -> Void

    var body: some View {
        Button(action: action) {
            HStack(spacing: 10) {
                ServiceIcon(style: kind.style)
                VStack(alignment: .leading, spacing: 2) {
                    Text(kind.style.name).font(.body.weight(.medium)).foregroundStyle(.primary)
                    Text(kind.style.blurb).font(.caption).foregroundStyle(.secondary).lineLimit(2, reservesSpace: true)
                }
                Spacer(minLength: 0)
            }
            .modifier(CardBackground())
        }
        .buttonStyle(.plain)
    }
}

private struct FoundCard: View {
    var item: FoundItem
    var action: () -> Void

    var body: some View {
        Button(action: action) {
            HStack(spacing: 10) {
                ServiceIcon(style: item.kind.style)
                VStack(alignment: .leading, spacing: 2) {
                    Text(item.title).font(.body.weight(.medium)).foregroundStyle(.primary).lineLimit(1)
                    Text(item.detail ?? (item.places.count == 1 ? item.places[0] : "\(item.places[0]) and \(item.places.count - 1) more"))
                        .font(item.detail == nil ? .caption.monospaced() : .caption).foregroundStyle(.secondary).lineLimit(1).truncationMode(.middle)
                }
                Spacer(minLength: 0)
                Image(systemName: item.source.moves(for: item.kind) ? "arrow.right.to.line" : "plus")
                    .foregroundStyle(.tint)
                    .help(item.source.moves(for: item.kind) ? "Move into prfect" : "Add to prfect")
            }
            .modifier(CardBackground(tint: .accentColor))
        }
        .buttonStyle(.plain)
        .help(item.places.joined(separator: "\n"))
    }
}

// MARK: - Step 2: the form

private struct CredentialForm: View {
    @Bindable var draft: CredDraft
    var sources: AddSources?

    var body: some View {
        Form {
            switch draft.kind {
            case .aws: AWSFields(draft: draft, sources: sources)
            case .google: GoogleFields(draft: draft, sources: sources)
            case .jwt: JWTFields(draft: draft)
            case .oauth: OAuthFields(draft: draft)
            case .custom: CustomFields(draft: draft)
            case .netrc, .gitCredentials: ImportFields(draft: draft)
            default: TokenFields(draft: draft, sources: sources)
            }
            if draft.source.moves(for: draft.kind) && !draft.source.exclusive && draft.kind != .netrc && draft.kind != .gitCredentials {
                Section {
                    Toggle("Leave the original where it is", isOn: $draft.keep)
                } footer: {
                    Text(draft.keep
                         ? "Anything running as you can still read it there, agents included."
                         : "Where it was keeps a placeholder of the same shape, so your own tools work through prfect. prfect restore puts it back.")
                        .font(.caption).foregroundStyle(.secondary)
                }
            }
            LendingSummary(draft: draft, sources: sources)
        }
        .formStyle(.grouped)
    }
}

/// A field whose value is code (a variable, a key ID), its label not.
private struct MonoField: View {
    var label: String
    @Binding var text: String
    var prompt = ""
    var secure = false

    var body: some View {
        LabeledContent(label) {
            Group {
                if secure {
                    SecureField(label, text: $text, prompt: Text(prompt))
                } else {
                    TextField(label, text: $text, prompt: Text(prompt))
                }
            }
            .labelsHidden()
            .multilineTextAlignment(.trailing)
            .font(.body.monospaced())
        }
    }
}

/// A secret field that says when what's pasted doesn't look like the
/// service's keys (a hint, not a refusal: formats change).
private struct SecretField: View {
    var title: String
    @Binding var text: String
    var prefixes: [String]
    var prompt = "Paste the key"

    var body: some View {
        MonoField(label: title, text: $text, prompt: prompt, secure: true)
        let t = text.trimmingCharacters(in: .whitespacesAndNewlines)
        if !t.isEmpty, !prefixes.isEmpty, !prefixes.contains(where: { t.hasPrefix($0) }) {
            Label("These usually start with \(prefixes.map { "“\($0)”" }.joined(separator: " or ")).", systemImage: "exclamationmark.circle")
                .font(.caption).foregroundStyle(.orange)
        } else if t.contains("prfect_placeholder") {
            Label("That's prfect's placeholder, not the key.", systemImage: "exclamationmark.circle")
                .font(.caption).foregroundStyle(.orange)
        }
    }
}

private struct TokenFields: View {
    @Bindable var draft: CredDraft
    var sources: AddSources?

    var body: some View {
        let preset = sources?.preset(draft.kind.rawValue)
        Section {
            TextField("Name", text: $draft.name, prompt: Text(draft.kind.style.name))
            if !choices.isEmpty {
                Picker("From", selection: $draft.source) {
                    ForEach(choices, id: \.0) { Text($0.1).tag($0.0) }
                }
            }
            if draft.source == .paste {
                SecretField(title: "Key", text: $draft.secret, prefixes: preset?.prefixes ?? [])
            }
        } footer: {
            Text(footer).font(.caption).foregroundStyle(.secondary)
        }
    }

    private var choices: [(CredSource, String)] {
        var c: [(CredSource, String)] = []
        if draft.kind == .github {
            if let login = sources?.github.gh_login, !login.isEmpty, sources?.github.moved != true {
                if sources?.github.rotating == true || draft.source == .ghRotating {
                    c.append((.ghRotating, "Rotating gh login (\(login))"))
                } else {
                    c.append((.ghLogin, "gh login (\(login))"))
                }
            } else if draft.source == .ghRotating {
                c.append((.ghRotating, "Rotating gh login"))
            }
            c.append((.gitLogin, "git's saved login"))
        }
        if draft.kind == .cloudflare && (sources?.wrangler == true || draft.source == .wrangler) {
            c.append((.wrangler, "Wrangler OAuth (recommended)"))
        }
        func addKeychain(_ source: CredSource) {
            if case .keychain(let service, let account) = source, !c.contains(where: { $0.0 == source }) {
                c.append((source, "Keychain · " + service + " · " + account))
            }
        }
        addKeychain(draft.source)
        for f in AuditStore.shared.findings ?? [] where f.area == "keychain" {
            if let move = f.move, let item = FoundItem.parse(move, sources: sources), item.kind == draft.kind {
                addKeychain(item.source)
            }
        }
        if case .env(let v) = draft.source { c.append((.env(v), "$\(v) in your shell")) }
        if c.isEmpty { return [] }
        return c + [(.paste, "A key I paste")]
    }

    private var footer: String {
        switch draft.source {
        case .wrangler: "prfect seals the refresh token, then clears the default Wrangler login so only prfect refreshes it. Use Wrangler through prfect afterward. To undo, sign in again with wrangler login. Remove any unused API token from Keychain only after testing."
        case .keychain: "prfect reads this API token directly. macOS may ask for permission. The original stays in Keychain until you remove it."
        case .ghRotating: "Stop other gh commands before moving this login. prfect takes over token refresh and leaves gh a placeholder. Use gh through prfect afterward. To use gh independently again, sign in again outside prfect."
        case .ghLogin: "The token gh uses (gh auth token). gh keeps a placeholder: in a session, prfect fills in the real one."
        case .gitLogin: "git's stored login for github.com, from its credential helper (the keychain)."
        case .env(let v): "Read from your login shell. The line that sets $\(v) keeps a placeholder of the same shape."
        default: draft.kind == .github
            ? "A fine-grained token limited to the repositories agents work on is the safest."
            : "Sealed on this Mac for your vault. Only your prfect tab can open it."
        }
    }
}

private struct AWSFields: View {
    @Bindable var draft: CredDraft
    var sources: AddSources?

    var body: some View {
        let profiles = sources?.aws.profiles ?? []
        Section {
            TextField("Name", text: $draft.name, prompt: Text(defaultName))
            Picker("From", selection: $draft.source) {
                ForEach(profiles, id: \.name) { p in
                    Text("Profile “\(p.name)” · \(p.key_id)").tag(CredSource.awsProfile(p.name))
                }
                if case .env = draft.source { Text("$AWS_ACCESS_KEY_ID in your shell").tag(draft.source) }
                Text("A key I paste").tag(CredSource.paste)
            }
            if draft.source == .paste {
                MonoField(label: "Access key ID", text: $draft.keyID, prompt: "AKIA…")
                SecretField(title: "Secret access key", text: $draft.secret, prefixes: [], prompt: "Paste the secret")
            }
        } footer: {
            VStack(alignment: .leading, spacing: 4) {
                if case .awsProfile(let p) = draft.source, profiles.first(where: { $0.name == p })?.session == true {
                    Label("This key has a session token: it stops working when that expires.", systemImage: "clock.badge.exclamationmark")
                        .foregroundStyle(.orange)
                }
                if let sso = sources?.aws.sso, !sso.isEmpty {
                    Text("Profiles that sign in (\(sso.joined(separator: ", "))) have no long-lived key to seal. An IAM user's access key works.")
                }
                Text("The key stays where it is. Remove it there once prfect works for you.")
            }
            .font(.caption).foregroundStyle(.secondary)
        }
    }

    private var defaultName: String {
        if case .awsProfile(let p) = draft.source { return "AWS (\(p))" }
        return "AWS"
    }
}

private struct GoogleFields: View {
    @Bindable var draft: CredDraft
    var sources: AddSources?
    @State private var choosing = false
    @State private var dropping = false

    var body: some View {
        let adc = sources?.google.adc
        Section {
            TextField("Name", text: $draft.name, prompt: Text(defaultName))
            Picker("From", selection: $draft.source) {
                Text(adc == nil ? "gcloud login (none yet)" : "gcloud login").tag(CredSource.gcloud)
                Text("A service account key").tag(CredSource.file)
            }
            .pickerStyle(.segmented)
            if draft.source == .gcloud {
                if let adc {
                    LabeledContent("Account", value: adc.email ?? sources?.google.account ?? adc.type)
                    LabeledContent("File") { Text(adc.file).font(.callout.monospaced()).foregroundStyle(.secondary) }
                    if !adc.lends {
                        Label("prfect lends user logins and service account keys, not \(adc.type).", systemImage: "exclamationmark.triangle")
                            .foregroundStyle(.orange)
                    }
                } else {
                    LabeledContent("First, in a terminal") {
                        Text("gcloud auth application-default login").font(.callout.monospaced()).textSelection(.enabled)
                    }
                }
            } else {
                KeyDrop(file: draft.file, info: draft.fileInfo, error: draft.fileError, prompt: "Drop the key’s .json here", types: [.json]) { url in
                    Task { await draft.inspect(url) }
                }
            }
            TextField("Project", text: $draft.project, prompt: Text(sources?.google.project ?? adc?.project ?? "the key’s own"))
        } footer: {
            Text(draft.source == .gcloud
                 ? "Your application default login. Commands get access tokens from prfect, which acts as Google Cloud's metadata server: they never see the refresh token."
                 : "Commands get access tokens (an hour at most), never the key. The file stays where it is: delete it once prfect works for you.")
                .font(.caption).foregroundStyle(.secondary)
        }
    }

    private var defaultName: String {
        if draft.source == .gcloud, let who = sources?.google.adc?.email ?? sources?.google.account { return "Google (\(who))" }
        return "Google"
    }
}

/// Where a key file goes: drop it, or choose it.
private struct KeyDrop: View {
    var file: URL?
    var info: String?
    var error: String?
    var prompt: String
    var types: [UTType]
    var chosen: (URL) -> Void
    @State private var choosing = false
    @State private var targeted = false

    var body: some View {
        HStack(spacing: 12) {
            Image(systemName: file == nil ? "doc.badge.plus" : error == nil ? "doc.text.fill" : "exclamationmark.triangle.fill")
                .font(.system(size: 26))
                .foregroundStyle(error != nil ? AnyShapeStyle(.orange) : file == nil ? AnyShapeStyle(.secondary) : AnyShapeStyle(.tint))
                .frame(width: 34)
            VStack(alignment: .leading, spacing: 2) {
                Text(file?.lastPathComponent ?? prompt).lineLimit(1).truncationMode(.middle)
                if let error {
                    Text(error).font(.caption).foregroundStyle(.orange)
                } else if let info {
                    Text(info).font(.caption).foregroundStyle(.secondary)
                } else if file == nil {
                    Text("Read on this Mac and sealed; the file isn't changed.").font(.caption).foregroundStyle(.secondary)
                }
            }
            Spacer()
            Button(file == nil ? "Choose…" : "Change…") { choosing = true }
        }
        .padding(10)
        .background {
            RoundedRectangle(cornerRadius: 8)
                .strokeBorder(style: StrokeStyle(lineWidth: 1.5, dash: [5, 4]))
                .foregroundStyle(targeted ? AnyShapeStyle(.tint) : AnyShapeStyle(.separator))
        }
        .dropDestination(for: URL.self) { urls, _ in
            guard let u = urls.first else { return false }
            chosen(u)
            return true
        } isTargeted: { targeted = $0 }
        .fileImporter(isPresented: $choosing, allowedContentTypes: types) { result in
            if case .success(let u) = result { chosen(u) }
        }
    }
}

private struct OAuthFields: View {
    @Bindable var draft: CredDraft

    var body: some View {
        Section {
            TextField("Server URL", text: $draft.url, prompt: Text("https://mcp.example.com/mcp"))
            TextField("Name", text: $draft.name, prompt: Text("Its own name"))
        } footer: {
            Text("prfect registers with the server and opens your browser for sign-in. It seals the refresh token in your vault and adds a short-lived access token to outgoing requests. Your tools need no login of their own.")
                .font(.caption).foregroundStyle(.secondary)
        }
    }
}

private struct JWTFields: View {
    @Bindable var draft: CredDraft

    var body: some View {
        Section {
            HStack {
                Text("Start from")
                Spacer()
                Button("App Store Connect") { draft.appStoreConnect() }
                    .help("api.appstoreconnect.apple.com: ES256, aud appstoreconnect-v1, 20 minutes")
            }
            TextField("Name", text: $draft.name, prompt: Text("Required"))
            TextField("Hosts", text: $draft.hosts, prompt: Text("api.example.com"))
        }
        Section("Signing key") {
            KeyDrop(file: draft.file, info: draft.fileInfo, error: draft.fileError, prompt: "Drop the private key (.pem, .p8) here",
                    types: [.data, .item]) { url in
                Task { await draft.inspect(url) }
            }
            Picker("Algorithm", selection: $draft.alg) {
                ForEach(["ES256", "ES384", "RS256", "EdDSA", "HS256"], id: \.self) { a in
                    Text(a).tag(a)
                }
            }
            .disabled(!draft.algs.isEmpty && draft.algs.count == 1 && draft.algs.first == draft.alg)
            MonoField(label: "Key ID (kid)", text: $draft.kid, prompt: "Optional")
        }
        Section {
            ForEach($draft.claims) { $c in
                HStack {
                    TextField("Claim", text: $c.name, prompt: Text("name")).frame(width: 110)
                        .font(.body.monospaced())
                    TextField("Value", text: $c.value, prompt: Text(c.name == "iss" ? "issuer (App Store Connect: Issuer ID)" : "value"))
                    Button { draft.claims.removeAll { $0.id == c.id } } label: { Image(systemName: "minus.circle") }
                        .buttonStyle(.borderless)
                }
                .labelsHidden()
            }
            Button { draft.claims.append(.init(name: "", value: "")) } label: { Label("Add Claim", systemImage: "plus") }
                .buttonStyle(.borderless)
            Picker("Each token lasts", selection: $draft.ttl) {
                ForEach([1, 5, 10, 20, 60], id: \.self) { Text($0 == 60 ? "1 hour" : "\($0) minutes").tag($0) }
            }
            MonoField(label: "Header", text: $draft.header)
        } header: {
            Text("Token")
        } footer: {
            Text("iat and exp are added to every token. prfect signs a fresh one for each request and puts it where {secret} is.")
                .font(.caption).foregroundStyle(.secondary)
        }
    }
}

private struct CustomFields: View {
    @Bindable var draft: CredDraft
    @State private var showBase = false
    static let headers = ["Authorization: Bearer {secret}", "Authorization: {secret}", "x-api-key: {secret}", "Authorization: token {secret}"]

    var body: some View {
        Section {
            TextField("Name", text: $draft.name, prompt: Text("Linear, Stripe, …"))
            if case .env(let v) = draft.source {
                LabeledContent("From") { Text("$\(v) in your shell").foregroundStyle(.secondary) }
            } else {
                SecretField(title: "Key", text: $draft.secret, prefixes: [])
            }
        }
        Section {
            TextField("Hosts", text: $draft.hosts, prompt: Text("api.example.com, uploads.example.com"))
            MonoField(label: "Variable", text: $draft.env, prompt: "EXAMPLE_API_KEY")
            LabeledContent("Header") {
                HStack(spacing: 6) {
                    TextField("Header", text: $draft.header, prompt: Text("none"))
                        .labelsHidden()
                        .multilineTextAlignment(.trailing)
                        .font(.body.monospaced())
                    Menu {
                        ForEach(Self.headers, id: \.self) { h in Button(h) { draft.header = h } }
                        Divider()
                        Button("No Header") { draft.header = "" }
                    } label: { Image(systemName: "list.bullet") }
                        .menuStyle(.borderlessButton)
                        .menuIndicator(.hidden)
                        .fixedSize()
                        .help("Common headers")
                }
            }
            DisclosureGroup("Base URL", isExpanded: Binding(get: { showBase || !draft.baseURL.isEmpty }, set: { showBase = $0 })) {
                TextField("Base URL", text: $draft.baseURL, prompt: Text("https://api.example.com/v1"))
                MonoField(label: "Its variable", text: $draft.baseURLEnv, prompt: "EXAMPLE_BASE_URL")
            }
        } header: {
            Text("Where it goes")
        } footer: {
            Text("Only these hosts ever get the secret. With a base URL, SDKs that read its variable call prfect directly, with no certificate.")
                .font(.caption).foregroundStyle(.secondary)
        }
    }
}

private struct ImportFields: View {
    var draft: CredDraft

    var body: some View {
        Section {
            Text(draft.kind == .netrc
                 ? "Every password in ~/.netrc moves into your vault, each as HTTP Basic auth to its own host (GitHub's as a GitHub token)."
                 : "Every password in ~/.git-credentials moves into your vault, each as HTTP Basic auth to its own host.")
            Text("The file keeps a placeholder of the same shape for each, so curl and git still find one; in a session, prfect fills in the real one.")
                .foregroundStyle(.secondary)
        }
    }
}

/// How agents will get it: what they see, where it goes, and whether
/// anything needs a certificate.
private struct LendingSummary: View {
    var draft: CredDraft
    var sources: AddSources?

    var body: some View {
        Section("How agents get it") {
            ForEach(rows, id: \.label) { r in
                LabeledContent {
                    Text(r.value)
                        .font(r.mono ? .callout.monospaced() : .callout)
                        .foregroundStyle(r.good ? AnyShapeStyle(.green) : AnyShapeStyle(.secondary))
                        .multilineTextAlignment(.trailing)
                        .textSelection(.enabled)
                } label: {
                    Label(r.label, systemImage: r.symbol)
                }
            }
        }
    }

    private struct Row {
        var label: String
        var symbol: String
        var value: String
        var mono = false
        var good = false
    }

    private var rows: [Row] {
        let p = sources?.preset(draft.kind.rawValue)
        var r: [Row] = []
        switch draft.kind {
        case .aws:
            r.append(Row(label: "They see", symbol: "eye", value: "AWS_ACCESS_KEY_ID=AKIAPRFECT…\nAWS_ENDPOINT_URL=http://127.0.0.1/…", mono: true))
            r.append(Row(label: "Signed for", symbol: "signature", value: "*.amazonaws.com, each request again with the real key", mono: false))
            r.append(Row(label: "Certificate", symbol: "checkmark.shield", value: "None needed", good: true))
        case .google:
            r.append(Row(label: "They see", symbol: "eye", value: "GCE_METADATA_HOST, as on Google Cloud", mono: false))
            r.append(Row(label: "They get", symbol: "clock", value: "Access tokens, an hour at most"))
            r.append(Row(label: "Certificate", symbol: "checkmark.shield", value: "None needed", good: true))
        case .jwt:
            if !draft.env.isEmpty { r.append(Row(label: "They see", symbol: "eye", value: "$\(draft.env) = a placeholder", mono: true)) }
            r.append(Row(label: "Sent only to", symbol: "network", value: hostsText(draft.hostList), mono: true))
            r.append(Row(label: "Each request", symbol: "signature", value: "a fresh \(draft.alg) token, \(draft.ttl == 60 ? "1 hour" : "\(draft.ttl) min")"))
            r.append(certificate(baseURL: !draft.baseURL.isEmpty))
        case .oauth:
            let host = URL(string: draft.url)?.host() ?? "the server"
            r.append(Row(label: "They see", symbol: "eye", value: "nothing: no login of their own"))
            r.append(Row(label: "Sent only to", symbol: "network", value: host, mono: true))
            r.append(Row(label: "prfect sends", symbol: "clock", value: "A short-lived OAuth access token"))
            r.append(certificate(baseURL: false))
        case .netrc, .gitCredentials:
            r.append(Row(label: "They see", symbol: "eye", value: "the file, with placeholders"))
            r.append(Row(label: "Sent only to", symbol: "network", value: "each password's own host"))
        case .custom:
            if !draft.env.isEmpty { r.append(Row(label: "They see", symbol: "eye", value: "$\(draft.env) = a placeholder", mono: true)) }
            if !draft.baseURLEnv.isEmpty { r.append(Row(label: "Base URL", symbol: "link", value: "$\(draft.baseURLEnv) → prfect", mono: true)) }
            r.append(Row(label: "Sent only to", symbol: "network", value: hostsText(draft.hostList), mono: true))
            r.append(certificate(baseURL: !draft.baseURL.isEmpty))
        default:
            if let env = p?.env {
                let shape = p?.prefixes?.count == 1 ? p!.prefixes![0] + "prfect_placeholder…" : "a placeholder"
                r.append(Row(label: "They see", symbol: "eye", value: "$\(env) = \(shape)", mono: true))
                if env.hasPrefix("ANTHROPIC_") {
                    r.append(Row(label: "In Rex panes", symbol: "rectangle.split.2x1", value: "left to the agent’s own key (prfect rex env --all lends it)"))
                }
            }
            if let b = p?.base_url_env { r.append(Row(label: "Base URL", symbol: "link", value: "$\(b) → prfect", mono: true)) }
            if draft.source.exclusive {
                r.append(Row(label: "prfect sends", symbol: "clock", value: "A short-lived OAuth access token"))
            }
            r.append(Row(label: "Sent only to", symbol: "network", value: hostsText(p?.hosts ?? []), mono: true))
            if draft.kind == .github {
                r.append(Row(label: "Lent", symbol: "folder", value: "one repository at a time"))
                r.append(Row(label: "Certificate", symbol: "checkmark.shield", value: "None for gh; git over HTTPS uses prfect's", good: false))
            } else {
                let usesCA = draft.kind == .cloudflare && draft.source != .wrangler
                r.append(certificate(baseURL: p?.base_url != nil && !usesCA))
            }
        }
        r.append(Row(label: "Approval", symbol: "hand.raised", value: "You approve the first use in each session"))
        return r
    }

    private func hostsText(_ h: [String]) -> String { h.isEmpty ? "—" : h.joined(separator: ", ") }

    private func certificate(baseURL: Bool) -> Row {
        baseURL
            ? Row(label: "Certificate", symbol: "checkmark.shield", value: "None for SDKs that read the base URL", good: true)
            : Row(label: "Certificate", symbol: "lock.shield", value: "prfect's own, for this session only")
    }
}

// MARK: - Step 3: done

private struct Done: View {
    var style: ServiceStyle
    var name: String
    var id: String?
    var notes: [String]

    var body: some View {
        VStack(spacing: 14) {
            Spacer()
            ZStack(alignment: .bottomTrailing) {
                ServiceIcon(style: style, size: 64)
                Image(systemName: "checkmark.circle.fill")
                    .font(.system(size: 26))
                    .foregroundStyle(.white, .green)
                    .offset(x: 8, y: 8)
            }
            Text("“\(name)” is in your vault").font(.title2.weight(.semibold))
            if let id { Text("Credential #\(id)").foregroundStyle(.secondary) }
            VStack(alignment: .leading, spacing: 6) {
                ForEach(notes, id: \.self) { n in
                    Label(n, systemImage: n.localizedCaseInsensitiveContains("still") || n.localizedCaseInsensitiveContains("remove") ? "exclamationmark.circle" : "info.circle")
                        .font(.callout)
                        .foregroundStyle(.secondary)
                        .fixedSize(horizontal: false, vertical: true)
                }
            }
            .frame(maxWidth: 460, alignment: .leading)
            Spacer()
        }
        .padding(24)
    }
}
