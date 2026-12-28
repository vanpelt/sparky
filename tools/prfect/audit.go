package main

// prfect audit: what an agent running as you could take from this machine,
// and how to move each thing behind prfect. It only reports: it reads
// names, shapes and file locations, never prints a secret, and changes
// nothing.

import (
	"bufio"
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io/fs"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"slices"
	"strings"
	"time"

	"github.com/spf13/cobra"
)

type auditFinding struct {
	Area  string `json:"area"`            // env, shell, file, keychain, ssh, mcp, prfect
	Where string `json:"where"`           // a variable, file:line, keychain item
	What  string `json:"what"`            // what it is, never the secret
	Move  string `json:"move,omitempty"`  // a command that moves it behind prfect
	Note  string `json:"note,omitempty"`  // otherwise: what to do, or why prfect can't yet
	Lends bool   `json:"lends,omitempty"` // prfect can lend it today
}

// secretPrefixes are the shapes of well-known tokens, and the preset that
// lends each (prfect add).
var secretPrefixes = []struct{ prefix, service, preset string }{
	{"github_pat_", "GitHub fine-grained token", "github"},
	{"ghp_", "GitHub token", "github"}, {"gho_", "GitHub OAuth token (gh's login)", "github"},
	{"ghu_", "GitHub App user token", "github"}, {"ghs_", "GitHub App installation token", ""},
	{"sk-ant-", "Anthropic key", "anthropic"}, {"sk-proj-", "OpenAI key", "openai"}, {"sk-", "OpenAI-style key", "openai"},
	{"hf_", "Hugging Face token", "huggingface"}, {"npm_", "npm token", "npm"},
	{"glpat-", "GitLab token", ""}, {"xoxb-", "Slack bot token", ""}, {"xoxp-", "Slack user token", ""},
	{"AKIA", "AWS access key", "aws"}, {"ASIA", "AWS session key", "aws"}, {"AIza", "Google API key", ""},
	{"sk_live_", "Stripe secret key", ""}, {"rk_live_", "Stripe restricted key", ""},
	{"dop_v1_", "DigitalOcean token", ""}, {"SG.", "SendGrid key", ""},
}

// envPresets: the variables prfect add's presets set.
var envPresets = map[string]string{
	"GH_TOKEN": "github", "GITHUB_TOKEN": "github", "OPENAI_API_KEY": "openai", "ANTHROPIC_API_KEY": "anthropic",
	"CLOUDFLARE_API_TOKEN": "cloudflare", "HF_TOKEN": "huggingface", "HUGGING_FACE_HUB_TOKEN": "huggingface", "NPM_TOKEN": "npm",
	"AWS_ACCESS_KEY_ID": "aws", "AWS_SECRET_ACCESS_KEY": "aws",
}

var secretName = regexp.MustCompile(`(?i)(token|secret|passw(or)?d|api_?key|access_?key|private_?key|credential|_auth$|_pat$)`)

// looksSecret says whether name=value is likely a credential, and what kind.
func looksSecret(name, value string) (kind, preset string, ok bool) {
	v := strings.Trim(strings.TrimSpace(value), `"'`)
	if len(v) < 12 || strings.Contains(v, "prfect_placeholder") || strings.Contains(v, "placeholder") {
		return "", "", false
	}
	for _, p := range secretPrefixes {
		if strings.HasPrefix(v, p.prefix) && len(v) > len(p.prefix)+8 {
			return p.service, cmpOrStr(envPresets[name], p.preset), true
		}
	}
	up := strings.ToUpper(name)
	// Your terminal's and your agent's own session tokens: not yours to move.
	if strings.HasPrefix(up, "CLAUDE_CODE_") || strings.HasPrefix(up, "OSC") || strings.HasPrefix(up, "TERM_") || strings.HasPrefix(up, "VSCODE_") {
		return "", "", false
	}
	if strings.HasPrefix(up, "PRFECT_") || strings.HasPrefix(up, "REX_") || strings.HasSuffix(up, "_PATH") || strings.HasSuffix(up, "_FILE") || strings.HasSuffix(up, "_SOCK") {
		return "", "", false
	}
	if !secretName.MatchString(name) || strings.ContainsAny(v, " /\\") && !strings.Contains(v, "@") {
		return "", "", false // paths, sentences, URLs without credentials
	}
	return "a secret-looking value", envPresets[name], true
}

func cmpOrStr(a, b string) string {
	if a != "" {
		return a
	}
	return b
}

// shape describes a value without revealing it: its first few characters
// when they're a known prefix, and its length.
func shape(v string) string {
	v = strings.Trim(strings.TrimSpace(v), `"'`)
	for _, p := range secretPrefixes {
		if strings.HasPrefix(v, p.prefix) {
			return fmt.Sprintf("%s… (%d chars)", p.prefix, len(v))
		}
	}
	return fmt.Sprintf("%d chars", len(v))
}

func moveFromEnv(name, preset string) string {
	if preset == "aws" { // both variables, AWS_ACCESS_KEY_ID and AWS_SECRET_ACCESS_KEY
		return "prfect add aws --from-env AWS_SECRET_ACCESS_KEY"
	}
	if preset != "" {
		return "prfect add " + preset + " --from-env " + name
	}
	return "prfect add custom --name … --hosts … --env " + name + " --from-env " + name
}

func auditEnv() []auditFinding {
	var out []auditFinding
	for _, kv := range os.Environ() {
		name, value, _ := strings.Cut(kv, "=")
		kind, preset, ok := looksSecret(name, value)
		if !ok {
			continue
		}
		f := auditFinding{Area: "env", Where: "$" + name, What: kind + ", " + shape(value), Move: moveFromEnv(name, preset), Lends: true}
		if strings.HasPrefix(name, "ANTHROPIC_") || strings.HasPrefix(name, "CLAUDE_") {
			f.Note = "if it's your agent's own key, the agent needs it; prfect leaves ANTHROPIC_*/CLAUDE_* alone"
		}
		out = append(out, f)
	}
	return out
}

var exportLine = regexp.MustCompile(`^\s*(?:export\s+|set\s+-gx\s+)?([A-Za-z_][A-Za-z0-9_]*)[= ]\s*(.+?)\s*$`)

func auditShell(home string) []auditFinding {
	var out []auditFinding
	for _, rc := range []string{".zshrc", ".zshenv", ".zprofile", ".bashrc", ".bash_profile", ".profile", ".config/fish/config.fish", ".envrc"} {
		path := filepath.Join(home, rc)
		f, err := os.Open(path)
		if err != nil {
			continue
		}
		sc := bufio.NewScanner(f)
		for n := 1; sc.Scan(); n++ {
			line := sc.Text()
			if strings.HasPrefix(strings.TrimSpace(line), "#") {
				continue
			}
			m := exportLine.FindStringSubmatch(line)
			if m == nil || strings.HasPrefix(m[2], "$") || strings.HasPrefix(m[2], "`") || strings.HasPrefix(m[2], `"$(`) {
				continue // computed at startup (from a keychain, op, pass): not on disk here
			}
			if kind, preset, ok := looksSecret(m[1], m[2]); ok {
				out = append(out, auditFinding{Area: "shell", Where: fmt.Sprintf("~/%s:%d", rc, n), What: "$" + m[1] + ": " + kind + ", " + shape(m[2]),
					Move: moveFromEnv(m[1], preset), Note: "every shell, and every agent, starts with it; the line keeps a placeholder of the same shape", Lends: true})
			}
		}
		f.Close()
	}
	return out
}

// auditFiles checks the files tools keep credentials in.
func auditFiles(home string) []auditFinding {
	var out []auditFinding
	read := func(rel string) ([]byte, string) {
		b, err := os.ReadFile(filepath.Join(home, rel))
		if err != nil {
			return nil, ""
		}
		return b, "~/" + rel
	}
	add := func(f auditFinding) { out = append(out, f) }

	if w, err := readWrangler(home); err == nil {
		add(auditFinding{Area: "file", Where: "~" + strings.TrimPrefix(w.path, home), What: "Cloudflare · Wrangler OAuth", Move: "prfect add cloudflare --from-wrangler", Lends: true, Note: "Recommended. Transfers refresh to prfect and clears Wrangler’s local login after sealing. Use Wrangler through prfect afterward."})
	}
	if b, where := read(".netrc"); b != nil {
		var hosts []string
		for _, e := range parseNetrc(b) {
			if !isStandIn(e.Password) {
				hosts = append(hosts, e.Host)
			}
		}
		clear(b)
		if len(hosts) > 0 {
			add(auditFinding{Area: "file", Where: where, What: "passwords for " + strings.Join(hosts, ", "), Move: "prfect add netrc", Lends: true,
				Note: "each becomes HTTP Basic auth to its host (GitHub's a GitHub token); the file keeps a placeholder so tools still work"})
		}
	}
	if b, where := read(".git-credentials"); b != nil {
		var hosts []string
		for _, e := range parseGitCredentials(b) {
			if !isStandIn(e.Password) {
				hosts = append(hosts, e.Host)
			}
		}
		clear(b)
		if len(hosts) > 0 {
			add(auditFinding{Area: "file", Where: where, What: "git passwords in plain text for " + strings.Join(hosts, ", "), Move: "prfect add git-credentials", Lends: true,
				Note: "each becomes HTTP Basic auth to its host (GitHub's a GitHub token); the file keeps a placeholder so git still works"})
		}
	}
	if b, where := read(".config/gh/hosts.yml"); bytes.Contains(b, []byte("refreshable_oauth_token:")) {
		f := auditFinding{Area: "file", Where: where, What: "gh stores expiring credentials in plain text", Note: "Only the active github.com login can be transferred."}
		if _, active := ghFileLogin(b); active {
			f.Move, f.Lends = "prfect add github --from-gh --expiring", true
		}
		add(f)
	} else if ghHostsHasToken(b) {
		add(auditFinding{Area: "file", Where: where, What: "gh's token in plain text (gh was told not to use the keychain)", Move: "prfect add github --from-gh", Lends: true,
			Note: "gh keeps a placeholder of the same shape: in a session prfect fills in the real one"})
	}
	if b, where := read(".npmrc"); b != nil && bytes.Contains(b, []byte("_authToken=")) && !bytes.Contains(b, []byte("_authToken=${")) {
		add(auditFinding{Area: "file", Where: where, What: "an npm registry token", Note: "prfect add npm (paste it), then set _authToken=${NPM_TOKEN} in .npmrc", Lends: true})
	}
	// AWS keys and Google credentials stay where they are when prfect seals
	// them (add.go), so the note says to remove them afterwards.
	// The files prfect add reads: AWS_SHARED_CREDENTIALS_FILE, AWS_CONFIG_FILE
	// and CLOUDSDK_CONFIG win over home, as they do there.
	awsCreds, awsShown := filepath.Join(home, ".aws", "credentials"), "~/.aws/credentials"
	if f := os.Getenv("AWS_SHARED_CREDENTIALS_FILE"); f != "" {
		awsCreds, awsShown = f, tildePath(f)
	}
	awsCfg := cmpOrStr(os.Getenv("AWS_CONFIG_FILE"), filepath.Join(home, ".aws", "config"))
	gcloud, gcloudShown := filepath.Join(home, ".config", "gcloud"), "~/.config/gcloud"
	if d := os.Getenv("CLOUDSDK_CONFIG"); d != "" {
		gcloud, gcloudShown = d, tildePath(d)
	}
	if a := findAWSSourceIn(awsCreds, awsShown, awsCfg); len(a.Profiles) > 0 {
		for _, p := range a.Profiles {
			f := auditFinding{Area: "file", Where: a.File + " [" + p.Name + "]", What: "an AWS secret key (" + p.KeyID + ")", Lends: true,
				Move: "prfect add aws --profile " + shellWord(p.Name),
				Note: "prfect signs requests with it, so commands get only a placeholder key and need no certificate; remove it from the file once prfect works for you"}
			if p.Session {
				f.What = "an AWS session key (" + p.KeyID + ")"
				f.Note = "it has a session token, so it expires; prefer IAM Identity Center (aws sso login)"
			}
			add(f)
		}
	}
	if g := findGoogleSourceIn(gcloud, gcloudShown); g.ADC != nil {
		f := auditFinding{Area: "file", Where: g.ADC.File, What: "Google Cloud application default credentials (" + cmpOrStr(g.ADC.Email, cmpOrStr(g.Account, g.ADC.Type)) + ")"}
		if g.ADC.Lends {
			f.Move, f.Lends = "prfect add google --from-gcloud", true
			f.Note = "commands ask prfect for access tokens as they would a Google Cloud metadata server: no key file, no certificate; gcloud auth application-default revoke removes the file afterwards"
		} else {
			f.Note = "prfect lends user logins and service account keys, not " + g.ADC.Type + " credentials"
		}
		add(f)
	}
	if _, where := read(".config/gcloud/credentials.db"); where != "" {
		add(auditFinding{Area: "file", Where: where, What: "gcloud's refresh tokens for every account you've logged in with",
			Note: "gcloud's own logins (gcloud auth login); prfect lends application default credentials instead. gcloud auth revoke <account> for accounts you don't need here"})
	}
	if b, where := read(".docker/config.json"); b != nil {
		var cfg struct {
			Auths map[string]struct {
				Auth string `json:"auth"`
			} `json:"auths"`
		}
		json.Unmarshal(b, &cfg)
		var regs []string
		for r, a := range cfg.Auths {
			if a.Auth != "" {
				regs = append(regs, r)
			}
		}
		if len(regs) > 0 {
			slices.Sort(regs)
			add(auditFinding{Area: "file", Where: where, What: "registry passwords in plain text for " + strings.Join(regs, ", "),
				Note: `set "credsStore": "osxkeychain" (or pass), then docker login again; prfect can't lend registry logins yet`})
		}
	}
	if b, where := read(".kube/config"); b != nil && regexp.MustCompile(`(?m)^\s*(token|client-key-data|password):`).Match(b) {
		add(auditFinding{Area: "file", Where: where, What: "Kubernetes credentials (tokens or client keys)", Note: "prfect can't lend these yet; prefer an exec plugin that fetches short-lived tokens"})
	}
	for _, rel := range []string{".pypirc", ".cargo/credentials.toml", ".cargo/credentials", ".terraform.d/credentials.tfrc.json", ".config/hub", ".gem/credentials"} {
		if b, where := read(rel); b != nil && regexp.MustCompile(`(?i)(password|token|api_key)`).Match(b) {
			add(auditFinding{Area: "file", Where: where, What: "a package or tool token", Note: "prfect add custom for its API host, then remove it from the file"})
		}
	}
	return out
}

// auditDotenv finds .env files under dir: projects keep keys there, and an
// agent working in the project reads them first.
//
// It doesn't go into the folders macOS guards with a prompt (Desktop,
// Documents, Downloads, iCloud and network volumes…) unless you start there
// or pass protected: one scan shouldn't ask for a pile of permissions.
func auditDotenv(dir string, protected bool) []auditFinding {
	var out []auditFinding
	root := filepath.Clean(dir)
	home, _ := os.UserHomeDir()
	guarded := guardedDirs(home)
	filepath.WalkDir(root, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return nil
		}
		if d.IsDir() {
			if !protected && path != root && guarded[path] {
				return filepath.SkipDir
			}
			switch d.Name() {
			case "node_modules", ".git", "vendor", ".venv", "venv", "dist", "build", ".next", "target":
				return filepath.SkipDir
			}
			if strings.Count(strings.TrimPrefix(path, root), string(filepath.Separator)) >= 4 {
				return filepath.SkipDir
			}
			return nil
		}
		n := d.Name()
		if n != ".env" && !strings.HasPrefix(n, ".env.") || strings.HasSuffix(n, ".example") || strings.HasSuffix(n, ".sample") || strings.HasSuffix(n, ".template") {
			return nil
		}
		b, err := os.ReadFile(path)
		if err != nil || len(b) > 1<<20 {
			return nil
		}
		var names []string
		for _, line := range strings.Split(string(b), "\n") {
			if m := exportLine.FindStringSubmatch(line); m != nil && !strings.HasPrefix(strings.TrimSpace(line), "#") {
				if _, _, ok := looksSecret(m[1], m[2]); ok {
					names = append(names, m[1])
				}
			}
		}
		if len(names) > 0 {
			rel, _ := filepath.Rel(root, path)
			out = append(out, auditFinding{Area: "file", Where: filepath.Join(filepath.Base(root), rel), What: "secrets for " + strings.Join(names, ", "),
				Note: "move each with prfect add, then keep only placeholders in the file", Lends: true})
		}
		return nil
	})
	return out
}

// guardedDirs are the folders reading which makes macOS ask first (TCC),
// and the ones outside home that hold other volumes and the system.
func guardedDirs(home string) map[string]bool {
	m := map[string]bool{}
	if runtime.GOOS != "darwin" {
		return m
	}
	for _, rel := range []string{"Desktop", "Documents", "Downloads", "Library", "Pictures", "Movies", "Music", "Public"} {
		m[filepath.Join(home, rel)] = true
	}
	for _, p := range []string{"/Volumes", "/Network", "/System", "/Library", "/private", "/Applications", "/cores", "/opt", "/usr"} {
		m[p] = true
	}
	return m
}

func auditSSH(home string) []auditFinding {
	var out []auditFinding
	entries, _ := os.ReadDir(filepath.Join(home, ".ssh"))
	for _, e := range entries {
		if e.IsDir() {
			continue
		}
		b, err := os.ReadFile(filepath.Join(home, ".ssh", e.Name()))
		if err != nil || len(b) > 64<<10 || !bytes.Contains(b, []byte("PRIVATE KEY-----")) {
			continue
		}
		if !sshKeyEncrypted(b) {
			out = append(out, auditFinding{Area: "ssh", Where: "~/.ssh/" + e.Name(), What: "an SSH private key with no passphrase",
				Note: "anything running as you can copy it; keep keys in the Secure Enclave (Secretive) or a password manager's agent, or add a passphrase (ssh-keygen -p)"})
		}
	}
	return out
}

// sshKeyEncrypted reads a private key's header: PEM's ENCRYPTED, or the
// OpenSSH format's cipher name.
func sshKeyEncrypted(b []byte) bool {
	if bytes.Contains(b, []byte("ENCRYPTED")) {
		return true
	}
	if !bytes.Contains(b, []byte("BEGIN OPENSSH PRIVATE KEY")) {
		return false
	}
	var body []byte
	for _, line := range bytes.Split(b, []byte("\n")) {
		if !bytes.HasPrefix(line, []byte("-----")) {
			body = append(body, bytes.TrimSpace(line)...)
		}
	}
	raw, err := base64.StdEncoding.DecodeString(string(body))
	magic := []byte("openssh-key-v1\x00")
	if err != nil || !bytes.HasPrefix(raw, magic) || len(raw) < len(magic)+4 {
		return true // can't tell: don't claim it's bare
	}
	raw = raw[len(magic):]
	n := int(raw[0])<<24 | int(raw[1])<<16 | int(raw[2])<<8 | int(raw[3])
	return len(raw) < 4+n || string(raw[4:4+n]) != "none"
}

// keychainItem is one item of the login keychain, from security
// dump-keychain -a: its names and who may decrypt it without a prompt.
type keychainItem struct {
	Class, Service, Account string
	Silent                  []string // command-line tools (or "any app") that decrypt it without asking
}

var (
	kcAttr = regexp.MustCompile(`"(svce|srvr|acct)"<blob>="([^"]*)"`)
	kcApp  = regexp.MustCompile(`^\s+\d+: (\S+)`)
)

// parseKeychainDump reads security dump-keychain -a output. It sees names
// and access lists only: dump-keychain without -d prints no secrets.
func parseKeychainDump(out string) []keychainItem {
	var items []keychainItem
	for _, rec := range strings.Split(out, "keychain: ")[1:] {
		it := keychainItem{}
		if i := strings.Index(rec, "class: "); i >= 0 {
			it.Class = strings.Trim(strings.Fields(rec[i+7:])[0], `"`)
		}
		if it.Class != "genp" && it.Class != "inet" {
			continue
		}
		for _, m := range kcAttr.FindAllStringSubmatch(rec, -1) {
			switch m[1] {
			case "svce", "srvr":
				it.Service = m[2]
			case "acct":
				it.Account = m[2]
			}
		}
		_, access, _ := strings.Cut(rec, "access:")
		entries := strings.Split(access, "entry ")[1:]
		// Since macOS 10.12 an item's partition list also has to admit the
		// reader: /usr/bin/security (and any tool an agent might use to
		// read an item open to all apps) is "apple-tool:". An item with no
		// partition list predates that, and its access list decides.
		partition, hasPartition := "", false
		for _, entry := range entries {
			if strings.Contains(entry, "partition_id") {
				hasPartition = true
				if i := strings.Index(entry, "description: "); i >= 0 {
					partition, _, _ = strings.Cut(entry[i+13:], "\n")
				}
			}
		}
		appleTool := !hasPartition || strings.Contains(partition, "apple-tool:")
		for _, entry := range entries {
			if !strings.Contains(entry, "don't-require-password") || !(strings.Contains(entry, " decrypt") || strings.Contains(entry, "(1): any")) {
				continue
			}
			if strings.Contains(entry, "applications: <null>") {
				if appleTool {
					it.Silent = append(it.Silent, "any app")
				}
				continue
			}
			for _, line := range strings.Split(entry, "\n") {
				// A tool the item names reads it whatever the partition
				// (it's usually the one that saved it), except security,
				// which the partition list has to admit too.
				if m := kcApp.FindStringSubmatch(line); m != nil && cliTool(m[1]) && (m[1] != "/usr/bin/security" || appleTool) {
					it.Silent = append(it.Silent, m[1])
				}
			}
		}
		if it.Service != "" {
			items = append(items, it)
		}
	}
	return items
}

// cliTool: a program an agent can run to print what it decrypts:
// security, git's credential helpers, and command-line tools you
// installed. An app bundle shows secrets only in its own window, and
// macOS's daemons (/usr/libexec, /System) don't print them on request.
func cliTool(path string) bool {
	switch {
	case path == "/usr/bin/security", strings.Contains(filepath.Base(path), "git-credential"):
		return true
	case strings.Contains(path, ".app/"), strings.HasPrefix(path, "/usr/libexec/"), strings.HasPrefix(path, "/System/"), strings.HasPrefix(path, "/usr/sbin/"):
		return false
	}
	return strings.Contains(path, "/bin/")
}

// devServices: keychain items developer tools keep, worth naming.
var devServices = regexp.MustCompile(`(?i)^(gh:|git:|github|gitlab|claude|anthropic|openai|docker|aws|gcloud|google cloud|azure|heroku|vercel|netlify|fly|supabase|cloudflare|wrangler|stripe|npm|huggingface|terraform|pulumi|op |1password cli|codex|cursor)`)

func auditKeychain() ([]auditFinding, error) {
	if runtime.GOOS != "darwin" {
		return nil, nil
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	out, err := exec.CommandContext(ctx, "security", "dump-keychain", "-a").Output()
	if err != nil {
		return nil, fmt.Errorf("security dump-keychain: %v", err)
	}
	var fs []auditFinding
	silent := 0
	for _, it := range parseKeychainDump(string(out)) {
		if len(it.Silent) == 0 {
			continue
		}
		silent++
		host := it.Service
		if it.Class == "inet" && !devServices.MatchString(host) && !strings.Contains(host, "github") && !strings.Contains(host, "gitlab") {
			continue
		}
		if it.Class == "genp" && !devServices.MatchString(it.Service) {
			continue
		}
		where := it.Service
		if it.Account != "" {
			where += " · " + it.Account
		}
		f := auditFinding{Area: "keychain", Where: where, What: "readable without a prompt by " + strings.Join(slices.Compact(it.Silent), ", ")}
		switch {
		case it.Service == ghRefreshService:
			b, _ := os.ReadFile(filepath.Join(userGHConfigDir(), "hosts.yml"))
			if active, _ := ghFileLogin(b); active == "" || it.Account != active {
				f.Note = "Only the active github.com login can be transferred."
				break
			}
			f.Move, f.Lends, f.Note = "prfect add github --from-gh --expiring", true, "Transfer the active rotating github.com login to prfect. gh keeps a placeholder."
		case it.Service == ghKeychainService:
			// Only when security reads it without asking (gh writes it that
			// way): an audit never brings up a keychain prompt.
			if slices.Contains(it.Silent, "/usr/bin/security") || slices.Contains(it.Silent, "any app") {
				if tok, _, err := ghKeychainToken(it.Account); err == nil && isStandIn(tok) {
					continue // a placeholder already: moved
				}
			}
			f.Move, f.Lends = "prfect add github --from-gh", true
			f.Note = "gh keeps a placeholder of the same shape: in a session prfect fills in the real one"
		case strings.HasPrefix(strings.ToLower(it.Service), "claude"):
			f.Note = "Claude Code's own login: the agent needs it"
		case it.Class == "inet" && strings.Contains(it.Service, "github"):
			// Asked of git only when its helper reads it without asking.
			if slices.ContainsFunc(it.Silent, func(t string) bool { return strings.Contains(t, "git-credential-osxkeychain") || t == "any app" }) {
				if _, pw, err := gitCredential("github.com"); err == nil && isStandIn(pw) {
					continue // a placeholder already: moved
				}
			}
			f.Move, f.Lends, f.Note = "prfect add github --from-git", true, "git's keychain helper stores it: any process can ask git for it (git credential fill). It keeps a placeholder of the same shape"
		default:
			f.Note = "move it with prfect add if prfect knows its API; otherwise sign that tool out where agents run"
			if it.Class == "genp" {
				for key := range credPresets {
					if keychainMatches(key, it.Service, it.Account) {
						f.Move = "prfect add " + key + " --from-keychain " + shellWord(it.Service) + " --keychain-account " + shellWord(it.Account)
						f.Lends = true
						f.Note = "Copy a plain API token from Keychain. Verify it works before removing the original."
						if key == "cloudflare" {
							f.Note = "Prefer Wrangler OAuth if available. Consider removing this item only if you confirm it is an unused API token."
						}
						break
					}
				}
			}
		}
		fs = append(fs, f)
	}
	if silent > 0 {
		fs = append(fs, auditFinding{Area: "keychain", Where: "login keychain",
			What: fmt.Sprintf("%d item%s in all can be read without a prompt by a command-line tool an agent could run", silent, pluralS(silent)),
			Note: "developer tools' items are listed above; check the others in Keychain Access → Access Control"})
	}
	return fs, nil
}

func auditPrfect() []auditFinding {
	var out []auditFinding
	for srv, d := range loadDevices() {
		if d.Storage == "file" {
			out = append(out, auditFinding{Area: "prfect", Where: d.KeyFile, What: "prfect's device key for " + srv + " is a software key file",
				Note: "anything running as you can copy it and act as this device (your tab still approves each download); prfect login --force --keystore secure-enclave"})
		}
		if d.Remote != nil {
			out = append(out, auditFinding{Area: "prfect", Where: d.Remote.KeyFile, What: "this Mac has a remote key for " + srv + ": it signs while the screen is locked",
				Note: "only while another Mac's Touch ID is forwarded here and in control, and your tab asks you each time; prfect logout --remote removes it"})
		}
	}
	return out
}

func auditCommand() *cobra.Command {
	c := &cobra.Command{
		Use:   "audit",
		Short: "What an agent running as you could take from this machine",
		Long: `Look for credentials an agent running as you could read: secrets in the
environment and in shell startup files, the files tools keep tokens in,
.env files under the current folder, SSH keys without a passphrase, and
keychain items a command-line tool can read without asking.

It only reports. It never prints a secret, only its kind and length, and
it changes nothing. For each finding it says how to move it behind prfect
(prfect add), or why prfect can't lend it yet.`,
		GroupID: "vault",
		Args:    cobra.NoArgs,
	}
	asJSON := c.Flags().Bool("json", false, "print the findings as JSON")
	dir := c.Flags().String("dir", ".", "look for .env files under this folder")
	noKeychain := c.Flags().Bool("no-keychain", false, "skip the keychain")
	protected := c.Flags().Bool("protected", false, "also look in the folders macOS asks about (Desktop, Documents, Downloads, other volumes…)")
	c.Run = func(*cobra.Command, []string) {
		home, _ := os.UserHomeDir()
		var all []auditFinding
		all = append(all, auditEnv()...)
		all = append(all, auditShell(home)...)
		all = append(all, auditFiles(home)...)
		if *dir != "" {
			all = append(all, auditDotenv(*dir, *protected)...)
		}
		all = append(all, auditSSH(home)...)
		all = append(all, auditMCP(home)...)
		var kcErr error
		if !*noKeychain {
			var kc []auditFinding
			kc, kcErr = auditKeychain()
			all = append(all, kc...)
		}
		all = append(all, auditPrfect()...)
		if *asJSON {
			json.NewEncoder(os.Stdout).Encode(map[string]any{"findings": all})
			return
		}
		printAudit(all, kcErr)
	}
	return c
}

var auditAreas = []struct{ key, title string }{
	{"env", "In this environment"}, {"shell", "In shell startup files"}, {"file", "In files"},
	{"keychain", "In your keychain"}, {"ssh", "SSH keys"}, {"prfect", "prfect itself"},
}

func printAudit(all []auditFinding, kcErr error) {
	if len(all) == 0 {
		okf("nothing an agent could take turned up%s", map[bool]string{true: " (the keychain wasn't checked)", false: ""}[kcErr != nil])
	}
	lendable := 0
	for _, a := range auditAreas {
		var fs []auditFinding
		for _, f := range all {
			if f.Area == a.key {
				fs = append(fs, f)
			}
		}
		if len(fs) == 0 {
			continue
		}
		fmt.Fprintln(stdout, "\n"+boldStyle.Render(a.title))
		for _, f := range fs {
			mark := warnStyle.Render("!")
			if f.Lends {
				lendable++
			}
			fmt.Fprintf(stdout, "  %s %s  %s\n", mark, boldStyle.Render(f.Where), f.What)
			if f.Move != "" {
				fmt.Fprintf(stdout, "      %s %s\n", dimStyle.Render("move:"), cmdStyle.Render(f.Move))
			}
			if f.Note != "" {
				fmt.Fprintf(stdout, "      %s\n", dimStyle.Render(f.Note))
			}
		}
	}
	if kcErr != nil {
		warnf("keychain not checked: %v", kcErr)
	}
	if len(all) > 0 {
		fmt.Fprintf(stdout, "\n%d finding%s; prfect can lend %d of them today.\n", len(all), pluralS(len(all)), lendable)
	}
	fmt.Fprintln(stdout, dimStyle.Render(`
What this can't fix: an agent runs as you, so it can read whatever you can,
including browser sessions and anything this audit doesn't know about.
Moving secrets into prfect removes them from the machine; the stronger
fence is running agents where your home folder isn't readable (Claude
Code's sandbox, another user account, or a container).`))
}

// ghHostsHasToken says whether gh's hosts.yml holds a token that isn't a
// placeholder already.
func ghHostsHasToken(b []byte) bool {
	for _, line := range strings.Split(string(b), "\n") {
		if v, ok := strings.CutPrefix(strings.TrimSpace(line), "oauth_token:"); ok {
			if v = strings.Trim(strings.TrimSpace(v), `"'`); v != "" && !isStandIn(v) {
				return true
			}
		}
	}
	return false
}

var plainWord = regexp.MustCompile(`^[A-Za-z0-9_.@%+=:,/-]+$`)

// shellWord quotes s for a shell only if it needs it.
func shellWord(s string) string {
	if plainWord.MatchString(s) {
		return s
	}
	return shellQuote(s)
}

// auditMCP finds the remote MCP servers Claude Code and Codex are set up to
// use: prfect add oauth signs in to one for every session, so no agent keeps
// a login of its own. A static Authorization header in the config is a
// secret in plain text, and said so.
func auditMCP(home string) []auditFinding {
	type server struct {
		name, url, where string
		header           bool
	}
	var found []server
	if b, err := os.ReadFile(filepath.Join(home, ".claude.json")); err == nil {
		var cfg struct {
			MCPServers map[string]json.RawMessage `json:"mcpServers"`
			Projects   map[string]struct {
				MCPServers map[string]json.RawMessage `json:"mcpServers"`
			} `json:"projects"`
		}
		json.Unmarshal(b, &cfg)
		read := func(m map[string]json.RawMessage, where string) {
			for name, raw := range m {
				var s struct {
					Type    string            `json:"type"`
					URL     string            `json:"url"`
					Headers map[string]string `json:"headers"`
				}
				if json.Unmarshal(raw, &s) != nil || s.URL == "" || (s.Type != "http" && s.Type != "sse" && s.Type != "") {
					continue
				}
				_, auth := s.Headers["Authorization"]
				if !auth {
					_, auth = s.Headers["authorization"]
				}
				found = append(found, server{name, s.URL, where, auth})
			}
		}
		read(cfg.MCPServers, "~/.claude.json")
		for p, pc := range cfg.Projects {
			read(pc.MCPServers, "~/.claude.json ("+tildePath(p)+")")
		}
	}
	// Codex: [mcp_servers.<name>] tables with a url.
	if b, err := os.ReadFile(filepath.Join(home, ".codex", "config.toml")); err == nil {
		name := ""
		for _, line := range strings.Split(string(b), "\n") {
			line = strings.TrimSpace(line)
			if strings.HasPrefix(line, "[") {
				name = ""
				if t, ok := strings.CutPrefix(strings.Trim(line, "[]"), "mcp_servers."); ok && !strings.Contains(t, ".") {
					name = strings.Trim(t, `"`)
				}
				continue
			}
			if k, v, ok := strings.Cut(line, "="); ok && name != "" && strings.TrimSpace(k) == "url" {
				found = append(found, server{name: name, url: strings.Trim(strings.TrimSpace(v), `"'`), where: "~/.codex/config.toml"})
			}
		}
	}
	var out []auditFinding
	slices.SortFunc(found, func(a, b server) int { return strings.Compare(a.where+a.name, b.where+b.name) })
	for _, s := range found {
		u, err := url.Parse(s.url)
		if err != nil || u.Scheme != "https" || u.Hostname() == "" || isLoopbackHost(u.Hostname()) {
			continue // a local server: nothing to sign in to
		}
		if u.User != nil || u.RawQuery != "" || u.Fragment != "" {
			out = append(out, auditFinding{Area: "mcp", Where: s.where, What: fmt.Sprintf("the MCP server %q (%s)", s.name, u.Host), Note: "The configured URL may contain credentials. Use a clean server URL to set up OAuth."})
			continue
		}
		f := auditFinding{Area: "mcp", Where: s.where, What: fmt.Sprintf("the MCP server %q (%s)", s.name, s.url),
			Move: "prfect add oauth " + shellWord(s.url), Lends: true,
			Note: "prfect signs in to it once and lends short-lived tokens to every session; prfect add oauth says so if it doesn't sign in with OAuth"}
		if s.header {
			f.What += ", with a key in its Authorization header"
			f.Move, f.Lends = "", false
			f.Note = "the key is in plain text in that file: if the server signs in with OAuth, use prfect add oauth instead; else prfect add custom --hosts " + u.Host + ` --header "Authorization: Bearer {secret}"`
		}
		out = append(out, f)
	}
	return out
}

// Match a preset by service, never by a substring in an unrelated login.
// Cloudflare's CLI can store a JSON encryption key under "cloudflare".
func keychainMatches(kind, service, account string) bool {
	s := strings.ToLower(service)
	if account == "" || strings.ContainsAny(service+account, "\r\n") || strings.Contains(s, "global api key") {
		return false
	}
	if s == kind {
		return kind != "cloudflare" || account != "default"
	}
	return strings.HasPrefix(s, kind) && len(s) > len(kind) && strings.ContainsRune(" .:_/-", rune(s[len(kind)]))
}

func keychainPassword(service, account string) (string, error) {
	b, err := exec.Command("/usr/bin/security", "find-generic-password", "-s", service, "-a", account, "-w").Output()
	defer clear(b)
	if err != nil {
		return "", fmt.Errorf("could not read the selected Keychain item: %w", err)
	}
	token := strings.TrimSpace(string(b))
	if len(token) < 8 || strings.ContainsAny(token, " \t\n\r{}[]\"") || isStandIn(token) || strings.HasPrefix(token, "0x") {
		return "", fmt.Errorf("expected a plain API token in Keychain")
	}
	return token, nil
}
