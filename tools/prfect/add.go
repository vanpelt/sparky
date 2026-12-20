package main

// prfect add: seal a credential into your vault from the command line, from
// a preset that knows where its secret goes. `prfect add github --from-gh`
// moves your gh login there, so agents get it only through prfect, a
// repository at a time (broker.go perRepo).

import (
	"cmp"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"

	"github.com/spf13/cobra"
	"golang.org/x/term"
)

const credentialType = "application/vnd.prfect.credential+json"

// credPreset is where a service's secret goes. Keep these in step with
// CRED_PRESETS in web/app.js (TestAddPresetsMatchTheTab).
type credPreset struct {
	Name   string
	Hosts  []string
	Env    string
	Header string
	Hint   string // where to get one
	// BaseURL and BaseURLEnv: the service's SDKs take a base URL from this
	// variable, so prfect lends it that way, with no CA (run.go intercepted).
	BaseURL, BaseURLEnv string
}

var credPresets = map[string]credPreset{
	"github":      {"GitHub", []string{"api.github.com", "github.com", "uploads.github.com"}, "GH_TOKEN", "Authorization: Bearer {secret}", "--from-gh moves your gh login; or a token from github.com/settings/tokens", "", ""},
	"openai":      {"OpenAI", []string{"api.openai.com"}, "OPENAI_API_KEY", "Authorization: Bearer {secret}", "platform.openai.com/api-keys", "https://api.openai.com/v1", "OPENAI_BASE_URL"},
	"anthropic":   {"Anthropic", []string{"api.anthropic.com"}, "ANTHROPIC_API_KEY", "x-api-key: {secret}", "console.anthropic.com/settings/keys", "https://api.anthropic.com", "ANTHROPIC_BASE_URL"},
	"cloudflare":  {"Cloudflare", []string{"api.cloudflare.com"}, "CLOUDFLARE_API_TOKEN", "Authorization: Bearer {secret}", "dash.cloudflare.com/profile/api-tokens", "", ""},
	"huggingface": {"Hugging Face", []string{"huggingface.co"}, "HF_TOKEN", "Authorization: Bearer {secret}", "huggingface.co/settings/tokens", "", ""},
	"npm":         {"npm", []string{"registry.npmjs.org"}, "NPM_TOKEN", "Authorization: Bearer {secret}", "npmjs.com → Access Tokens", "", ""},
}

func addCommand() *cobra.Command {
	var names []string
	for k := range credPresets {
		names = append(names, k)
	}
	slices.Sort(names)
	c := &cobra.Command{
		Use:   "add <" + strings.Join(names, "|") + "|aws|custom|netrc|git-credentials>",
		Short: "Seal a credential into your vault",
		Long: `Seal an API key or token into your vault as a credential: which hosts its
secret may be sent to, and the variable tools read it from. Agents in a Rex
session get only a placeholder; prfect adds the secret to their requests
once you approve (prfect rex up).

The secret comes from --from-gh, --from-env, or a hidden prompt (or stdin).
It's sealed on this machine and never printed.

Moving a secret leaves a placeholder of the same shape where it was
(ghp_prfect_placeholderxx…), never a hole, so tools still find one: in a
session prfect swaps in the real one. --from-env does this in your shell
startup files, --from-gh in gh's keychain item or hosts.yml. Each move is
recorded (moved.json, and in the sealed credential) so it can be put back.
--keep leaves the original where it was.

aws seals an access key (from --profile, --from-env's AWS_ACCESS_KEY_ID and
AWS_SECRET_ACCESS_KEY, or prompts). Commands get a placeholder key and
$AWS_ENDPOINT_URL pointing at prfect, which signs each request again with
the real one: no certificate involved. The original is left where it was.

netrc moves every password in ~/.netrc (or --host's) into the vault, as
HTTP Basic auth to its host (GitHub's as a GitHub token), and leaves a
placeholder of the same shape in its place. git-credentials does the same
for git's store helper file, ~/.git-credentials.

github --from-gh moves your gh login into the vault. A GitHub token is lent
one repository at a time: prfect holds REST and git requests to that
repository. GraphQL (gh uses it for pull requests) isn't pinned, so the
token can still do there what you can. gh keeps a placeholder, so an
agent here can't take the token from your keychain: your own gh then goes
through prfect too, in a session with a broker.`,
		Example: `  prfect add github --from-gh
  prfect add openai --from-env OPENAI_API_KEY
  prfect add aws --profile work
  prfect add netrc
  prfect add custom --name "Linear" --hosts api.linear.app --env LINEAR_API_KEY --header "Authorization: {secret}"`,
		GroupID: "vault",
		Args:    cobra.ExactArgs(1),
	}
	server := serverFlag(c)
	name := c.Flags().String("name", "", "the name in your vault (default: the service's)")
	fromGH := c.Flags().Bool("from-gh", false, "github: your gh login's token (gh auth token)")
	logoutGH := c.Flags().Bool("logout-gh", false, "")
	c.Flags().MarkHidden("logout-gh") // what --from-gh does now: gh keeps a placeholder
	fromEnv := c.Flags().String("from-env", "", "read the secret from this environment variable")
	fromGit := c.Flags().Bool("from-git", false, "github: git's stored login for github.com (its credential helper: the keychain, …)")
	hosts := c.Flags().String("hosts", "", "custom: hosts the secret may go to, comma separated")
	env := c.Flags().String("env", "", "custom: the variable tools read it from")
	header := c.Flags().String("header", "", `custom: the header it goes in, e.g. "Authorization: Bearer {secret}"`)
	baseURL := c.Flags().String("base-url", "", "custom: the service's https:// base URL, for tools that take one (e.g. https://api.example.com/v1)")
	baseURLEnv := c.Flags().String("base-url-env", "", "custom: the variable those tools read the base URL from (e.g. EXAMPLE_BASE_URL)")
	profile := c.Flags().String("profile", "", "aws: the profile in ~/.aws/credentials to take the key from")
	onlyHosts, keep := addNetrcFlags(c)
	c.Run = func(_ *cobra.Command, args []string) {
		kind := strings.ToLower(args[0])
		p, ok := credPresets[kind]
		switch {
		case kind == "aws":
			addAWS(*server, *name, *profile, *fromEnv != "")
			return
		case kind == "netrc":
			addNetrc(*server, *onlyHosts, *keep)
			return
		case kind == "git-credentials":
			addGitCredentials(*server, *onlyHosts, *keep)
			return
		case kind == "custom":
			p = credPreset{Name: *name, Env: *env, Header: *header, BaseURL: *baseURL, BaseURLEnv: *baseURLEnv}
			for _, h := range strings.Split(*hosts, ",") {
				if h = strings.TrimSpace(h); h != "" {
					p.Hosts = append(p.Hosts, h)
				}
			}
			if p.Name == "" || len(p.Hosts) == 0 {
				log.Fatal("custom: give --name and --hosts, and --env or --header")
			}
		case !ok:
			log.Fatalf("no preset %q: use one of %s, aws, custom, netrc or git-credentials", kind, strings.Join(names, ", "))
		}
		if (*fromGH || *logoutGH || *fromGit) && kind != "github" {
			log.Fatal("--from-gh and --from-git are for github")
		}
		if *logoutGH && !*fromGH {
			log.Fatal("--logout-gh goes with --from-gh")
		}

		var secret, login string
		var err error
		switch {
		case *fromGH:
			secret, err = ghToken()
			if err == nil {
				login, err = githubLogin(secret)
			}
		case *fromGit:
			login, secret, err = gitCredential("github.com")
		case *fromEnv != "":
			secret = strings.TrimSpace(os.Getenv(*fromEnv))
			if secret == "" {
				err = fmt.Errorf("$%s is empty", *fromEnv)
			}
		default:
			if p.Hint != "" {
				notef("%s", dimStyle.Render("Get one: "+p.Hint))
			}
			secret, err = readSecret(p.Name + " secret: ")
		}
		if err != nil {
			log.Fatal(err)
		}
		defer func() { secret = "" }()

		cred := map[string]any{"v": 1, "secret": secret, "hosts": p.Hosts}
		if p.Env != "" {
			cred["env"] = p.Env
		}
		if p.Header != "" {
			cred["header"] = p.Header
		}
		if p.BaseURL != "" {
			cred["base_url"], cred["base_url_env"] = p.BaseURL, p.BaseURLEnv
		}
		// Where it was: replaced by a placeholder once it's sealed.
		var moves []movedSecret
		if !*keep {
			switch {
			case *fromGH:
				// gh's token is often git's too (gh auth setup-git): both.
				moves = append(findGH(secret, login), findGit("github.com", secret)...)
			case *fromGit:
				moves = append(findGit("github.com", secret), findGH(secret, login)...)
			case *fromEnv != "":
				moves = findShell(*fromEnv, secret)
			}
		}
		if len(moves) > 0 {
			cred["from"] = origins(moves)
		}
		title := cmp.Or(*name, p.Name)
		id, err := sealCredential(*server, title, cred)
		if err != nil {
			log.Fatal(err)
		}
		who := ""
		if login != "" {
			who = " (" + login + "'s gh login)"
		}
		okf("sealed %s%s as #%d: sent only to %s", boldStyle.Render(title), who, id, strings.Join(p.Hosts, ", "))
		if kind == "github" {
			notef("%s", dimStyle.Render("  Lent one repository at a time: REST and git requests are held to it; GraphQL isn't pinned."))
		}
		applyMoves(id, title, secret, moves)
		switch {
		case *keep:
			if *fromGH || *fromGit || *fromEnv != "" {
				warnf("the original is still where it was (--keep): anything running as you can read it.")
			}
		case (*fromGH || *fromGit) && len(moves) == 0:
			warnf("found the token in none of gh's keychain item, gh's hosts.yml or git's helper: it's still wherever it is.")
		case *fromEnv != "" && len(moves) == 0:
			warnf("$%s isn't written in your shell startup files: if it's set elsewhere (a .env, a secrets manager), put a placeholder there yourself.", *fromEnv)
		case *fromGH || *fromGit:
			notef("  Your own gh and git now need a session with a broker (prfect rex up) for GitHub: outside one, GitHub refuses the placeholder.")
		case *fromEnv != "":
			notef("  Shells already open still have the real $%s: open a new one.", *fromEnv)
		}
		refreshDaemonCatalog()
	}
	return c
}

// sealCredential checks cred as the broker and the tab will, then seals it
// into your vault as title.
func sealCredential(server, title string, cred map[string]any) (int64, error) {
	content, _ := json.Marshal(cred)
	defer clear(content)
	if _, err := parseCredential(0, SealMeta{Kind: credentialKind, Name: title}, content); err != nil {
		return 0, err // the same checks the broker and the tab make
	}
	sl := newSealer(strings.TrimRight(server, "/"), "", "", "")
	id, _, err := sl.put(SealMeta{Name: title, Type: credentialType, Kind: credentialKind, Size: len(content), Source: "prfect add"},
		ItemLabel{Title: title, Kind: credentialKind}, content)
	return id, err
}

// refreshDaemonCatalog has prfectd fetch the list again, from your open
// tab, so its sessions can ask for what was just added.
func refreshDaemonCatalog() {
	if !daemonUp() {
		return
	}
	if _, err := daemonCall("POST", "/v1/connect", map[string]any{"online": true}); err == nil {
		notef("%s", dimStyle.Render("  prfectd has it: every session can ask for it now."))
	} else {
		notef("%s", dimStyle.Render("  prfectd will have it after "+cmdStyle.Render("prfect daemon connect")+"."))
	}
}

// ghEnv is the environment for asking gh about your own login: no token in
// the environment (in a session GH_TOKEN is prfect's placeholder) and no
// proxy.
func ghEnv() []string {
	var env []string
	for _, kv := range os.Environ() {
		k, _, _ := strings.Cut(kv, "=")
		switch strings.ToUpper(k) {
		case "GH_TOKEN", "GITHUB_TOKEN", "GH_ENTERPRISE_TOKEN", "GITHUB_ENTERPRISE_TOKEN", "HTTPS_PROXY", "HTTP_PROXY", "ALL_PROXY", "SSL_CERT_FILE":
			continue
		}
		env = append(env, kv)
	}
	return env
}

func ghToken() (string, error) {
	cmd := exec.Command("gh", "auth", "token", "--hostname", "github.com")
	cmd.Env = ghEnv()
	out, err := cmd.Output()
	tok := strings.TrimSpace(string(out))
	if err != nil || tok == "" {
		return "", errors.New("gh isn't logged in to github.com here (gh auth status)")
	}
	return tok, nil
}

// githubLogin checks the token with GitHub, directly (not through a
// session's proxy), and returns whose it is.
func githubLogin(tok string) (string, error) {
	req, _ := http.NewRequest("GET", "https://api.github.com/user", nil)
	req.Header.Set("Authorization", "Bearer "+tok)
	req.Header.Set("Accept", "application/vnd.github+json")
	resp, err := directClient.Do(req)
	if err != nil {
		return "", fmt.Errorf("checking the token with GitHub: %w", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != 200 {
		return "", fmt.Errorf("GitHub didn't accept gh's token (%s)", resp.Status)
	}
	var u struct{ Login string }
	json.NewDecoder(io.LimitReader(resp.Body, 1<<16)).Decode(&u)
	return u.Login, nil
}

func readSecret(prompt string) (string, error) {
	if term.IsTerminal(int(os.Stdin.Fd())) {
		fmt.Fprint(os.Stderr, prompt)
		b, err := term.ReadPassword(int(os.Stdin.Fd()))
		fmt.Fprintln(os.Stderr)
		if err != nil {
			return "", err
		}
		s := strings.TrimSpace(string(b))
		clear(b)
		if s == "" {
			return "", errors.New("no secret given")
		}
		return s, nil
	}
	b, err := io.ReadAll(io.LimitReader(os.Stdin, 1<<16))
	if err != nil {
		return "", err
	}
	s := strings.TrimSpace(string(b))
	if s == "" {
		return "", errors.New("no secret on stdin")
	}
	return s, nil
}

// addAWS seals an AWS access key as a credential prfect signs with
// (sigv4.go). It doesn't move the original: ~/.aws/credentials and your
// environment keep it, and prfect audit lists it.
func addAWS(server, name, profile string, fromEnv bool) {
	var id, secret, token string
	var err error
	switch {
	case profile != "":
		id, secret, token, err = awsProfileKey(profile)
	case fromEnv:
		id, secret, token = os.Getenv("AWS_ACCESS_KEY_ID"), os.Getenv("AWS_SECRET_ACCESS_KEY"), os.Getenv("AWS_SESSION_TOKEN")
		if id == "" || secret == "" {
			err = errors.New("$AWS_ACCESS_KEY_ID and $AWS_SECRET_ACCESS_KEY need to be set")
		}
	default:
		notef("%s", dimStyle.Render("Get one: IAM → Users → Security credentials → Create access key"))
		if id, err = readSecret("AWS access key ID: "); err == nil {
			secret, err = readSecret("AWS secret access key: ")
		}
	}
	if err != nil {
		log.Fatal(err)
	}
	defer func() { secret, token = "", "" }()
	cred := map[string]any{"v": 1, "sign": signAWS, "secret": strings.TrimSpace(secret), "aws_access_key_id": strings.TrimSpace(id),
		"hosts": []string{"*.amazonaws.com"}, "env": "AWS_SECRET_ACCESS_KEY"}
	if token != "" {
		cred["aws_session_token"] = strings.TrimSpace(token)
		warnf("this key has a session token: it stops working when the token expires.")
	}
	title := cmp.Or(name, "AWS")
	if profile != "" && name == "" {
		title = "AWS (" + profile + ")"
	}
	n, err := sealCredential(server, title, cred)
	if err != nil {
		log.Fatal(err)
	}
	okf("sealed %s as #%d: prfect signs requests to *.amazonaws.com with it", boldStyle.Render(title), n)
	notef("%s", dimStyle.Render("  Commands get $AWS_ENDPOINT_URL and a placeholder key, so they need no certificate. Bedrock and SageMaker runtime get their own AWS_ENDPOINT_URL_*."))
	warnf("the key is still in %s: remove it there once prfect works for you.", map[bool]string{true: "~/.aws/credentials", false: "your environment"}[profile != ""])
	refreshDaemonCatalog()
}

// awsProfileKey reads a profile's key from ~/.aws/credentials (or
// $AWS_SHARED_CREDENTIALS_FILE).
func awsProfileKey(profile string) (id, secret, token string, err error) {
	path := os.Getenv("AWS_SHARED_CREDENTIALS_FILE")
	if path == "" {
		home, _ := os.UserHomeDir()
		path = filepath.Join(home, ".aws", "credentials")
	}
	b, err := os.ReadFile(path)
	if err != nil {
		return "", "", "", err
	}
	defer clear(b)
	in := false
	for _, line := range strings.Split(string(b), "\n") {
		line = strings.TrimSpace(line)
		if strings.HasPrefix(line, "[") && strings.HasSuffix(line, "]") {
			in = strings.TrimSpace(line[1:len(line)-1]) == profile
			continue
		}
		k, v, ok := strings.Cut(line, "=")
		if !in || !ok {
			continue
		}
		switch strings.ToLower(strings.TrimSpace(k)) {
		case "aws_access_key_id":
			id = strings.TrimSpace(v)
		case "aws_secret_access_key":
			secret = strings.TrimSpace(v)
		case "aws_session_token":
			token = strings.TrimSpace(v)
		}
	}
	if id == "" || secret == "" {
		return "", "", "", fmt.Errorf("no access key for profile %q in %s (SSO and role profiles have none: use a user's key)", profile, path)
	}
	return id, secret, token, nil
}
