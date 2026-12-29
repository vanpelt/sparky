package main

// prfect add: seal a credential into your vault from the command line, from
// a preset that knows where its secret goes. `prfect add github --from-gh`
// moves your gh login there, so agents get it only through prfect, a
// repository at a time (broker.go perRepo).

import (
	"bytes"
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
	"time"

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
	"cloudflare":  {"Cloudflare", []string{"api.cloudflare.com"}, "CLOUDFLARE_API_TOKEN", "Authorization: Bearer {secret}", "dash.cloudflare.com/profile/api-tokens", "https://api.cloudflare.com/client/v4", "CLOUDFLARE_API_BASE_URL"},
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
		Use:   "add <" + strings.Join(names, "|") + "|aws|google|jwt|oauth|custom|netrc|git-credentials> [url]",
		Short: "Seal a credential into your vault",
		Long: `Seal an API key or token into your vault as a credential: which hosts its
secret may be sent to, and the variable tools read it from. Agents in a Rex
session get only a placeholder; prfect adds the secret to their requests
once you approve (prfect rex up).

Use a saved login, --from-env, a hidden prompt or stdin. On macOS,
--from-keychain SERVICE --keychain-account ACCOUNT copies a plain token
and leaves the original in Keychain. Run prfect audit to see matches.

cloudflare --from-wrangler transfers the default production OAuth login.
After sealing, prfect clears the login in default.toml and owns refresh.
Use Wrangler through prfect afterward. To sign in separately, run wrangler
login outside prfect.

Moving a shell or gh secret leaves a placeholder of the same shape where it was
(ghp_prfect_placeholderxx…), never a hole, so tools still find one: in a
session prfect swaps in the real one. --from-env does this in your shell
startup files, --from-gh in gh's keychain item or hosts.yml. Each move is
recorded (moved.json, and in the sealed credential) so it can be put back.
--keep leaves the original where it was.

aws seals an access key (from --profile; --from-env AWS_SECRET_ACCESS_KEY,
which reads AWS_ACCESS_KEY_ID and AWS_SECRET_ACCESS_KEY; or prompts). Commands get a placeholder key and
$AWS_ENDPOINT_URL pointing at prfect, which signs each request again with
the real one: no certificate involved. The original is left where it was.

google seals a service account key (--file) or your gcloud application
default credentials (--from-gcloud). Commands get GCE_METADATA_HOST, so
Google's libraries and gcloud ask prfect for access tokens the way they
would on Google Cloud: no key file, no certificate. They hold an access
token (an hour), never the key.

jwt seals a private key that tokens are minted from: prfect signs a fresh
JWT (--alg, --kid, --claim, --ttl) and puts it in --header (default
"Authorization: Bearer {secret}") on requests to --hosts. For App Store
Connect, Snowflake key-pair auth and the like.

oauth <url> signs in to a service that speaks OAuth 2.1, as MCP servers do:
prfect finds its authorization server from the URL, registers itself (a
client ID metadata document, or dynamic registration; --client-id for one
you registered), and opens your browser to sign in. The refresh token is
sealed; sessions' requests to the server get short-lived access tokens
prfect refreshes, so an MCP client needs no login of its own.

netrc moves every password in ~/.netrc (or --host's) into the vault, as
HTTP Basic auth to its host (GitHub's as a GitHub token), and leaves a
placeholder of the same shape in its place. git-credentials does the same
for git's store helper file, ~/.git-credentials.

github --from-gh transfers a rotating github.com device login or a static token.
Use --expiring to require rotation. The refresh token moves exclusively to prfect
and gh keeps a placeholder. For rotating logins, sign in again instead of restore. A GitHub token is lent
one repository at a time: prfect holds REST and git requests to that
repository. GraphQL (gh uses it for pull requests) isn't pinned, so the
token can still do there what you can. gh keeps a placeholder, so an
agent here can't take the token from your keychain: your own gh then goes
through prfect too, in a session with a broker.`,
		Example: `  prfect add github --from-gh
  prfect add cloudflare --from-wrangler
  prfect add openai --from-env OPENAI_API_KEY
  prfect add github --from-gh --allow read
  prfect add aws --profile work
  prfect add google --file ~/keys/deployer.json
  prfect add jwt --name "App Store Connect" --hosts api.appstoreconnect.apple.com --file AuthKey_ABC123.p8 \
      --alg ES256 --kid ABC123 --claim iss=<issuer id> --claim aud=appstoreconnect-v1 --ttl 20m
  prfect add oauth https://mcp.linear.app/mcp
  prfect add netrc
  prfect add custom --name "Linear" --hosts api.linear.app --env LINEAR_API_KEY --header "Authorization: {secret}"`,
		GroupID: "vault",
		Args: func(_ *cobra.Command, args []string) error {
			switch {
			case len(args) == 2 && strings.EqualFold(args[0], "oauth"):
				return nil
			case len(args) == 1 && strings.EqualFold(args[0], "oauth"):
				return errors.New("oauth: give the server's URL, e.g. prfect add oauth https://mcp.example.com/mcp")
			case len(args) == 1:
				return nil
			}
			return errors.New("give one kind of credential (only oauth takes a URL too)")
		},
	}
	server := serverFlag(c)
	name := c.Flags().String("name", "", "the name in your vault (default: the service's)")
	fromWrangler := c.Flags().Bool("from-wrangler", false, "cloudflare: transfer the default Wrangler OAuth login, clearing its local tokens after sealing")
	fromKeychain := c.Flags().String("from-keychain", "", "copy a macOS generic password by service name")
	account := c.Flags().String("keychain-account", "", "exact account for --from-keychain")
	c.MarkFlagsRequiredTogether("from-keychain", "keychain-account")
	requireApproval := c.Flags().Bool("require-approval", false, "require approval for each session borrowing a gh or Wrangler login")
	requireExpiring := c.Flags().Bool("expiring", false, "github --from-gh: require a rotating login, never import a static token")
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
	keyID := c.Flags().String("key-id", "", "aws: the access key ID (the secret access key then comes from the prompt or stdin)")
	keyFile := c.Flags().String("file", "", "google: a service account key (JSON); jwt: the private key (PEM), or HS256's secret; - reads it from stdin")
	fromGcloud := c.Flags().Bool("from-gcloud", false, "google: your gcloud application default credentials (gcloud auth application-default login)")
	project := c.Flags().String("project", "", "google: the default project commands get (default: the key's)")
	jwtAlg := c.Flags().String("alg", "", "jwt: RS256, ES256, ES384, EdDSA or HS256")
	jwtKid := c.Flags().String("kid", "", "jwt: the key ID for the token's header")
	jwtClaims := c.Flags().StringArray("claim", nil, "jwt: a claim, name=value (repeat; iat and exp are added)")
	jwtTTL := c.Flags().Duration("ttl", 5*time.Minute, "jwt: how long each token lasts (at most 1h)")
	clientID := c.Flags().String("client-id", "", "oauth: a client you registered for prfect yourself (when the server registers none)")
	clientSecret := c.Flags().Bool("client-secret", false, "oauth: prompt for that client's secret (a confidential client)")
	scope := c.Flags().String("scope", "", "oauth: the scopes to ask for (default: what the server says it supports)")
	noBrowser := c.Flags().Bool("no-browser", false, "oauth: print the sign-in link instead of opening your browser")
	c.MarkFlagsMutuallyExclusive("from-wrangler", "from-keychain", "from-gh", "from-git", "from-env", "from-gcloud")
	onlyHosts, keep := addNetrcFlags(c)
	c.Flags().Int64Var(&addReplaces, "replaces", 0, "the #id of a credential this one takes the place of (prfect relogin): sessions get the new one, and the old one stays in your vault, hidden")
	c.Flags().StringArrayVar(&addAllow, "allow", nil, `limit what it may be used for: "read", "GET /path/**", "MCP /mcp tool_a,tool_b" or "GRAPHQL /graphql" (repeat; default: any request to its hosts)`)
	c.Run = func(_ *cobra.Command, args []string) {
		kind := strings.ToLower(args[0])
		for _, a := range addAllow { // before anything is moved or signed in to
			if _, err := parseRule(a); err != nil {
				log.Fatalf("--allow: %v", err)
			}
		}
		if len(addAllow) > 0 && (kind == "google" || kind == "netrc" || kind == "git-credentials") {
			log.Fatalf("--allow doesn't go with %s", kind)
		}
		p, ok := credPresets[kind]
		if *requireApproval && !*fromGH && !*fromWrangler {
			log.Fatal("--require-approval requires --from-gh or --from-wrangler")
		}
		if *requireExpiring && (kind != "github" || !*fromGH || *keep) {
			log.Fatal("--expiring requires github --from-gh without --keep")
		}
		if *fromWrangler && (kind != "cloudflare" || *keep) {
			log.Fatal("--from-wrangler requires cloudflare and exclusive ownership of refresh (no --keep)")
		}
		if c.Flags().Changed("from-keychain") && (!ok || !keychainMatches(kind, *fromKeychain, *account)) {
			log.Fatal("expected a matching Keychain service and account for this preset")
		}
		switch {
		case kind == "aws":
			if *fromEnv != "" && !strings.HasPrefix(*fromEnv, "AWS_") {
				log.Fatalf("aws: --from-env reads AWS_ACCESS_KEY_ID and AWS_SECRET_ACCESS_KEY: give --from-env AWS_SECRET_ACCESS_KEY, not %s", *fromEnv)
			}
			addAWS(*server, *name, *profile, *keyID, *fromEnv != "")
			return
		case kind == "google":
			addGoogle(*server, *name, *keyFile, *fromGcloud, *project)
			return
		case kind == "oauth":
			addOAuth(*server, args[1], *name, *clientID, *clientSecret, *scope, *noBrowser)
			return
		case kind == "jwt":
			p := credPreset{Name: *name, Env: *env, Header: cmp.Or(*header, "Authorization: Bearer {secret}"), BaseURL: *baseURL, BaseURLEnv: *baseURLEnv}
			for _, h := range strings.Split(*hosts, ",") {
				if h = strings.TrimSpace(h); h != "" {
					p.Hosts = append(p.Hosts, h)
				}
			}
			addJWT(*server, p, *keyFile, *jwtAlg, *jwtKid, *jwtClaims, *jwtTTL)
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
			log.Fatalf("no preset %q: use one of %s, aws, google, jwt, oauth, custom, netrc or git-credentials", kind, strings.Join(names, ", "))
		}
		if (*fromGH || *logoutGH || *fromGit) && kind != "github" {
			log.Fatal("--from-gh and --from-git are for github")
		}
		if *logoutGH && !*fromGH {
			log.Fatal("--logout-gh goes with --from-gh")
		}

		var wrangler *wranglerLogin
		var gh *ghTransfer
		var secret, login string
		var err error
		switch {
		case *fromWrangler:
			home, _ := os.UserHomeDir()
			wrangler, err = readWrangler(home)
			if err == nil {
				secret = wrangler.refresh
			}
		case *fromKeychain != "":
			secret, err = keychainPassword(*fromKeychain, *account)
		case *fromGH:
			secret, gh, err = ghImportToken(*keep, *requireExpiring)
			if gh != nil {
				login = gh.login
			} else if err == nil {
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
		if *requireApproval {
			cred["require_approval"] = true
		}
		if gh != nil {
			cred["sign"], cred["oauth"] = signOAuth, ghOAuthSpec()
		}
		if kind == "cloudflare" {
			setCloudflareMode(cred, wrangler != nil)
		}
		// Where it was: replaced by a placeholder once it's sealed.
		var moves []movedSecret
		if !*keep && gh == nil {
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
		if wrangler != nil {
			if err := wrangler.detach(); err != nil {
				warnf("sealed, but could not clear Wrangler's login (%v). Avoid simultaneous refresh and check default.toml.", err)
			}
			notef("  Use Wrangler through prfect. After testing, consider removing any unused Cloudflare API token from Keychain.")
		} else if *fromKeychain != "" {
			notef("  Copied from Keychain. After testing, remove the original if no other tool needs it.")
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
		case gh != nil:
			if err := gh.detach(); err != nil {
				log.Fatalf("sealed as #%d, but could not finish the transfer: %v. Stop using both copies and check gh auth status --no-refresh before proceeding", id, err)
			}
			notef("  prfect now refreshes this login. Use gh in a prfect session. To sign in independently again, run gh auth login outside prfect.")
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
	if addReplaces > 0 {
		cred["replaces"] = addReplaces
	}
	setAllow(cred, addAllow)
	content, _ := json.Marshal(cred)
	defer clear(content)
	if _, err := parseCredential(0, SealMeta{Kind: credentialKind, Name: title}, content); err != nil {
		// The same checks the broker and the tab make. It has no number yet.
		return 0, errors.New(strings.TrimPrefix(err.Error(), "#0: "))
	}
	sl := newSealer(strings.TrimRight(server, "/"), "", "", "")
	id, _, err := sl.put(SealMeta{Name: title, Type: credentialType, Kind: credentialKind, Size: len(content), Source: "prfect add"},
		ItemLabel{Title: title, Kind: credentialKind}, content)
	return id, err
}

// addReplaces is --replaces: the credential a new one takes the place of.
// Your tab leaves the old one out of the list it shares (web/app.js
// pairCatalog), if both have the same name.
var addReplaces int64

// addAllow is --allow: the new credential's limits (limits.go).
var addAllow []string

// allowArgs passes limits on to a prfect add that replaces a credential.
func allowArgs(allow []string) []string {
	var args []string
	for _, a := range allow {
		args = append(args, "--allow", a)
	}
	return args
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
		case "GH_CONFIG_DIR":
			continue
		case "GH_TOKEN", "GITHUB_TOKEN", "GH_ENTERPRISE_TOKEN", "GITHUB_ENTERPRISE_TOKEN", "HTTPS_PROXY", "HTTP_PROXY", "ALL_PROXY", "SSL_CERT_FILE":
			continue
		}
		env = append(env, kv)
	}
	return append(env, "GH_CONFIG_DIR="+userGHConfigDir())
}

func ghSupportsNoRefresh() (bool, error) {
	cmd := exec.Command("gh", "auth", "token", "--help")
	cmd.Env = ghEnv()
	b, err := cmd.Output()
	return bytes.Contains(b, []byte("--no-refresh")), err
}

func ghToken(noRefresh bool) (string, error) {
	cmd := exec.Command("gh", "auth", "token", "--hostname", "github.com")
	if noRefresh {
		cmd.Args = append(cmd.Args, "--no-refresh")
	}
	cmd.Env = ghEnv()
	out, err := cmd.Output()
	defer clear(out)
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
func addAWS(server, name, profile, keyID string, fromEnv bool) {
	var id, secret, token string
	var err error
	switch {
	case keyID != "":
		id = keyID
		secret, err = readSecret("AWS secret access key: ")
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
		"hosts": []string{"*.amazonaws.com", "*.amazonaws.com.cn"}, "env": "AWS_SECRET_ACCESS_KEY"}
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
	switch {
	case profile != "":
		warnf("the key is still in ~/.aws/credentials: remove it there once prfect works for you.")
	case fromEnv && keyID == "":
		warnf("the key is still in your environment: remove it there once prfect works for you.")
	}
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

// addGoogle seals a Google credential (gce.go): a service account key, or
// gcloud's application default credentials. The file is left where it is.
func addGoogle(server, name, file string, fromGcloud bool, project string) {
	if (file == "") == !fromGcloud {
		log.Fatal("google: give --file <service account key.json> or --from-gcloud")
	}
	if fromGcloud {
		dir := os.Getenv("CLOUDSDK_CONFIG")
		if dir == "" {
			home, _ := os.UserHomeDir()
			dir = filepath.Join(home, ".config", "gcloud")
		}
		file = filepath.Join(dir, "application_default_credentials.json")
	}
	b, err := readKeyFile(file)
	if err != nil {
		if fromGcloud {
			log.Fatalf("%v (run gcloud auth application-default login first)", err)
		}
		log.Fatal(err)
	}
	defer clear(b)
	var compact bytes.Buffer
	if err := json.Compact(&compact, b); err != nil {
		log.Fatalf("%s isn't JSON: %v", file, err)
	}
	defer func() { clear(compact.Bytes()) }()
	var k googleKey
	json.Unmarshal(compact.Bytes(), &k)
	cred := map[string]any{"v": 1, "sign": signGoogle, "secret": compact.String(), "hosts": []string{"oauth2.googleapis.com"}}
	if project != "" {
		cred["google_project"] = project
	}
	title := name
	if title == "" {
		title = "Google"
		if who := cmp.Or(k.ClientEmail, k.QuotaProjectID); who != "" {
			title = "Google (" + who + ")"
		}
	}
	n, err := sealCredential(server, title, cred)
	if err != nil {
		log.Fatal(err)
	}
	okf("sealed %s as #%d: prfect makes Google access tokens with it", boldStyle.Render(title), n)
	notef("%s", dimStyle.Render("  Commands get GCE_METADATA_HOST: Google's libraries and gcloud ask prfect for tokens, with no key file and no certificate."))
	if file != "-" && os.Getenv("PRFECT_QUIET_FILE_WARNING") == "" {
		warnf("%s still holds the key: remove it once prfect works for you.", file)
	}
	refreshDaemonCatalog()
}

// addJWT seals a key that tokens are minted from (jwt.go).
func addJWT(server string, p credPreset, file, alg, kid string, claims []string, ttl time.Duration) {
	if p.Name == "" || len(p.Hosts) == 0 || file == "" || alg == "" {
		log.Fatal("jwt: give --name, --hosts, --file and --alg")
	}
	b, err := readKeyFile(file)
	if err != nil {
		log.Fatal(err)
	}
	defer clear(b)
	cl, err := jwtClaimsFlag(claims)
	if err != nil {
		log.Fatal(err)
	}
	cred := map[string]any{"v": 1, "sign": signJWT, "secret": strings.TrimSpace(string(b)), "hosts": p.Hosts, "header": p.Header,
		"jwt": map[string]any{"alg": alg, "kid": kid, "claims": cl, "ttl": int(ttl.Seconds())}}
	if p.Env != "" {
		cred["env"] = p.Env
	}
	if p.BaseURL != "" {
		cred["base_url"], cred["base_url_env"] = p.BaseURL, p.BaseURLEnv
	}
	n, err := sealCredential(server, p.Name, cred)
	if err != nil {
		log.Fatal(err)
	}
	okf("sealed %s as #%d: prfect mints a %s token for each request to %s", boldStyle.Render(p.Name), n, alg, strings.Join(p.Hosts, ", "))
	if file != "-" {
		warnf("%s still holds the key: remove it once prfect works for you.", file)
	}
	refreshDaemonCatalog()
}

// readKeyFile reads a key file, or stdin for "-" (the app pipes a pasted
// key, so it's never in an argument or a file of its own).
func readKeyFile(path string) ([]byte, error) {
	if path == "-" {
		b, err := io.ReadAll(io.LimitReader(os.Stdin, 1<<20))
		if err == nil && len(bytes.TrimSpace(b)) == 0 {
			err = errors.New("nothing on stdin")
		}
		return b, err
	}
	return os.ReadFile(path)
}

// Wrangler honors the base URL. Plain tokens also support clients such
// as curl that only use HTTPS_PROXY.
func setCloudflareMode(cred map[string]any, wrangler bool) {
	if wrangler {
		cred["sign"], cred["oauth"] = signOAuth, wranglerSpec()
	} else {
		cred["intercept"] = true
	}
}
