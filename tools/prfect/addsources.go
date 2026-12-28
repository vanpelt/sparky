package main

// prfect add-sources --json: what the app's New Credential sheet needs to
// offer what's already on this Mac, never a secret. Your gh login's name,
// the profiles in ~/.aws/credentials (key IDs shortened), gcloud's
// application default credentials (whose, which project), and, with --key,
// what a private key file can sign. The presets come from here too, so the
// app shows the hosts and variables prfect add will really use.

import (
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/rsa"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"

	"github.com/spf13/cobra"
)

type addSources struct {
	Wrangler bool         `json:"wrangler"`
	Presets  []presetInfo `json:"presets"`
	GitHub   githubSource `json:"github"`
	AWS      awsSource    `json:"aws"`
	Google   googleSource `json:"google"`
	Key      *keyInfo     `json:"key,omitempty"`
}

type presetInfo struct {
	ID         string   `json:"id"`
	Name       string   `json:"name"`
	Hosts      []string `json:"hosts"`
	Env        string   `json:"env,omitempty"`
	Header     string   `json:"header,omitempty"`
	BaseURL    string   `json:"base_url,omitempty"`
	BaseURLEnv string   `json:"base_url_env,omitempty"`
	Hint       string   `json:"hint,omitempty"`
	Prefixes   []string `json:"prefixes,omitempty"` // what its keys start with
}

type githubSource struct {
	GHLogin  string `json:"gh_login,omitempty"` // whose login gh has for github.com
	Rotating bool   `json:"rotating,omitempty"`
	Moved    bool   `json:"moved,omitempty"` // gh's token is already prfect's placeholder
}

type awsSource struct {
	File     string       `json:"file,omitempty"`
	Profiles []awsProfile `json:"profiles,omitempty"`
	SSO      []string     `json:"sso,omitempty"` // profiles with no long-lived key (IAM Identity Center, roles)
}

type awsProfile struct {
	Name    string `json:"name"`
	KeyID   string `json:"key_id"` // AKIA…WXYZ
	Session bool   `json:"session,omitempty"`
}

type googleSource struct {
	ADC     *googleADC `json:"adc,omitempty"`
	Account string     `json:"account,omitempty"` // gcloud's active account
	Project string     `json:"project,omitempty"` // and project
}

type googleADC struct {
	File    string `json:"file"`
	Type    string `json:"type"`              // authorized_user | service_account | …
	Email   string `json:"email,omitempty"`   // a service account's
	Project string `json:"project,omitempty"` // the key's own, or its quota project
	Lends   bool   `json:"lends"`             // prfect can lend this type
}

type keyInfo struct {
	Algs  []string `json:"algs,omitempty"` // what it can sign, best first
	Type  string   `json:"type,omitempty"`
	Error string   `json:"error,omitempty"`
}

func addSourcesCommand() *cobra.Command {
	c := &cobra.Command{
		Use:    "add-sources",
		Short:  "What prfect add can take from this Mac, as JSON (for the app)",
		Hidden: true,
		Args:   cobra.NoArgs,
	}
	key := c.Flags().String("key", "", "also say what this private key file can sign")
	c.Flags().Bool("json", true, "JSON (the only output)")
	c.Run = func(*cobra.Command, []string) {
		s := findAddSources()
		if *key != "" {
			s.Key = inspectKeyFile(*key)
		}
		json.NewEncoder(os.Stdout).Encode(s)
	}
	return c
}

func findAddSources() addSources {
	var s addSources
	ids := make([]string, 0, len(credPresets))
	for id := range credPresets {
		ids = append(ids, id)
	}
	slices.Sort(ids)
	for _, id := range ids {
		p := credPresets[id]
		info := presetInfo{ID: id, Name: p.Name, Hosts: p.Hosts, Env: p.Env, Header: p.Header, BaseURL: p.BaseURL, BaseURLEnv: p.BaseURLEnv, Hint: p.Hint}
		for _, sp := range secretPrefixes {
			if sp.preset == id {
				info.Prefixes = append(info.Prefixes, sp.prefix)
			}
		}
		s.Presets = append(s.Presets, info)
	}
	home, _ := os.UserHomeDir()
	_, err := readWrangler(home)
	s.Wrangler = err == nil
	s.GitHub = findGitHubSource()
	s.AWS = findAWSSource()
	s.Google = findGoogleSource()
	return s
}

// findGitHubSource asks gh whose login it has, without the network.
func findGitHubSource() githubSource {
	var g githubSource
	if _, err := exec.LookPath("gh"); err != nil {
		return g
	}
	cmd := exec.Command("gh", "config", "get", "user", "--host", "github.com")
	cmd.Env = ghEnv()
	out, _ := cmd.Output()
	g.GHLogin = strings.TrimSpace(string(out))
	if g.GHLogin != "" {
		b, _ := os.ReadFile(filepath.Join(userGHConfigDir(), "hosts.yml"))
		_, g.Rotating = ghFileLogin(b)
		if !g.Rotating {
			g.Rotating = exec.Command("/usr/bin/security", "find-generic-password", "-s", ghRefreshService, "-a", g.GHLogin).Run() == nil
		}
		modern, err := ghSupportsNoRefresh()
		if err != nil {
			return g
		}
		if tok, err := ghToken(modern); err == nil {
			g.Moved = isStandIn(tok)
			tok = ""
		}
	}
	return g
}

func awsCredentialsFile() string {
	if p := os.Getenv("AWS_SHARED_CREDENTIALS_FILE"); p != "" {
		return p
	}
	home, _ := os.UserHomeDir()
	return filepath.Join(home, ".aws", "credentials")
}

func findAWSSource() awsSource {
	cfg := os.Getenv("AWS_CONFIG_FILE")
	if cfg == "" {
		home, _ := os.UserHomeDir()
		cfg = filepath.Join(home, ".aws", "config")
	}
	path := awsCredentialsFile()
	return findAWSSourceIn(path, tildePath(path), cfg)
}

// findAWSSourceIn reads the profiles in the credentials file at path (shown
// as display) and, from the config file, those that sign in instead.
func findAWSSourceIn(path, display, cfg string) awsSource {
	var a awsSource
	if b, err := os.ReadFile(path); err == nil {
		a.File = display
		var cur *awsProfile
		flush := func() {
			if cur != nil && cur.KeyID != "" {
				a.Profiles = append(a.Profiles, *cur)
			}
		}
		for _, line := range strings.Split(string(b), "\n") {
			line = strings.TrimSpace(line)
			if strings.HasPrefix(line, "[") && strings.HasSuffix(line, "]") {
				flush()
				cur = &awsProfile{Name: strings.TrimSpace(line[1 : len(line)-1])}
				continue
			}
			k, v, ok := strings.Cut(line, "=")
			if cur == nil || !ok {
				continue
			}
			switch strings.ToLower(strings.TrimSpace(k)) {
			case "aws_access_key_id":
				cur.KeyID = shortKeyID(strings.TrimSpace(v))
			case "aws_session_token":
				cur.Session = true
			}
		}
		flush()
		clear(b)
	}
	// ~/.aws/config: profiles that sign in (SSO, a role) have no key to seal.
	if b, err := os.ReadFile(cfg); err == nil {
		cur := ""
		for _, line := range strings.Split(string(b), "\n") {
			line = strings.TrimSpace(line)
			if strings.HasPrefix(line, "[") && strings.HasSuffix(line, "]") {
				cur = strings.TrimPrefix(strings.TrimSpace(line[1:len(line)-1]), "profile ")
				continue
			}
			k, _, _ := strings.Cut(line, "=")
			k = strings.ToLower(strings.TrimSpace(k))
			if cur != "" && (k == "sso_session" || k == "sso_start_url" || k == "role_arn" || k == "credential_process") && !slices.Contains(a.SSO, cur) {
				a.SSO = append(a.SSO, cur)
			}
		}
	}
	return a
}

// shortKeyID shows an access key ID's prefix and last four: enough to tell
// keys apart.
func shortKeyID(id string) string {
	if len(id) <= 8 {
		return id
	}
	return id[:4] + "…" + id[len(id)-4:]
}

func gcloudDir() string {
	if d := os.Getenv("CLOUDSDK_CONFIG"); d != "" {
		return d
	}
	home, _ := os.UserHomeDir()
	return filepath.Join(home, ".config", "gcloud")
}

func findGoogleSource() googleSource { return findGoogleSourceIn(gcloudDir(), tildePath(gcloudDir())) }

// findGoogleSourceIn reads gcloud's folder dir (shown as display).
func findGoogleSourceIn(dir, display string) googleSource {
	var g googleSource
	path := filepath.Join(dir, "application_default_credentials.json")
	if b, err := os.ReadFile(path); err == nil {
		var k struct {
			Type           string `json:"type"`
			ClientEmail    string `json:"client_email"`
			ProjectID      string `json:"project_id"`
			QuotaProjectID string `json:"quota_project_id"`
		}
		json.Unmarshal(b, &k)
		clear(b)
		g.ADC = &googleADC{File: display + "/application_default_credentials.json", Type: k.Type, Email: k.ClientEmail, Project: firstNonEmpty(k.ProjectID, k.QuotaProjectID),
			Lends: k.Type == "authorized_user" || k.Type == "service_account"}
	}
	// gcloud's active configuration: its account and project.
	name := "default"
	if b, err := os.ReadFile(filepath.Join(dir, "active_config")); err == nil {
		name = firstNonEmpty(strings.TrimSpace(string(b)), name)
	}
	if b, err := os.ReadFile(filepath.Join(dir, "configurations", "config_"+name)); err == nil {
		for _, line := range strings.Split(string(b), "\n") {
			k, v, ok := strings.Cut(line, "=")
			if !ok {
				continue
			}
			switch strings.TrimSpace(k) {
			case "account":
				g.Account = strings.TrimSpace(v)
			case "project":
				g.Project = strings.TrimSpace(v)
			}
		}
	}
	return g
}

func firstNonEmpty(vs ...string) string {
	for _, v := range vs {
		if v != "" {
			return v
		}
	}
	return ""
}

// inspectKeyFile says what a private key can sign, from its PEM.
func inspectKeyFile(path string) *keyInfo {
	b, err := os.ReadFile(path)
	if err != nil {
		return &keyInfo{Error: err.Error()}
	}
	defer clear(b)
	return inspectKey(b)
}

func inspectKey(b []byte) *keyInfo {
	key, err := parsePrivateKeyPEM(b)
	if err != nil {
		if strings.Contains(err.Error(), "unknown elliptic curve") {
			// Explicit curve parameters (some openssl builds write them).
			return &keyInfo{Error: "the key spells out its curve instead of naming it: convert it with openssl pkey -in key.pem -out named.pem"}
		}
		return &keyInfo{Error: "the key doesn't parse: " + strings.TrimPrefix(err.Error(), "x509: ")}
	}
	switch k := key.(type) {
	case *rsa.PrivateKey:
		return &keyInfo{Algs: []string{"RS256"}, Type: fmt.Sprintf("RSA %d", k.N.BitLen())}
	case *ecdsa.PrivateKey:
		switch k.Curve.Params().BitSize {
		case 256:
			return &keyInfo{Algs: []string{"ES256"}, Type: "EC P-256"}
		case 384:
			return &keyInfo{Algs: []string{"ES384"}, Type: "EC P-384"}
		}
		return &keyInfo{Type: "EC " + k.Curve.Params().Name, Error: "prfect signs with P-256 (ES256) or P-384 (ES384) keys"}
	case ed25519.PrivateKey:
		return &keyInfo{Algs: []string{"EdDSA"}, Type: "Ed25519"}
	}
	return &keyInfo{Error: fmt.Sprintf("a %T can't sign JWTs here", key)}
}

// parsePrivateKeyPEM reads a PEM private key the way jwt.go does.
func parsePrivateKeyPEM(b []byte) (any, error) {
	block, _ := pem.Decode(b)
	if block == nil {
		return nil, errors.New("not a PEM private key (-----BEGIN … PRIVATE KEY-----)")
	}
	if strings.Contains(block.Type, "ENCRYPTED") {
		return nil, errors.New("the key is encrypted: decrypt it first (openssl pkey -in key.pem -out plain.pem)")
	}
	switch block.Type {
	case "RSA PRIVATE KEY":
		return x509.ParsePKCS1PrivateKey(block.Bytes)
	case "EC PRIVATE KEY":
		return x509.ParseECPrivateKey(block.Bytes)
	}
	return x509.ParsePKCS8PrivateKey(block.Bytes)
}
