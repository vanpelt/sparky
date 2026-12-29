package main

import (
	"bytes"
	"errors"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"reflect"
	"runtime"
	"slices"
	"strings"

	"github.com/pelletier/go-toml/v2"
)

// Wrangler's production public client. Never take a token endpoint from
// the environment of the command borrowing the login.
const wranglerClient = "54d11594-84e4-41aa-b438-e81b8fa78ee7"

func wranglerSpec() *oauthSpec {
	return &oauthSpec{Issuer: "https://dash.cloudflare.com", TokenEndpoint: "https://dash.cloudflare.com/oauth2/token", ClientID: wranglerClient, AuthMethod: "none"}
}

type wranglerLogin struct {
	path, refresh       string
	original, remaining []byte
}

func readWrangler(home string) (*wranglerLogin, error) {
	if home == "" {
		return nil, errors.New("no home directory")
	}
	dir := filepath.Join(home, ".wrangler")
	if info, err := os.Stat(dir); err != nil || !info.IsDir() {
		base := os.Getenv("XDG_CONFIG_HOME")
		if base == "" {
			base = filepath.Join(home, ".config")
			if runtime.GOOS == "darwin" {
				base = filepath.Join(home, "Library", "Preferences")
			}
		}
		dir = filepath.Join(base, ".wrangler")
	}
	return readWranglerFile(filepath.Join(dir, "config", "default.toml"))
}

func readWranglerFile(path string) (*wranglerLogin, error) {
	info, err := os.Lstat(path)
	if err != nil {
		return nil, err
	}
	if !info.Mode().IsRegular() || info.Size() > 1<<20 {
		return nil, errors.New("expected a regular Wrangler credentials file")
	}
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var fields map[string]any
	// Parser diagnostics can contain entire lines of credentials.
	if toml.Unmarshal(b, &fields) != nil {
		return nil, errors.New("invalid Wrangler config")
	}
	token, _ := fields["oauth_token"].(string)
	rt, _ := fields["refresh_token"].(string)
	if strings.TrimSpace(token) == "" || strings.TrimSpace(rt) == "" || isStandIn(rt) || isStandIn(token) {
		return nil, errors.New("no refreshable Wrangler OAuth login in default.toml")
	}
	for _, key := range []string{"oauth_token", "refresh_token", "expiration_time", "scopes"} {
		delete(fields, key)
	}
	remaining, err := toml.Marshal(fields)
	if err != nil {
		return nil, errors.New("cannot preserve other Wrangler settings")
	}
	return &wranglerLogin{path, rt, b, remaining}, nil
}

// Only after sealing. Two independent refreshers can invalidate each
// other's rotating refresh tokens. Never revoke via wrangler logout.
func (w *wranglerLogin) detach() error {
	current, err := os.ReadFile(w.path)
	if err != nil {
		return err
	}
	if !bytes.Equal(current, w.original) {
		return errors.New("Wrangler config changed during import")
	}
	if len(w.remaining) == 0 {
		return os.Remove(w.path)
	}
	return writeFileAtomic(w.path, w.remaining, 0600)
}

// Wrangler prefers an inherited global API key and email over the token.
// Clear both key aliases only in the environment receiving our placeholder.
func tokenEnv(name, value string) []string {
	env := []string{name + "=" + value}
	if name == "CLOUDFLARE_API_TOKEN" {
		env = append(env, "CLOUDFLARE_API_KEY=", "CF_API_KEY=")
	}
	return env
}

func isWranglerTokenProbe(c *credential, r *http.Request) bool {
	return c.OAuth != nil && c.OAuth.ClientID == wranglerClient && r != nil &&
		r.Method == "GET" && r.URL.Host == "api.cloudflare.com" && r.URL.Path == "/client/v4/user/tokens/verify"
}

// Older tabs omit OAuth metadata and only hide a direct predecessor.
// Two rotations of the same lease could both replace the original. For
// identical personal Wrangler entries from those tabs, lend the newest
// version. Never delete a box or fold team entries or modern catalogs.
func legacyWranglerCatalog(entries []*known) []*known {
	p := credPresets["cloudflare"]
	newest := map[string]*known{}
	for _, k := range entries {
		if k.Sign != signOAuth || k.OAuth != nil || k.From != "" || k.Env != p.Env || k.BaseURL != p.BaseURL || k.BaseURLEnv != p.BaseURLEnv || k.Header != p.Header || !slices.Equal(k.Hosts, p.Hosts) || k.Intercept != nil {
			continue
		}
		if old := newest[k.Name]; old == nil || old.ID < k.ID {
			newest[k.Name] = k
		}
	}
	return slices.DeleteFunc(entries, func(k *known) bool {
		latest := newest[k.Name]
		if latest == nil || latest.ID <= k.ID {
			return false
		}
		candidate := k.catalogEntry
		candidate.ID = latest.ID
		return reflect.DeepEqual(candidate, latest.catalogEntry)
	})
}

func wranglerReloginCommand(e catalogEntry) string {
	cmd := fmt.Sprintf("prfect add cloudflare --from-wrangler --name %s --replaces %d", shellWord(e.Name), e.ID)
	if e.RequireApproval {
		cmd += " --require-approval"
	}
	for _, a := range e.Allow {
		cmd += " --allow " + shellWord(a)
	}
	return cmd
}
