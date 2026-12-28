package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"

	"github.com/zalando/go-keyring"
	"go.yaml.in/yaml/v3"
)

// gh's public device-flow client ID. Device grants refresh without a client
// secret (github.com/cli/oauth RefreshOptions). Never accept an endpoint
// from a repo, environment variable, or login file.
const ghDeviceClient = "178c6fc778ccc68e1d6a"
const ghRefreshService = "gh:_refreshable:github.com"

func ghOAuthSpec() *oauthSpec {
	return &oauthSpec{Issuer: "https://github.com", TokenEndpoint: "https://github.com/login/oauth/access_token", ClientID: ghDeviceClient, AuthMethod: "none"}
}

type ghAccount struct {
	Active, Refreshable                                              bool
	State, Login, TokenSource, TokenExpiresAt, RefreshTokenExpiresAt string
}

func activeGHAccount(status []byte) (ghAccount, error) {
	var report struct{ Hosts map[string][]ghAccount }
	if json.Unmarshal(status, &report) == nil {
		for _, account := range report.Hosts["github.com"] {
			if account.Active && account.Login != "" {
				if account.State != "success" {
					return ghAccount{}, errors.New("check gh auth status outside prfect and sign in again before transferring this login")
				}
				if !account.Refreshable && (account.TokenExpiresAt != "" || account.RefreshTokenExpiresAt != "") {
					return ghAccount{}, errors.New("gh reports an expiry without a refreshable login")
				}
				return account, nil
			}
		}
	}
	return ghAccount{}, errors.New("could not verify the active github.com login with gh auth status")
}

// gh auth token alone would import only the expiring access token.
func ghImportToken(keep, requireRotation bool) (string, *ghTransfer, error) {
	modern, err := ghSupportsNoRefresh()
	if err != nil {
		return "", nil, errors.New("could not check gh auth token support")
	}
	var account ghAccount
	if modern {
		cmd := exec.Command("gh", "auth", "status", "--hostname", "github.com", "--no-refresh", "--json", "hosts")
		cmd.Env = ghEnv()
		status, err := cmd.Output()
		if err != nil {
			return "", nil, errors.New("could not check gh login expiry")
		}
		account, err = activeGHAccount(status)
		if err != nil {
			return "", nil, err
		}
	}
	if requireRotation && !account.Refreshable {
		return "", nil, errors.New("gh did not receive a rotating login. Run gh auth login --hostname github.com --web --expiring and check gh auth status")
	}
	if account.Refreshable && keep {
		return "", nil, errors.New("a rotating gh login must have one refresher. Omit --keep to transfer refresh to prfect")
	}
	token, err := ghToken(modern)
	if err != nil || !account.Refreshable {
		return token, nil, err
	}
	lock, err := lockGH()
	if err != nil {
		return "", nil, err
	}
	transfer, err := prepareGHTransfer(account, token)
	if err != nil {
		lock.Close()
		return "", nil, err
	}
	transfer.lock = lock
	return transfer.refresh, transfer, nil
}

type ghTransfer struct {
	lock                 *os.File
	path, login, refresh string
	original, updated    []byte
	keyringRecord        string
}

// Serialize with gh's own read-modify-write lock. Snapshot both stores
// before upload and compare again under the lock before removing anything.
func lockGH() (*os.File, error) {
	base := os.Getenv("XDG_STATE_HOME")
	if base == "" {
		home, err := os.UserHomeDir()
		if err != nil {
			return nil, err
		}
		base = filepath.Join(home, ".local", "state")
	}
	dir := filepath.Join(base, "gh")
	if err := os.MkdirAll(dir, 0700); err != nil {
		return nil, err
	}
	f, err := os.OpenFile(filepath.Join(dir, "refresh.lock"), os.O_CREATE|os.O_RDWR, 0600)
	if err != nil {
		return nil, err
	}
	if err = syscall.Flock(int(f.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); err != nil {
		f.Close()
		return nil, errors.New("gh is updating its credentials. Try again when it finishes")
	}
	return f, nil
}

// Inspect only metadata for suggestions, including on machines with several users.
func ghFileLogin(b []byte) (string, bool) {
	var cfg struct {
		GitHub struct {
			User  string               `yaml:"user"`
			Users map[string]yaml.Node `yaml:"users"`
		} `yaml:"github.com"`
	}
	if yaml.Unmarshal(b, &cfg) != nil {
		return "", false
	}
	login := cfg.GitHub.User
	node := cfg.GitHub.Users[login]
	var record struct {
		Pair yaml.Node `yaml:"refreshable_oauth_token"`
	}
	return login, node.Decode(&record) == nil && record.Pair.Kind == yaml.MappingNode
}

func prepareGHTransfer(a ghAccount, access string) (*ghTransfer, error) {
	path := filepath.Join(userGHConfigDir(), "hosts.yml")
	info, err := os.Lstat(path)
	if err != nil || !info.Mode().IsRegular() || info.Size() > 4<<20 {
		return nil, errors.New("expected a regular gh hosts.yml file")
	}
	original, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var raw string
	switch a.TokenSource {
	case "keyring":
		raw, err = keyring.Get(ghRefreshService, a.Login)
		if err != nil || raw == "" {
			return nil, errors.New("could not read the selected gh refresh credential from the keyring")
		}
	case path:
	default:
		return nil, errors.New("unsupported gh credential store")
	}
	return planGHTransfer(path, original, a.Login, access, raw)
}

func planGHTransfer(path string, original []byte, login, access, raw string) (*ghTransfer, error) {
	var config map[string]any
	if yaml.Unmarshal(original, &config) != nil {
		return nil, errors.New("invalid gh hosts.yml")
	}
	host, _ := config["github.com"].(map[string]any)
	users, _ := host["users"].(map[string]any)
	user, _ := users[login].(map[string]any)
	if login == "" || host["user"] != login || host["oauth_token"] != nil || user["oauth_token"] != nil {
		return nil, errors.New("gh active login changed or has conflicting token records")
	}
	if user == nil {
		if value, ok := users[login]; !ok || (value != nil && value != "") {
			return nil, errors.New("missing gh account in hosts.yml")
		}
		user = map[string]any{}
		users[login] = user
	}
	var pair struct {
		Access  string `json:"access_token"`
		Refresh string `json:"refresh_token"`
	}
	if raw != "" {
		if user["refreshable_oauth_token"] != nil || json.Unmarshal([]byte(raw), &pair) != nil {
			return nil, errors.New("unexpected gh refresh credential in keyring")
		}
	} else {
		record, _ := user["refreshable_oauth_token"].(map[string]any)
		pair.Access, _ = record["access_token"].(string)
		pair.Refresh, _ = record["refresh_token"].(string)
		delete(user, "refreshable_oauth_token")
	}
	if access == "" || pair.Access != access || isStandIn(access) || strings.TrimSpace(pair.Refresh) == "" || isStandIn(pair.Refresh) || pair.Refresh == access {
		return nil, errors.New("gh login changed or has no valid token pair")
	}
	standin := standInFor(access)
	host["oauth_token"], user["oauth_token"] = standin, standin
	updated, err := yaml.Marshal(config)
	if err != nil || bytes.Contains(updated, []byte(pair.Refresh)) || bytes.Contains(updated, []byte(access)) {
		return nil, errors.New("cannot safely replace only the active gh login")
	}
	return &ghTransfer{path: path, login: login, refresh: pair.Refresh, original: original, updated: updated, keyringRecord: raw}, nil
}

// Called only after the vault accepts the new item. gh auth logout
// would revoke the very grant we just transferred.
func (g *ghTransfer) detach() error {
	defer g.lock.Close()
	b, err := os.ReadFile(g.path)
	if err != nil || !bytes.Equal(b, g.original) {
		return errors.New("gh config changed during upload")
	}
	if g.keyringRecord != "" {
		current, err := keyring.Get(ghRefreshService, g.login)
		if err != nil || current != g.keyringRecord {
			return errors.New("gh keyring changed during upload")
		}
	}
	tmp, err := os.CreateTemp(filepath.Dir(g.path), ".prfect-gh-*")
	if err != nil {
		return err
	}
	defer os.Remove(tmp.Name())
	_, err = tmp.Write(g.updated)
	closeErr := tmp.Close()
	if err != nil || closeErr != nil {
		return errors.New("could not stage gh placeholders")
	}
	if err = os.Rename(tmp.Name(), g.path); err != nil {
		return err
	}
	if g.keyringRecord != "" {
		_ = keyring.Delete(ghRefreshService, g.login)
		if _, err = keyring.Get(ghRefreshService, g.login); !errors.Is(err, keyring.ErrNotFound) {
			return fmt.Errorf("could not remove gh refresh credential for %s from the keyring", g.login)
		}
	}
	return nil
}
