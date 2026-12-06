package main

// Moving a secret into prfect leaves a stand-in where it was, never a hole:
// a value of the same shape (standInFor: the well-known prefix, the marker,
// x's to the length), so tools that check a token's form still find one,
// and in a session the proxy puts the real one in their requests.
//
// Every move is written down twice, so a later `prfect restore` can put a
// secret back where it came from:
//   - in moved.json, next to this machine's config: what was moved from
//     where, the stand-in left there, and the vault item that has it. No
//     secret is in it.
//   - in the sealed credential itself ("from"), so the vault also knows,
//     even from another machine.

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"time"
)

// movedSecret is one place a secret was taken from.
type movedSecret struct {
	Credential int64     `json:"credential"`         // the vault item that holds it now
	Name       string    `json:"name"`               // its name there
	Kind       string    `json:"kind"`               // netrc, git-credentials, shell, gh-hosts, gh-keychain
	Path       string    `json:"path,omitempty"`     // the file, ~/… (none for the keychain)
	Key        string    `json:"key,omitempty"`      // what it was in that place: a host, a variable, a gh user
	Service    string    `json:"service,omitempty"`  // gh-keychain: the keychain item's service
	Encoding   string    `json:"encoding,omitempty"` // how the vault's secret becomes the original: "" as is; "basic": base64 of login:password, the password went back
	StandIn    string    `json:"stand_in"`           // what's there now
	Count      int       `json:"count,omitempty"`    // how many copies were replaced in that file
	Machine    string    `json:"machine"`
	At         time.Time `json:"at"`
}

// origin is what the sealed credential keeps of it ("from").
func (m movedSecret) origin() map[string]any {
	o := map[string]any{"kind": m.Kind, "machine": m.Machine, "at": m.At.UTC().Format(time.RFC3339)}
	for k, v := range map[string]string{"path": m.Path, "key": m.Key, "service": m.Service, "encoding": m.Encoding} {
		if v != "" {
			o[k] = v
		}
	}
	return o
}

var movedMu sync.Mutex

func movedPath() string { return filepath.Join(configDir(), "moved.json") }

// recordMoves adds to moved.json.
func recordMoves(ms ...movedSecret) error {
	if len(ms) == 0 {
		return nil
	}
	movedMu.Lock()
	defer movedMu.Unlock()
	all, _ := loadMoved()
	all = append(all, ms...)
	b, _ := json.MarshalIndent(all, "", "  ")
	if err := os.MkdirAll(configDir(), 0o700); err != nil {
		return err
	}
	return writeFileAtomic(movedPath(), append(b, '\n'), 0o600)
}

func loadMoved() ([]movedSecret, error) {
	b, err := os.ReadFile(movedPath())
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	var all []movedSecret
	return all, json.Unmarshal(b, &all)
}

func newMove(kind, path, key string) movedSecret {
	host, _ := os.Hostname()
	return movedSecret{Kind: kind, Path: tildePath(path), Key: key, Machine: host, At: time.Now()}
}

func tildePath(p string) string {
	if home, err := os.UserHomeDir(); err == nil && strings.HasPrefix(p, home+"/") {
		return "~/" + strings.TrimPrefix(p, home+"/")
	}
	return p
}

// writeFileAtomic replaces path with b, keeping its permissions if it
// exists (mode otherwise).
func writeFileAtomic(path string, b []byte, mode os.FileMode) error {
	if info, err := os.Stat(path); err == nil {
		mode = info.Mode().Perm()
	}
	tmp := path + ".prfect-tmp"
	if err := os.WriteFile(tmp, b, mode); err != nil {
		return err
	}
	if err := os.Rename(tmp, path); err != nil {
		os.Remove(tmp)
		return err
	}
	return nil
}

// standInFile replaces every copy of secret in path with its stand-in. It
// returns how many there were (0, and the file untouched, if none).
func standInFile(path, secret string) (int, error) {
	if len(secret) < 8 {
		return 0, nil // too short to find safely
	}
	b, err := os.ReadFile(path)
	if err != nil {
		return 0, err
	}
	defer clear(b)
	n := bytes.Count(b, []byte(secret))
	if n == 0 {
		return 0, nil
	}
	out := bytes.ReplaceAll(b, []byte(secret), []byte(standInFor(secret)))
	defer clear(out)
	return n, writeFileAtomic(path, out, 0o600)
}

// shellFiles are the startup files the audit reads, and --from-env moves
// out of.
var shellFiles = []string{".zshrc", ".zshenv", ".zprofile", ".bashrc", ".bash_profile", ".profile", ".config/fish/config.fish", ".envrc"}

// findShell says which shell startup files have the variable's secret
// written in them.
func findShell(name, secret string) []movedSecret {
	if len(secret) < 8 {
		return nil
	}
	home, _ := os.UserHomeDir()
	var out []movedSecret
	for _, rc := range shellFiles {
		path := filepath.Join(home, rc)
		b, err := os.ReadFile(path)
		if err != nil {
			continue
		}
		if n := bytes.Count(b, []byte(secret)); n > 0 {
			m := newMove("shell", path, name)
			m.StandIn, m.Count = standInFor(secret), n
			out = append(out, m)
		}
		clear(b)
	}
	return out
}

// ghKeychainService is where gh keeps its login (go-keyring, through
// /usr/bin/security, as "go-keyring-base64:" + base64 or as is).
const ghKeychainService = "gh:github.com"

const goKeyringPrefix = "go-keyring-base64:"

func ghConfigDir() string {
	if dir := os.Getenv("GH_CONFIG_DIR"); dir != "" {
		return dir
	}
	home, _ := os.UserHomeDir()
	return filepath.Join(home, ".config", "gh")
}

// ghKeychainToken reads gh's keychain item for login: the token, and how
// gh encoded it.
func ghKeychainToken(login string) (tok string, encoded bool, err error) {
	raw, err := exec.Command("/usr/bin/security", "find-generic-password", "-s", ghKeychainService, "-a", login, "-w").Output()
	if err != nil {
		return "", false, err
	}
	defer clear(raw)
	v := strings.TrimRight(string(raw), "\n")
	if !strings.HasPrefix(v, goKeyringPrefix) {
		return v, false, nil
	}
	b, err := base64.StdEncoding.DecodeString(strings.TrimPrefix(v, goKeyringPrefix))
	if err != nil {
		return "", false, errors.New("gh's keychain item isn't in a form prfect knows")
	}
	defer clear(b)
	return string(b), true, nil
}

// findGH says where gh keeps token: its hosts.yml (with the keychain off),
// its keychain item, or both.
func findGH(token, login string) []movedSecret {
	var out []movedSecret
	hosts := filepath.Join(ghConfigDir(), "hosts.yml")
	if b, err := os.ReadFile(hosts); err == nil {
		if n := bytes.Count(b, []byte(token)); n > 0 {
			m := newMove("gh-hosts", hosts, login)
			m.StandIn, m.Count = standInFor(token), n
			out = append(out, m)
		}
		clear(b)
	}
	if login != "" {
		if tok, _, err := ghKeychainToken(login); err == nil && tok == token {
			m := newMove("gh-keychain", "", login)
			m.Service, m.StandIn = ghKeychainService, standInFor(token)
			out = append(out, m)
		}
	}
	return out
}

// applyMove leaves m.StandIn where secret was. Structured files (netrc,
// git-credentials) are rewritten by their own commands, not here.
func applyMove(m movedSecret, secret string) error {
	switch m.Kind {
	case "shell", "gh-hosts":
		_, err := standInFile(expandTilde(m.Path), secret)
		return err
	case "gh-keychain":
		// gh still thinks it's logged in; outside a session GitHub refuses
		// the stand-in, and in one prfect's proxy swaps in the real token.
		tok, encoded, err := ghKeychainToken(m.Key)
		if err != nil {
			return err
		}
		if tok != secret {
			return errors.New("gh's keychain item changed meanwhile: left as it is")
		}
		v := m.StandIn
		if encoded {
			v = goKeyringPrefix + base64.StdEncoding.EncodeToString([]byte(v))
		}
		// The stand-in isn't secret: on the command line is fine. -U updates
		// the item in place, as gh's own go-keyring does.
		if b, err := exec.Command("/usr/bin/security", "add-generic-password", "-U", "-s", m.Service, "-a", m.Key, "-w", v).CombinedOutput(); err != nil {
			return fmt.Errorf("couldn't replace gh's keychain item: %v: %s", err, strings.TrimSpace(string(b)))
		}
		return nil
	case "git-helper":
		// Through git, so its helper (osxkeychain, store…) keeps its own
		// format. Then checked: git must hand out the stand-in now.
		if err := gitApprove(m.Service, m.Key, m.StandIn); err != nil {
			return err
		}
		if _, pw, err := gitCredential(m.Service); err != nil || pw != m.StandIn {
			return errors.New("git's helper didn't take the placeholder: it may keep the real one in another helper")
		}
		return nil
	}
	return fmt.Errorf("prfect doesn't know how to move a %s secret", m.Kind)
}

// where says in a few words where m was.
func (m movedSecret) where() string {
	switch m.Kind {
	case "gh-keychain":
		return "gh's keychain item (" + m.Key + ")"
	case "shell":
		return m.Path + " ($" + m.Key + ")"
	case "git-helper":
		return "git's stored login for " + m.Service + " (" + m.Key + ")"
	}
	return m.Path
}

// origins is what a sealed credential keeps of its moves.
func origins(ms []movedSecret) []map[string]any {
	var out []map[string]any
	for _, m := range ms {
		out = append(out, m.origin())
	}
	return out
}

func expandTilde(p string) string {
	if strings.HasPrefix(p, "~/") {
		home, _ := os.UserHomeDir()
		return filepath.Join(home, p[2:])
	}
	return p
}

// applyMoves leaves the placeholders, once secret is sealed as vault item
// id, and records each move.
func applyMoves(id int64, name, secret string, moves []movedSecret) {
	var done []movedSecret
	for _, m := range moves {
		m.Credential, m.Name = id, name
		if err := applyMove(m, secret); err != nil {
			warnf("%s: %v (the original is still there)", m.where(), err)
			continue
		}
		okf("left a placeholder in %s", m.where())
		done = append(done, m)
	}
	if err := recordMoves(done...); err != nil {
		warnf("couldn't record the moves in %s: %v", tildePath(movedPath()), err)
	}
}

// gitCredential asks git's helpers (osxkeychain, store, …) for host's
// login, as git itself would before a push, without ever prompting.
func gitCredential(host string) (user, password string, err error) {
	cmd := exec.Command("git", "credential", "fill")
	cmd.Stdin = strings.NewReader("protocol=https\nhost=" + host + "\n\n")
	cmd.Env = append(ghEnv(), "GIT_TERMINAL_PROMPT=0", "GIT_ASKPASS=/usr/bin/false", "SSH_ASKPASS=/usr/bin/false")
	out, err := cmd.Output()
	defer clear(out)
	if err != nil {
		return "", "", fmt.Errorf("git has no login for %s", host)
	}
	for _, line := range strings.Split(string(out), "\n") {
		if v, ok := strings.CutPrefix(line, "username="); ok {
			user = v
		}
		if v, ok := strings.CutPrefix(line, "password="); ok {
			password = v
		}
	}
	if password == "" {
		return "", "", fmt.Errorf("git has no password for %s", host)
	}
	return user, password, nil
}

// gitApprove stores a login with git's helpers, in their own format, in
// place of the one there.
func gitApprove(host, user, password string) error {
	cmd := exec.Command("git", "credential", "approve")
	cmd.Stdin = strings.NewReader("protocol=https\nhost=" + host + "\nusername=" + user + "\npassword=" + password + "\n\n")
	cmd.Env = ghEnv()
	if b, err := cmd.CombinedOutput(); err != nil {
		return fmt.Errorf("%v: %s", err, strings.TrimSpace(string(b)))
	}
	return nil
}

// findGit is git's stored login for host, if it's secret.
func findGit(host, secret string) []movedSecret {
	user, pw, err := gitCredential(host)
	if err != nil || pw != secret {
		return nil
	}
	m := newMove("git-helper", "", user)
	m.Service, m.StandIn = host, standInFor(secret)
	return []movedSecret{m}
}
