package main

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// A temporary home: shell files, gh's config and prfect's own config.
func tempHome(t *testing.T) string {
	t.Helper()
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("XDG_CONFIG_HOME", filepath.Join(home, ".config"))
	t.Setenv("GH_CONFIG_DIR", filepath.Join(home, ".config", "gh"))
	return home
}

func TestShellMoveLeavesAStandIn(t *testing.T) {
	home := tempHome(t)
	secret := "sk-proj-" + strings.Repeat("Q", 40)
	rc := "# mine\nexport OPENAI_API_KEY=\"" + secret + "\"\nexport PATH=$PATH:~/bin\n"
	os.WriteFile(filepath.Join(home, ".zshrc"), []byte(rc), 0o640)

	moves := findShell("OPENAI_API_KEY", secret)
	if len(moves) != 1 || moves[0].Path != "~/.zshrc" || moves[0].Key != "OPENAI_API_KEY" || moves[0].Count != 1 {
		t.Fatalf("found %+v", moves)
	}
	applyMoves(42, "OpenAI", secret, moves)

	b, _ := os.ReadFile(filepath.Join(home, ".zshrc"))
	want := strings.Replace(rc, secret, standInFor(secret), 1)
	if string(b) != want {
		t.Fatalf("~/.zshrc:\n%s\nwant:\n%s", b, want)
	}
	if info, _ := os.Stat(filepath.Join(home, ".zshrc")); info.Mode().Perm() != 0o640 {
		t.Errorf("mode %v: the file's own should stay", info.Mode().Perm())
	}
	// The audit no longer sees a secret there.
	for _, f := range auditShell(home) {
		t.Errorf("still flagged: %+v", f)
	}
	// Recorded, with no secret in the record.
	all, err := loadMoved()
	if err != nil || len(all) != 1 {
		t.Fatalf("moved.json: %v %+v", err, all)
	}
	m := all[0]
	if m.Credential != 42 || m.Name != "OpenAI" || m.Kind != "shell" || m.StandIn != standInFor(secret) || m.Machine == "" {
		t.Errorf("record: %+v", m)
	}
	raw, _ := os.ReadFile(movedPath())
	if strings.Contains(string(raw), secret) {
		t.Fatal("moved.json holds the secret")
	}
	if info, _ := os.Stat(movedPath()); info.Mode().Perm() != 0o600 {
		t.Errorf("moved.json mode %v", info.Mode().Perm())
	}
}

func TestGHHostsMove(t *testing.T) {
	home := tempHome(t)
	tok := "gho_" + strings.Repeat("Z", 36)
	dir := filepath.Join(home, ".config", "gh")
	os.MkdirAll(dir, 0o700)
	yml := "github.com:\n    users:\n        alice:\n            oauth_token: " + tok + "\n    user: alice\n    oauth_token: " + tok + "\n"
	os.WriteFile(filepath.Join(dir, "hosts.yml"), []byte(yml), 0o600)
	if !ghHostsHasToken([]byte(yml)) {
		t.Fatal("the audit should flag it")
	}

	moves := findGH(tok, "") // no login: the keychain isn't asked
	if len(moves) != 1 || moves[0].Kind != "gh-hosts" || moves[0].Count != 2 {
		t.Fatalf("found %+v", moves)
	}
	applyMoves(7, "GitHub", tok, moves)
	b, _ := os.ReadFile(filepath.Join(dir, "hosts.yml"))
	if strings.Contains(string(b), tok) || strings.Count(string(b), "gho_prfect_placeholder") != 2 {
		t.Fatalf("hosts.yml:\n%s", b)
	}
	if ghHostsHasToken(b) {
		t.Error("a placeholder isn't a token to move")
	}
}

func TestParseGitCredentials(t *testing.T) {
	b := []byte("https://alice:p%40ss%2Fword@git.example.com\nhttps://bob:ghp_" + strings.Repeat("A", 36) + "@github.com\nhttps://nopass@example.org\n")
	es := parseGitCredentials(b)
	if len(es) != 2 || es[0].Host != "git.example.com" || es[0].Login != "alice" || es[0].Password != "p@ss/word" || es[1].Host != "github.com" {
		t.Fatalf("%+v", es)
	}
	out := string(withStandIns(b, es))
	for _, want := range []string{"https://alice:" + standInFor("p@ss/word") + "@git.example.com\n", "https://bob:ghp_prfect_placeholder", "https://nopass@example.org\n"} {
		if !strings.Contains(out, want) {
			t.Errorf("missing %q in:\n%s", want, out)
		}
	}
	left := parseGitCredentials([]byte(out))
	if len(left) != 2 || !isStandIn(left[0].Password) || !isStandIn(left[1].Password) || left[1].Login != "bob" {
		t.Fatalf("after: %+v", left)
	}
}

func TestMoveOriginsCarryNoSecret(t *testing.T) {
	tempHome(t)
	m := newMove("netrc", filepath.Join(os.Getenv("HOME"), ".netrc"), "api.example.com")
	m.Encoding, m.StandIn = "basic", standInFor("hunter2hunter2")
	o := origins([]movedSecret{m})[0]
	if o["kind"] != "netrc" || o["path"] != "~/.netrc" || o["key"] != "api.example.com" || o["encoding"] != "basic" || o["machine"] == "" {
		t.Fatalf("%+v", o)
	}
	// The sealed credential's "from" still passes the broker's checks.
	_, c := netrcCredential(netrcEntry{Host: "api.example.com", Login: "a", Password: "hunter2hunter2"})
	c["from"] = origins([]movedSecret{m})
	content, _ := json.Marshal(c)
	if _, err := parseCredential(1, SealMeta{Kind: credentialKind, Name: "x"}, content); err != nil {
		t.Fatal(err)
	}
}
