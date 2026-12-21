package main

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/pem"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"golang.org/x/crypto/ssh"
)

func TestLooksSecret(t *testing.T) {
	for _, c := range []struct {
		name, value, preset string
		want                bool
	}{
		{"GH_TOKEN", "gho_" + strings.Repeat("a", 36), "github", true},
		{"MY_THING", "sk-ant-api03-" + strings.Repeat("b", 40), "anthropic", true},
		{"STRIPE_SECRET", "sk_live_" + strings.Repeat("c", 24), "", true},
		{"DATABASE_PASSWORD", "hunter2hunter2hunter2", "", true},
		{"GH_TOKEN", "ghp_prfect_placeholder_0123456789abcdef", "", false},
		{"TOKEN_PATH", "/Users/me/.config/token", "", false},
		{"HOME", "/Users/me", "", false},
		{"KEYCHAIN_HELP", "a sentence about a password", "", false},
		{"API_KEY", "short", "", false},
	} {
		_, preset, ok := looksSecret(c.name, c.value)
		if ok != c.want || ok && preset != c.preset {
			t.Errorf("looksSecret(%s=%s) = %v %q, want %v %q", c.name, c.value, ok, preset, c.want, c.preset)
		}
	}
	if s := shape("gho_" + strings.Repeat("a", 36)); s != "gho_… (40 chars)" || strings.Contains(s, "aaaa") {
		t.Fatalf("shape gives away the value: %q", s)
	}
}

func TestParseKeychainDump(t *testing.T) {
	dump := `keychain: "/Users/me/Library/Keychains/login.keychain-db"
version: 512
class: "genp"
attributes:
    "acct"<blob>="me"
    "svce"<blob>="gh:github.com"
access: 2 entries
    entry 0:
        authorizations (6): decrypt derive export_clear export_wrapped mac sign
        don't-require-password
        description: gh:github.com
        applications (1):
            0: /usr/bin/security (OK)
    entry 1:
        authorizations (1): encrypt
        don't-require-password
        applications: <null>
keychain: "/Users/me/Library/Keychains/login.keychain-db"
class: "genp"
attributes:
    "svce"<blob>="Some App"
access: 1 entries
    entry 0:
        authorizations (1): decrypt
        don't-require-password
        applications (1):
            0: /Applications/Some App.app/Contents/MacOS/Some App (OK)
            1: /usr/libexec/airportd (OK)
keychain: "/Users/me/Library/Keychains/login.keychain-db"
class: "inet"
attributes:
    "srvr"<blob>="github.com"
access: 1 entries
    entry 0:
        authorizations (1): any
        don't-require-password
        applications: <null>
`
	items := parseKeychainDump(dump)
	if len(items) != 3 {
		t.Fatalf("%d items", len(items))
	}
	if items[0].Service != "gh:github.com" || len(items[0].Silent) != 1 || items[0].Silent[0] != "/usr/bin/security" {
		t.Errorf("gh's item: %+v", items[0])
	}
	if len(items[1].Silent) != 0 {
		t.Errorf("an app bundle in the access list isn't a tool an agent can print it with: %+v", items[1])
	}
	if items[2].Service != "github.com" || len(items[2].Silent) == 0 || items[2].Silent[0] != "any app" {
		t.Errorf("an item any app may read: %+v", items[2])
	}
}

func TestSSHKeyEncrypted(t *testing.T) {
	_, priv, _ := ed25519.GenerateKey(rand.Reader)
	bare, err := ssh.MarshalPrivateKey(priv, "")
	if err != nil {
		t.Fatal(err)
	}
	locked, err := ssh.MarshalPrivateKeyWithPassphrase(priv, "", []byte("correct horse"))
	if err != nil {
		t.Fatal(err)
	}
	if sshKeyEncrypted(pem.EncodeToMemory(bare)) {
		t.Error("a key with no passphrase reads as encrypted")
	}
	if !sshKeyEncrypted(pem.EncodeToMemory(locked)) {
		t.Error("a key with a passphrase reads as bare")
	}
}

func TestAuditShellAndFiles(t *testing.T) {
	home := t.TempDir()
	os.WriteFile(filepath.Join(home, ".zshrc"), []byte("export PATH=$HOME/bin:$PATH\nexport OPENAI_API_KEY=sk-proj-"+strings.Repeat("x", 40)+"\nexport GH_TOKEN=$(security find-generic-password -w -s gh)\n# export OLD_TOKEN=ghp_"+strings.Repeat("y", 36)+"\n"), 0o600)
	os.MkdirAll(filepath.Join(home, ".aws"), 0o700)
	os.WriteFile(filepath.Join(home, ".aws", "credentials"), []byte("[default]\naws_access_key_id = AKIAEXAMPLE\naws_secret_access_key = abc\n"), 0o600)
	os.WriteFile(filepath.Join(home, ".git-credentials"), []byte("https://me:ghp_"+strings.Repeat("z", 36)+"@github.com\n"), 0o600)
	sh := auditShell(home)
	if len(sh) != 1 || sh[0].Where != "~/.zshrc:2" || sh[0].Move != "prfect add openai --from-env OPENAI_API_KEY" {
		t.Fatalf("shell findings: %+v", sh)
	}
	files := auditFiles(home)
	var where []string
	for _, f := range files {
		where = append(where, f.Where)
		if strings.Contains(f.What, strings.Repeat("z", 10)) {
			t.Fatalf("a finding holds the secret: %+v", f)
		}
	}
	if strings.Join(where, " ") != "~/.git-credentials ~/.aws/credentials [default]" {
		t.Fatalf("file findings: %v", where)
	}
	if aws := files[1]; aws.Move != "prfect add aws --profile default" || !aws.Lends || strings.Contains(aws.What, "AKIAEXAMPLE") {
		t.Fatalf("the AWS finding: %+v", aws)
	}
}

func TestAuditDotenvSkipsGuardedFolders(t *testing.T) {
	if runtime.GOOS != "darwin" {
		t.Skip("macOS guards these folders")
	}
	home := t.TempDir()
	t.Setenv("HOME", home)
	for _, d := range []string{"code/app", "Documents/proj", "Desktop"} {
		os.MkdirAll(filepath.Join(home, d), 0o755)
		os.WriteFile(filepath.Join(home, d, ".env"), []byte("OPENAI_API_KEY=sk-proj-abcdefghijklmnopqrstuvwxyz0123456789\n"), 0o600)
	}
	where := func(fs []auditFinding) (out []string) {
		for _, f := range fs {
			out = append(out, f.Where)
		}
		return
	}
	got := where(auditDotenv(home, false))
	if len(got) != 1 || !strings.Contains(got[0], filepath.Join("code", "app")) {
		t.Fatalf("got %v, want only code/app", got)
	}
	if got := auditDotenv(home, true); len(got) != 3 {
		t.Fatalf("--protected found %v, want all three", where(got))
	}
	// Started inside a guarded folder, it looks there: you asked.
	if got := auditDotenv(filepath.Join(home, "Documents"), false); len(got) != 1 {
		t.Fatalf("from Documents: %v", where(got))
	}
}
