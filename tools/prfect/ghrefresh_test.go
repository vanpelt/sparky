package main

import (
	"bytes"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

const ghLoginFixture = `github.com:
  user: alice
  git_protocol: ssh
  users:
    bob:
      oauth_token: another-user
    alice:
      refreshable_oauth_token:
        access_token: fixture-access
        refresh_token: fixture-refresh
`

func TestGHRotatingTransfer(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("GH_CONFIG_DIR", dir)
	t.Setenv("XDG_STATE_HOME", t.TempDir())
	t.Setenv("PATH", dir)
	path := filepath.Join(dir, "hosts.yml")
	write := func(s string) {
		t.Helper()
		if err := os.WriteFile(path, []byte(s), 0600); err != nil {
			t.Fatal(err)
		}
	}
	write(ghLoginFixture)
	if login, ok := ghFileLogin([]byte(ghLoginFixture)); login != "alice" || !ok {
		t.Fatal("missing rotating source")
	}
	if _, ok := ghFileLogin([]byte(strings.Replace(ghLoginFixture, "user: alice", "user: bob", 1))); ok {
		t.Fatal("inactive source")
	}
	const script = `#!/bin/sh
case "$*" in
 "auth token --help") echo --no-refresh ;;
 "auth status --hostname github.com --no-refresh --json hosts") echo '{"hosts":{"github.com":[{"login":"bob"},{"active":true,"state":"success","login":"alice","refreshable":true,"tokenSource":"'"$GH_CONFIG_DIR"'/hosts.yml"}]}}' ;;
 "auth token --hostname github.com --no-refresh") echo fixture-access ;;
 *) exit 1 ;;
esac
`
	if err := os.WriteFile(filepath.Join(dir, "gh"), []byte(script), 0700); err != nil {
		t.Fatal(err)
	}
	if _, _, err := ghImportToken(true, false); err == nil {
		t.Fatal("allowed sharing")
	}
	transfer := func() *ghTransfer {
		t.Helper()
		secret, g, err := ghImportToken(false, true)
		if err != nil || secret != "fixture-refresh" || g == nil {
			t.Fatal("transfer", err)
		}
		return g
	}
	g := transfer()
	if lock, err := lockGH(); err == nil {
		lock.Close()
		t.Fatal("concurrent refresh allowed")
	}
	b, _ := os.ReadFile(path)
	if string(b) != ghLoginFixture {
		t.Fatal("changed before seal")
	}
	write(ghLoginFixture + "# changed\n")
	if g.detach() == nil {
		t.Fatal("overwrote changed config")
	}
	write(ghLoginFixture)
	if err := transfer().detach(); err != nil {
		t.Fatal(err)
	}
	b, _ = os.ReadFile(path)
	if bytes.Contains(b, []byte("fixture-")) || bytes.Count(b, []byte(standIn)) != 2 || !bytes.Contains(b, []byte("another-user")) || !bytes.Contains(b, []byte("git_protocol: ssh")) {
		t.Fatal("incorrect replacement")
	}
}

func TestGHTransferChecks(t *testing.T) {
	for _, account := range []string{`"state":"error"`, `"state":"success","tokenExpiresAt":"soon"`, `"state":"refresh_expired"`} {
		if _, err := activeGHAccount([]byte(`{"hosts":{"github.com":[{"login":"me","active":true,` + account + `}]}}`)); err == nil {
			t.Fatal("ambiguous login")
		}
	}
	const raw = `{"access_token":"fixture-access","refresh_token":"fixture-refresh"}`
	b := []byte("github.com:\n  user: alice\n  users:\n    alice:\n")
	if g, err := planGHTransfer("", b, "alice", "fixture-access", raw); err != nil || g.refresh != "fixture-refresh" || bytes.Contains(g.updated, []byte("fixture-")) {
		t.Fatal("keyring plan", err)
	}
	for _, s := range []string{ghLoginFixture, strings.Replace(ghLoginFixture, "user: alice", "user: bob", 1), ghLoginFixture + "extra: fixture-refresh\n"} {
		if _, err := planGHTransfer("", []byte(s), "alice", "fixture-access", raw); err == nil {
			t.Fatal("conflicting stores")
		}
		if _, err := planGHTransfer("", []byte(s), "alice", "changed", ""); err == nil {
			t.Fatal("changed token")
		}
	}
}

func TestGHRefreshProxy(t *testing.T) {
	preset := credPresets["github"]
	c := sealable(t, map[string]any{"v": 1, "secret": "original-refresh", "sign": signOAuth, "oauth": ghOAuthSpec(), "hosts": preset.Hosts, "env": preset.Env, "header": preset.Header}, preset.Name)
	p, err := newCredProxy([]*credential{c}, time.Now().Add(time.Minute))
	if err != nil {
		t.Fatal(err)
	}
	rotated := ""
	p.onRotate = func(_ *credential, rt string) { rotated = rt }
	calls := 0
	p.upstream = wranglerTransport(func(r *http.Request) (*http.Response, error) {
		calls++
		expected := "original-refresh"
		body := `{"access_token":"access-only","expires_in":3600,"refresh_token":"next-refresh"}`
		if calls > 1 {
			expected = "next-refresh"
			body = `{"error":"bad_refresh_token"}`
		}
		if r.URL.String() != "https://github.com/login/oauth/access_token" || r.Method != "POST" || r.FormValue("client_id") != ghDeviceClient || r.FormValue("grant_type") != "refresh_token" || r.FormValue("refresh_token") != expected || len(r.Form) != 3 {
			t.Error("wrong refresh request")
		}
		return &http.Response{StatusCode: 200, Header: http.Header{}, Body: io.NopCloser(strings.NewReader(body)), Request: r}, nil
	})
	r, _ := http.NewRequest("GET", "https://api.github.com/user", nil)
	r.Header.Set("Authorization", "Bearer "+c.placeholder)
	p.inject(r, []*credential{c})
	if r.Header.Get("Authorization") != "Bearer access-only" || rotated != "next-refresh" {
		t.Fatal("refresh failed")
	}
	r.SetBasicAuth("git", c.placeholder)
	p.inject(r, []*credential{c})
	if _, pw, _ := r.BasicAuth(); pw != "access-only" || calls != 1 {
		t.Fatal("git or cache failed")
	}
	p.forgetOAuth(c)
	if _, err := p.oauthToken(t.Context(), c); err == nil || diagnose(c, err).Fix != "relogin" || calls != 2 {
		t.Fatal("missed revoked login", err)
	}
}

func TestGHRotatingRelogin(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("PATH", dir)
	t.Setenv("GH_TOKEN", "test-only")
	t.Setenv("GH_CONFIG_DIR", dir)
	t.Setenv("TRACE", filepath.Join(dir, "trace"))
	for name, script := range map[string]string{
		"gh":     `[ -z "$GH_TOKEN" ] && echo "$*" > "$TRACE"`,
		"prfect": `echo "$*" >> "$TRACE"`,
	} {
		if err := os.WriteFile(filepath.Join(dir, name), []byte("#!/bin/sh\n"+script+"\n"), 0700); err != nil {
			t.Fatal(err)
		}
	}
	reloginGitHub(filepath.Join(dir, "prfect"), catalogEntry{ID: 3, Name: "Personal", RequireApproval: true}, true)
	b, err := os.ReadFile(os.Getenv("TRACE"))
	if err != nil || string(b) != "auth login --web --hostname github.com --git-protocol https --expiring\nadd github --from-gh --name Personal --replaces 3 --preserve-gh-approval --expiring\n" {
		t.Fatal("expected fresh login and approval-preserving replacement")
	}
}
