package main

import (
	"context"
	"io"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// shortGHDir points ghDir at a short folder (a socket's path is limited)
// and makes nothing of yours the gh config copied from.
func shortGHDir(t *testing.T) string {
	t.Helper()
	dir, err := os.MkdirTemp("", "pgh")
	must(t, err)
	t.Cleanup(func() { os.RemoveAll(dir) })
	old := ghDir
	ghDir = func() string { return filepath.Join(dir, "gh") }
	t.Cleanup(func() { ghDir = old })
	t.Setenv("XDG_CONFIG_HOME", filepath.Join(dir, "xdg"))
	t.Setenv("GH_CONFIG_DIR", "")
	return dir
}

// unixClient sends every request over sock, as gh does with
// http_unix_socket.
func unixClient(sock string) *http.Client {
	return &http.Client{Transport: &http.Transport{DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
		return (&net.Dialer{}).DialContext(ctx, "unix", sock)
	}}}
}

func ghSocketOf(t *testing.T, cfg string) string {
	t.Helper()
	b, err := os.ReadFile(filepath.Join(cfg, "config.yml"))
	must(t, err)
	for _, line := range strings.Split(string(b), "\n") {
		if v, ok := strings.CutPrefix(line, "http_unix_socket: "); ok {
			return strings.Trim(v, `"`)
		}
	}
	t.Fatalf("no http_unix_socket in\n%s", b)
	return ""
}

func TestMergeNoProxy(t *testing.T) {
	ours := "localhost,.localhost,127.0.0.1,::1"
	for _, c := range []struct{ yours, want string }{
		{"", ours},
		{"corp.internal, .svc ,localhost", ours + ",corp.internal,.svc"},
		{ours + ",db", ours + ",db"}, // loaded again: nothing doubles
	} {
		if got := mergeNoProxy(ours, c.yours); got != c.want {
			t.Errorf("mergeNoProxy(%q) = %q, want %q", c.yours, got, c.want)
		}
	}
	out := string(withYourNoProxy([]byte("export HTTPS_PROXY='http://x'\nexport NO_PROXY='localhost,::1'\nexport no_proxy='localhost,::1'\n"), "db.test"))
	for _, want := range []string{"export NO_PROXY='localhost,::1,db.test'", "export no_proxy='localhost,::1,db.test'", "export HTTPS_PROXY='http://x'"} {
		if !strings.Contains(out, want) {
			t.Errorf("no %q in\n%s", want, out)
		}
	}
}

// The pane's gh config is yours with prfect's socket in place of any other.
func TestGHConfigKeepsYours(t *testing.T) {
	dir := shortGHDir(t)
	mine := filepath.Join(dir, "xdg", "gh")
	must(t, os.MkdirAll(mine, 0o700))
	must(t, os.WriteFile(filepath.Join(mine, "config.yml"), []byte("git_protocol: ssh\nhttp_unix_socket: /old.sock\naliases:\n    co: pr checkout\n"), 0o600))
	cfg := filepath.Join(dir, "out")
	must(t, os.MkdirAll(cfg, 0o700))
	must(t, writeGHConfig(cfg, "/new sock"))
	b, _ := os.ReadFile(filepath.Join(cfg, "config.yml"))
	got := string(b)
	if !strings.Contains(got, "git_protocol: ssh\naliases:\n    co: pr checkout\n") || strings.Contains(got, "/old.sock") || !strings.HasSuffix(got, "http_unix_socket: \"/new sock\"\n") {
		t.Fatalf("config.yml:\n%s", got)
	}
	// Your own GH_CONFIG_DIR is where yours is; prfect's copy (a shell
	// already in a session) isn't.
	t.Setenv("GH_CONFIG_DIR", "/elsewhere/gh")
	if d := userGHConfigDir(); d != "/elsewhere/gh" {
		t.Fatalf("GH_CONFIG_DIR=/elsewhere/gh, read from %s", d)
	}
	t.Setenv("GH_CONFIG_DIR", filepath.Join(ghDir(), "0123456789ab"))
	if d := userGHConfigDir(); d != mine {
		t.Fatalf("read your gh config from prfect's copy %s", d)
	}
}

func TestBrokerGHSocket(t *testing.T) {
	shortGHDir(t)
	r := newBrokerRig(t, githubCatalog)
	old := ghAPIHost
	ghAPIHost = "api.example.test:" + r.port
	defer func() { ghAPIHost = old }()

	var cfg string
	for _, kv := range r.b.env("block:01a2", false) {
		if v, ok := strings.CutPrefix(kv, "GH_CONFIG_DIR="); ok {
			cfg = v
		}
	}
	if cfg == "" {
		t.Fatal("no GH_CONFIG_DIR for a session with a GitHub credential")
	}
	sock := ghSocketOf(t, cfg)
	c := unixClient(sock)
	get := func(host string) (int, string) {
		req, _ := http.NewRequest("GET", "http://"+host+"/user", nil)
		req.Header.Set("Authorization", "token "+r.ph(7))
		resp, err := c.Do(req)
		must(t, err)
		defer resp.Body.Close()
		b, _ := io.ReadAll(resp.Body)
		return resp.StatusCode, string(b)
	}
	code, body := get("api.example.test:" + r.port)
	if code != 200 || !strings.Contains(body, "token "+testSecret) {
		t.Fatalf("over gh's socket: %d %s", code, body)
	}
	if r.tab.last.Requester != "rex-01a2" {
		t.Fatalf("the tab was asked for %q, want the pane", r.tab.last.Requester)
	}
	for _, host := range []string{"localhost:3000", "app.localhost", "127.0.0.1:8080"} {
		if code, _ := get(host); code != http.StatusBadRequest {
			t.Errorf("gh's socket went to %s: %d", host, code)
		}
	}
	// Same pane, same socket; another pane, another.
	again := r.b.ghEnv("block:01a2")
	other := r.b.ghEnv("block:09ff")
	if len(again) != 1 || again[0] != "GH_CONFIG_DIR="+cfg || len(other) != 1 || other[0] == again[0] {
		t.Fatalf("again %v, other pane %v", again, other)
	}

	r.b.closeGH()
	if _, err := os.Stat(sock); !os.IsNotExist(err) {
		t.Fatalf("the socket outlived the session: %v", err)
	}
	if _, err := os.Stat(cfg); !os.IsNotExist(err) {
		t.Fatalf("the config folder outlived the session: %v", err)
	}
	if env := r.b.ghEnv("block:01a2"); env != nil {
		t.Fatalf("after the session: %v", env)
	}
}

func TestBrokerNoGHSocketWithoutGitHub(t *testing.T) {
	shortGHDir(t)
	r := newBrokerRig(t, baseURLCatalog)
	if env := r.b.ghEnv("block:01a2"); env != nil {
		t.Fatalf("no GitHub credential, yet %v", env)
	}
}

func TestRunGHSocket(t *testing.T) {
	shortGHDir(t)
	r := newRig(t, nil)
	ln, cfg, err := listenGH("run\x00"+r.p.nonce, http.HandlerFunc(r.p.serveGH))
	must(t, err)
	defer closeGH(ln, cfg)
	req, _ := http.NewRequest("GET", "http://api.example.test:"+r.port+"/user", nil)
	req.Header.Set("Authorization", "token "+r.cred.placeholder)
	resp, err := unixClient(ghSocketOf(t, cfg)).Do(req)
	must(t, err)
	b, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.StatusCode != 200 || !strings.Contains(string(b), "token "+testSecret) {
		t.Fatalf("got %d %s", resp.StatusCode, b)
	}
}

// The real gh, its HTTPS_PROXY pointed nowhere and no CA: everything it
// sends goes over the socket, api.github.com included.
func TestGHOverItsSocket(t *testing.T) {
	if os.Getenv("PRFECT_TOOLS_TEST") == "" {
		t.Skip("set PRFECT_TOOLS_TEST=1 to run the real gh")
	}
	gh, err := exec.LookPath("gh")
	if err != nil {
		t.Skip("no gh")
	}
	shortGHDir(t)
	r := newBrokerRig(t, func(string) []catalogEntry {
		return []catalogEntry{{ID: 7, Name: "GitHub", Hosts: []string{"api.github.com", "github.com"}, Env: "GH_TOKEN", Prefix: "ghp_"}}
	})
	env := r.b.env("block:01a2", false)
	cmd := exec.Command(gh, "api", "repos/octo/demo")
	cmd.Dir = t.TempDir() // no git remotes
	cmd.Env = mergeEnv(os.Environ(), append(env,
		"HTTPS_PROXY=http://127.0.0.1:9", "HTTP_PROXY=http://127.0.0.1:9", // never used
		"SSL_CERT_FILE=/nonexistent", "GH_HOST=", "GITHUB_TOKEN=",
	))
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("gh api repos/octo/demo: %v\n%s", err, out)
	}
	if !strings.Contains(string(out), "token "+testSecret) || !strings.Contains(string(out), `"host":"api.github.com"`) {
		t.Fatalf("upstream saw %s", out)
	}
	t.Logf("gh api repos/octo/demo → %s", out)
}

// prfect run: gh's config folder, and your NO_PROXY kept.
func TestRunSessionGHAndNoProxy(t *testing.T) {
	shortGHDir(t)
	t.Setenv("NO_PROXY", "db.internal")
	t.Setenv("no_proxy", "")
	c, err := parseCredential(1, SealMeta{Name: "github", Kind: credentialKind}, []byte(`{"v":1,"secret":"ghp_x","hosts":["api.github.com","github.com"],"env":"GH_TOKEN"}`))
	must(t, err)
	s, err := startRunSession([]*credential{c}, time.Now().Add(time.Minute), false, false)
	must(t, err)
	env := strings.Join(s.env, "\n") + "\n"
	if !strings.Contains(env, "NO_PROXY=localhost,.localhost,127.0.0.1,::1,db.internal\n") {
		t.Errorf("NO_PROXY lost yours:\n%s", env)
	}
	if !strings.Contains(env, "GH_CONFIG_DIR="+s.ghCfg+"\n") || s.ghCfg == "" {
		t.Fatalf("no GH_CONFIG_DIR:\n%s", env)
	}
	sock := ghSocketOf(t, s.ghCfg)
	s.close()
	if _, err := os.Stat(sock); !os.IsNotExist(err) {
		t.Fatalf("the socket outlived the run: %v", err)
	}
}
