package main

import (
	"encoding/json"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestWranglerImport(t *testing.T) {
	home := t.TempDir()
	t.Setenv("XDG_CONFIG_HOME", filepath.Join(home, "config"))
	path := filepath.Join(home, "config", ".wrangler", "config", "default.toml")
	if err := os.MkdirAll(filepath.Dir(path), 0700); err != nil {
		t.Fatal(err)
	}
	write := func(s string) {
		t.Helper()
		if err := os.WriteFile(path, []byte(s), 0600); err != nil {
			t.Fatal(err)
		}
	}
	const login = "oauth_token = 'private-access'\nrefresh_token = 'private-refresh'\nexpiration_time = '2020-01-01T00:00:00Z'\nscopes = ['offline_access']\n"
	write(login)
	w, err := readWrangler(home)
	if err != nil || w.refresh != "private-refresh" {
		t.Fatal("missing login", err)
	}
	b, _ := json.Marshal(auditFiles(home))
	if strings.Contains(string(b), "private-") || !strings.Contains(string(b), "--from-wrangler") {
		t.Fatal("audit must offer the move without tokens")
	}
	write(login + "other = 123\n")
	if w.detach() == nil {
		t.Fatal("overwrote changed credentials")
	}
	w, err = readWrangler(home)
	if err != nil {
		t.Fatal(err)
	}
	if err = w.detach(); err != nil {
		t.Fatal(err)
	}
	if b, err := os.ReadFile(path); err != nil || strings.TrimSpace(string(b)) != "other = 123" {
		t.Fatal("unexpected residual config")
	}
	write("oauth_token = 'private-access'\nrefresh_token = 'private-refresh")
	if _, err = readWrangler(home); err == nil || strings.Contains(err.Error(), "private-") {
		t.Fatal("unsafe TOML error")
	}
	write(login)
	w, err = readWrangler(home)
	if err != nil || w.detach() != nil {
		t.Fatal("detach failed")
	}
	if _, err = os.Stat(path); !os.IsNotExist(err) {
		t.Fatal("login left behind")
	}
}

type wranglerTransport func(*http.Request) (*http.Response, error)

func (f wranglerTransport) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

func TestWranglerProxy(t *testing.T) {
	p := credPresets["cloudflare"]
	c := sealable(t, map[string]any{"v": 1, "secret": "private-refresh", "sign": signOAuth, "oauth": wranglerSpec(), "hosts": p.Hosts, "env": p.Env, "header": p.Header, "base_url": p.BaseURL, "base_url_env": p.BaseURLEnv}, p.Name)
	s, err := startRunSession([]*credential{c}, time.Now().Add(time.Minute), false, false)
	if err != nil {
		t.Fatal(err)
	}
	defer s.close()
	env := map[string]string{}
	for _, v := range s.env {
		k, val, _ := strings.Cut(v, "=")
		env[k] = val
	}
	base, token := env["CLOUDFLARE_API_BASE_URL"], env["CLOUDFLARE_API_TOKEN"]
	if !strings.HasSuffix(base, "/api.cloudflare.com/client/v4") || !strings.HasPrefix(base, "http://127.0.0.1:") || token == "" || token == c.Secret || env["PRFECT_RUN_CA"] != "" {
		t.Fatal("wrong Wrangler environment")
	}
	rotated := make(chan string, 1)
	s.proxy.onRotate = func(_ *credential, rt string) { rotated <- rt }
	s.proxy.upstream = wranglerTransport(func(r *http.Request) (*http.Response, error) {
		body := "ok"
		switch r.URL.String() {
		case "https://dash.cloudflare.com/oauth2/token":
			if r.Method != "POST" || r.FormValue("client_id") != wranglerClient || r.FormValue("grant_type") != "refresh_token" || r.FormValue("refresh_token") != "private-refresh" || r.FormValue("resource") != "" {
				t.Error("wrong refresh request")
			}
			body = `{"access_token":"short","refresh_token":"rotated","expires_in":3600}`
		case "https://api.cloudflare.com/client/v4/user":
			if r.Header.Get("Authorization") != "Bearer short" {
				t.Error("wrong API authorization")
			}
		default:
			t.Error("unexpected destination")
		}
		return &http.Response{StatusCode: 200, Header: http.Header{}, Body: io.NopCloser(strings.NewReader(body)), Request: r}, nil
	})
	req, err := http.NewRequest("GET", base+"/user", nil)
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Authorization", "Bearer "+token)
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(resp.Body)
	if string(b) != "ok" || len(rotated) != 1 || <-rotated != "rotated" {
		t.Fatal("failed to refresh and forward")
	}
}

func TestKeychainPreset(t *testing.T) {
	if !keychainMatches("cloudflare", "Cloudflare API Token", "work") || !keychainMatches("openai", "OpenAI", "work") {
		t.Fatal("missing keychain suggestion")
	}
	for _, service := range []string{"cloudflare", "cloudflareish", "other-cloudflare", "Cloudflare Global API Key"} {
		if keychainMatches("cloudflare", service, "default") {
			t.Error(service)
		}
	}
}

func TestLegacyWranglerCatalog(t *testing.T) {
	p := credPresets["cloudflare"]
	entry := func(id int64) catalogEntry {
		return catalogEntry{ID: id, Name: p.Name, Sign: signOAuth, Hosts: p.Hosts, Env: p.Env, Header: p.Header, BaseURL: p.BaseURL, BaseURLEnv: p.BaseURLEnv}
	}
	team, other, modern, manual, ask := entry(7), entry(8), entry(9), entry(10), entry(2)
	team.From = "team"
	other.Name = "Cloudflare work"
	modern.OAuth = wranglerSpec()
	manual.Sign = ""
	ask.RequireApproval = true
	for _, order := range [][]catalogEntry{{entry(5), entry(6)}, {entry(6), entry(5)}} {
		ks, err := validCatalog(append(order, team, other, modern, manual, ask))
		if err != nil {
			t.Fatal(err)
		}
		if len(ks) != 6 || ks[0].ID != 6 {
			t.Fatalf("expected #6 plus separate logins, got %v", ks)
		}
	}
}

func TestWranglerTokenProbe(t *testing.T) {
	p, err := newCredProxy(nil, time.Time{})
	if err != nil {
		t.Fatal(err)
	}
	c := &credential{Sign: signOAuth, OAuth: wranglerSpec(), Header: "Authorization: Bearer {secret}", placeholder: "test-placeholder"}
	p.upstream = wranglerTransport(func(r *http.Request) (*http.Response, error) {
		return &http.Response{StatusCode: 200, Body: io.NopCloser(strings.NewReader(`{"access_token":"test-access","expires_in":3600}`)), Request: r}, nil
	})
	var failures int
	p.onResult = func(_ *credential, err error) {
		if err != nil {
			failures++
		}
	}
	proxy := p.reverse("https", "api.cloudflare.com", []*credential{c})
	for _, path := range []string{"user/tokens/verify", "user"} {
		r, _ := http.NewRequest("GET", "https://api.cloudflare.com/client/v4/"+path, nil)
		p.inject(r, []*credential{c})
		if r.Header.Get("Authorization") != "Bearer test-access" {
			t.Fatal("expected proxy to inject the Wrangler access token")
		}
		resp := &http.Response{Request: r, StatusCode: 401}
		if err := proxy.ModifyResponse(resp); err != nil || resp.StatusCode != 401 {
			t.Fatal("must forward original 401")
		}
		if path == "user/tokens/verify" && failures != 0 {
			t.Fatal("probe marked a valid OAuth login as rejected")
		}
	}
	if failures != 1 {
		t.Fatal("real 401 ignored")
	}
}

func TestCloudflareImportModes(t *testing.T) {
	p := credPresets["cloudflare"]
	for _, wrangler := range []bool{true, false} {
		m := map[string]any{"v": 1, "secret": "test-only", "hosts": p.Hosts, "env": p.Env, "header": p.Header, "base_url": p.BaseURL, "base_url_env": p.BaseURLEnv}
		setCloudflareMode(m, wrangler)
		c := sealable(t, m, p.Name)
		if c.intercepted() == wrangler || c.BaseURLEnv != "CLOUDFLARE_API_BASE_URL" {
			t.Fatal("wrong routing mode")
		}
	}
	for _, ask := range []bool{true, false} {
		cmd := wranglerReloginCommand(catalogEntry{ID: 4, Name: "Cloudflare work", RequireApproval: ask})
		if !strings.Contains(cmd, "--replaces 4") || strings.Contains(cmd, "--require-approval") != ask {
			t.Fatal(cmd)
		}
	}
}
