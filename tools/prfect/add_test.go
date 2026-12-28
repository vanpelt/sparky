package main

import (
	"os"
	"regexp"
	"strings"
	"testing"
)

// TestAddPresetsMatchTheTab: prfect add and the tab's "new credential"
// form offer the same services, with the same hosts, variable, header and
// base URL.
func TestAddPresetsMatchTheTab(t *testing.T) {
	js, err := os.ReadFile("web/app.js")
	if err != nil {
		t.Fatal(err)
	}
	block := regexp.MustCompile(`(?s)const CRED_PRESETS = \{(.*?)\n\};`).FindSubmatch(js)
	if block == nil {
		t.Fatal("no CRED_PRESETS in web/app.js")
	}
	line := regexp.MustCompile(`(?m)^[ \t]*"?([A-Za-z][A-Za-z ]*)"?: \{ hosts: "([^"]*)", env: "([^"]*)", header: "([^"]*)"(?:, base_url: "([^"]*)", base_url_env: "([^"]*)")? \},`)
	tab := map[string][5]string{}
	for _, m := range line.FindAllStringSubmatch(string(block[1]), -1) {
		tab[m[1]] = [5]string{m[2], m[3], m[4], m[5], m[6]}
	}
	if len(tab) != len(credPresets) {
		t.Errorf("the tab has %d presets, prfect add %d", len(tab), len(credPresets))
	}
	for key, p := range credPresets {
		got, ok := tab[p.Name]
		want := [5]string{strings.Join(p.Hosts, ", "), p.Env, p.Header, p.BaseURL, p.BaseURLEnv}
		if !ok || got != want {
			t.Errorf("preset %s: tab %q, prfect add %q", key, got, want)
		}
	}
}

func TestGhEnvDropsTokensAndProxy(t *testing.T) {
	t.Setenv("GH_TOKEN", "prfect-placeholder")
	t.Setenv("HTTPS_PROXY", "http://127.0.0.1:1")
	for _, kv := range ghEnv() {
		if strings.HasPrefix(kv, "GH_TOKEN=") || strings.HasPrefix(kv, "HTTPS_PROXY=") {
			t.Fatalf("gh would see %s, not your login", kv)
		}
	}
}

func TestGHImportExpiry(t *testing.T) {
	for _, tc := range []struct {
		accounts string
		allowed  bool
	}{
		{`[{"active":true},{"refreshable":true}]`, true},
		{`[{"active":true,"refreshable":true}]`, false},
		{`[{"active":true,"tokenExpiresAt":"2030-01-01T00:00:00Z"}]`, false},
		{`[{"active":true,"refreshTokenExpiresAt":"2030-01-01T00:00:00Z"}]`, false},
		{`[]`, false},
	} {
		if err := checkGHImport([]byte(`{"hosts":{"github.com":` + tc.accounts + `}}`)); (err == nil) != tc.allowed {
			t.Errorf("%s: %v", tc.accounts, err)
		}
	}
}
