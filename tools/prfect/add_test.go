package main

import (
	"os"
	"regexp"
	"strings"
	"testing"
)

// TestAddPresetsMatchTheTab: prfect add and the tab's "new credential"
// form offer the same services, with the same hosts, variable and header.
func TestAddPresetsMatchTheTab(t *testing.T) {
	js, err := os.ReadFile("web/app.js")
	if err != nil {
		t.Fatal(err)
	}
	block := regexp.MustCompile(`(?s)const CRED_PRESETS = \{(.*?)\n\};`).FindSubmatch(js)
	if block == nil {
		t.Fatal("no CRED_PRESETS in web/app.js")
	}
	line := regexp.MustCompile(`(?m)^[ \t]*"?([A-Za-z][A-Za-z ]*)"?: \{ hosts: "([^"]*)", env: "([^"]*)", header: "([^"]*)" \},`)
	tab := map[string][3]string{}
	for _, m := range line.FindAllStringSubmatch(string(block[1]), -1) {
		tab[m[1]] = [3]string{m[2], m[3], m[4]}
	}
	if len(tab) != len(credPresets) {
		t.Errorf("the tab has %d presets, prfect add %d", len(tab), len(credPresets))
	}
	for key, p := range credPresets {
		got, ok := tab[p.Name]
		want := [3]string{strings.Join(p.Hosts, ", "), p.Env, p.Header}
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
