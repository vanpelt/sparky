package main

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func hookHome(t *testing.T) string {
	t.Helper()
	home := t.TempDir()
	t.Setenv("HOME", home)
	for _, key := range []string{"ZDOTDIR", "CODEX_HOME", "CLAUDE_CONFIG_DIR", "REX_BLOCK"} {
		t.Setenv(key, "")
	}
	return home
}

func TestHookLifecycle(t *testing.T) {
	for _, kind := range []string{"codex", "claude", "zsh", "bash", "skill"} {
		t.Run(kind, func(t *testing.T) {
			home := hookHome(t)
			t.Setenv("CODEX_HOME", filepath.Join(home, "codex"))
			if s := inspectHook(kind); s.Installed || s.Partial || s.Problem != "" {
				t.Fatal(s)
			}
			if files, _ := os.ReadDir(home); len(files) != 0 {
				t.Fatal("inspection created files")
			}
			change := func(action string) {
				t.Helper()
				if _, err := manageHook(kind, "/Users/O'Brien/My App/prfect", "", action); err != nil {
					t.Fatal(err)
				}
			}
			change("install")
			paths, _ := hookPaths(kind)
			before, err := os.ReadFile(paths[0])
			if err != nil {
				t.Fatal(err)
			}
			change("install")
			after, _ := os.ReadFile(paths[0])
			if !bytes.Equal(before, after) || !inspectHook(kind).Installed {
				t.Fatalf("not idempotent: %s", after)
			}
			change("remove")
			change("remove")
			if s := inspectHook(kind); s.Installed || s.Partial || s.Problem != "" {
				t.Fatal(s)
			}
		})
	}
}

func TestShellHookLegacyAndSymlink(t *testing.T) {
	home := hookHome(t)
	path := filepath.Join(home, "rc")
	keep := "# eval \"$(prfect rex hook zsh)\"\nexport EDITOR=vi\n"
	if err := os.WriteFile(path, []byte(keep+"eval \"$(prfect rex hook zsh)\"\n"), 0640); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(home, ".zshrc")
	if err := os.Symlink(path, link); err != nil {
		t.Fatal(err)
	}
	if !inspectHook("zsh").Installed {
		t.Fatal("missed legacy line")
	}
	if _, err := manageHook("zsh", "", "", "remove"); err != nil {
		t.Fatal(err)
	}
	data, _ := os.ReadFile(path)
	st, _ := os.Stat(path)
	if _, err := os.Readlink(link); err != nil || string(data) != keep || st.Mode().Perm() != 0640 || inspectHook("zsh").Installed {
		t.Fatal("changed unrelated settings")
	}
}

func TestAgentHookPreservesOtherCommands(t *testing.T) {
	home := hookHome(t)
	t.Setenv("CLAUDE_CONFIG_DIR", home)
	path := filepath.Join(home, "settings.json")
	data := `{"n":9007199254740993,"hooks":{"SessionStart":[{"hooks":[{"type":"command","command":"'/bin/prfect' rex hook claude --session-start"},{"type":"command","command":"echo rex hook claude --session-start"}]}]}}`
	if err := os.WriteFile(path, []byte(data), 0600); err != nil {
		t.Fatal(err)
	}
	if !inspectHook("claude").Partial {
		t.Fatal("missing report hook")
	}
	for _, action := range []string{"install", "remove"} {
		if _, err := manageHook("claude", "/bin/prfect", "", action); err != nil {
			t.Fatal(err)
		}
	}
	b, _ := os.ReadFile(path)
	if !bytes.Contains(b, []byte("9007199254740993")) || !bytes.Contains(b, []byte("echo rex hook")) || bytes.Contains(b, []byte("/bin/prfect")) {
		t.Fatal(string(b))
	}
}

func TestHookRefusesInvalidSettings(t *testing.T) {
	home := hookHome(t)
	t.Setenv("CODEX_HOME", home)
	path := filepath.Join(home, "hooks.json")
	for _, bad := range []string{"", "null", "{}{}", `{"hooks":false}`, `{"hooks":{"SessionStart":[{}]}}`} {
		if err := os.WriteFile(path, []byte(bad), 0600); err != nil {
			t.Fatal(err)
		}
		if _, err := manageHook("codex", "/bin/prfect", "", "install"); err == nil {
			t.Fatal("accepted", bad)
		}
		if b, _ := os.ReadFile(path); string(b) != bad {
			t.Fatal("overwrote", bad)
		}
	}
}

func TestCodexHookContext(t *testing.T) {
	hookHome(t)
	var buf bytes.Buffer
	codexSessionStart("/bin/prfect", strings.NewReader(`{"session_id":"bad;id"}`), &buf)
	if buf.Len() != 0 {
		t.Fatal("unsafe session accepted")
	}
	codexSessionStart("/bin/prfect", strings.NewReader(`{"session_id":"abc-123"}`), &buf)
	var result struct {
		HookSpecificOutput struct{ HookEventName, AdditionalContext string }
	}
	if err := json.Unmarshal(buf.Bytes(), &result); err != nil {
		t.Fatal(err)
	}
	h := result.HookSpecificOutput
	if h.HookEventName != "SessionStart" || !strings.Contains(h.AdditionalContext, "codex:abc-123") || !strings.Contains(h.AdditionalContext, "rex env") {
		t.Fatal(h)
	}
}
