package main

import (
	"encoding/base64"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// Each kind of move, then putBack: the file is as it was before the move.
func TestPutBackUndoesTheMove(t *testing.T) {
	home := tempHome(t)
	write := func(rel, s string) string {
		p := filepath.Join(home, rel)
		os.MkdirAll(filepath.Dir(p), 0o700)
		os.WriteFile(p, []byte(s), 0o600)
		return p
	}
	read := func(p string) string { b, _ := os.ReadFile(p); return string(b) }

	t.Run("shell", func(t *testing.T) {
		key, other := "sk-proj-"+strings.Repeat("a", 30), "sk-proj-"+strings.Repeat("b", 30) // same shape, same stand-in
		rc := "export OPENAI_API_KEY=" + key + "\nexport OTHER_KEY=" + other + "\n"
		p := write(".zshrc", rc)
		ms := findShell("OPENAI_API_KEY", key)
		applyMoves(1, "OpenAI", key, ms)
		applyMoves(2, "Other", other, findShell("OTHER_KEY", other))
		if err := putBack(ms[0], key); err != nil {
			t.Fatal(err)
		}
		want := "export OPENAI_API_KEY=" + key + "\nexport OTHER_KEY=" + standInFor(other) + "\n"
		if got := read(p); got != want {
			t.Fatalf("got:\n%s\nwant:\n%s", got, want)
		}
	})

	t.Run("netrc", func(t *testing.T) {
		orig := "machine a.example.com login alice password \"pass word\\\"x\"\nmachine b.example.com password solo-secret-1\n"
		p := write(".netrc", orig)
		b := []byte(orig)
		es := parseNetrc(b)
		os.WriteFile(p, withStandIns(b, es), 0o600)
		for _, e := range es {
			_, cred := netrcCredential(e)
			m := newMove("netrc", p, e.Host)
			m.StandIn, m.Encoding = standInFor(e.Password), "basic"
			if err := putBack(m, cred["secret"].(string)); err != nil {
				t.Fatalf("%s: %v", e.Host, err)
			}
		}
		after := parseNetrc([]byte(read(p)))
		if len(after) != 2 || after[0].Password != `pass word"x` || after[1].Password != "solo-secret-1" || after[0].Login != "alice" {
			t.Fatalf("after: %+v\n%s", after, read(p))
		}
	})

	t.Run("git-credentials", func(t *testing.T) {
		orig := "https://alice:p%40ss%2Fword-123@git.example.com\n"
		p := write(".git-credentials", orig)
		b := []byte(orig)
		es := parseGitCredentials(b)
		os.WriteFile(p, withStandIns(b, es), 0o600)
		m := newMove("git-credentials", p, "git.example.com")
		m.StandIn, m.Encoding = standInFor(es[0].Password), "basic"
		if err := putBack(m, base64.StdEncoding.EncodeToString([]byte("alice:p@ss/word-123"))); err != nil {
			t.Fatal(err)
		}
		if got := read(p); got != orig {
			t.Fatalf("got %q, want %q", got, orig)
		}
	})

	t.Run("gh-hosts, and a place changed since", func(t *testing.T) {
		tok := "gho_" + strings.Repeat("Z", 36)
		p := write(".config/gh/hosts.yml", "github.com:\n    oauth_token: "+tok+"\n")
		ms := findGH(tok, "")
		applyMoves(3, "GitHub", tok, ms)
		if err := putBack(ms[0], tok); err != nil {
			t.Fatal(err)
		}
		if !strings.Contains(read(p), tok) {
			t.Fatal("not put back")
		}
		// Now holds the real token, not the stand-in: nothing to do.
		if err := putBack(ms[0], tok); err != errNotThere {
			t.Fatalf("want errNotThere, got %v", err)
		}
	})
}

func TestRestoreMatches(t *testing.T) {
	m := movedSecret{Credential: 12, Name: "OpenAI", Kind: "shell", Path: "~/.zshrc", Key: "OPENAI_API_KEY"}
	for _, a := range []string{"12", "#12", "OPENAI_API_KEY", "~/.zshrc", "openai"} {
		if !m.matches([]string{a}) {
			t.Errorf("%q should match", a)
		}
	}
	if m.matches([]string{"gh"}) || m.matches([]string{"13"}) {
		t.Error("matched the wrong thing")
	}
	if !(movedSecret{Kind: "gh-keychain"}).matches([]string{"gh"}) || !(movedSecret{Kind: "git-helper"}).matches([]string{"git"}) {
		t.Error("tools")
	}
}
