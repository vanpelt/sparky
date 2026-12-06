package main

import (
	"cmp"
	"encoding/base64"
	"log"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"unicode"

	"github.com/spf13/cobra"
)

// .netrc: curl -n, git over https, pip, Python's netrc and others send its
// passwords to their hosts by themselves, and anything running as you can
// read it. `prfect add netrc` moves each password into the vault, as HTTP
// Basic auth to that host (GitHub's as a GitHub token), and leaves the
// stand-in (run.go) in its place: tools still find an entry and send Basic
// auth, and in a session the proxy swaps in the real header.

type netrcEntry struct {
	Host, Login, Password string
	start, end            int // the entry's bytes in the file, "machine" to the next entry
	pwStart, pwEnd        int // the password's token
}

// parseNetrc reads the entries with a password. "default" and macdef
// blocks are skipped (kept in the file), as are entries without one.
func parseNetrc(b []byte) []netrcEntry {
	type tok struct {
		s          string
		start, end int
	}
	var toks []tok
	s := string(b)
	for i := 0; i < len(s); {
		r := rune(s[i])
		switch {
		case unicode.IsSpace(r):
			i++
		case r == '#' && (i == 0 || s[i-1] == '\n' || unicode.IsSpace(rune(s[i-1]))):
			for i < len(s) && s[i] != '\n' {
				i++
			}
		case r == '"':
			j, v := i+1, strings.Builder{}
			for j < len(s) && s[j] != '"' {
				if s[j] == '\\' && j+1 < len(s) {
					j++
				}
				v.WriteByte(s[j])
				j++
			}
			toks = append(toks, tok{v.String(), i, min(j+1, len(s))})
			i = j + 1
		default:
			j := i
			for j < len(s) && !unicode.IsSpace(rune(s[j])) {
				j++
			}
			toks = append(toks, tok{s[i:j], i, j})
			if s[i:j] == "macdef" {
				// a macro runs to the next blank line
				if k := strings.Index(s[j:], "\n\n"); k >= 0 {
					j += k + 2
				} else {
					j = len(s)
				}
				toks = append(toks, tok{"", j, j}) // ends the entry before it
			}
			i = j
		}
	}
	var out []netrcEntry
	var cur *netrcEntry
	flush := func(end int) {
		if cur != nil && cur.Host != "" && cur.Password != "" {
			cur.end = end
			out = append(out, *cur)
		}
		cur = nil
	}
	for i := 0; i < len(toks); i++ {
		t := toks[i]
		next := func() string {
			if i+1 < len(toks) {
				i++
				return toks[i].s
			}
			return ""
		}
		switch t.s {
		case "machine":
			flush(t.start)
			cur = &netrcEntry{start: t.start}
			cur.Host = strings.ToLower(next())
		case "default", "macdef", "":
			flush(t.start)
			if t.s == "default" {
				// its login and password belong to no host: skip them
				cur = nil
			}
		case "login":
			if cur != nil {
				cur.Login = next()
			} else {
				next()
			}
		case "password":
			v := next()
			if cur != nil && i < len(toks) {
				cur.Password, cur.pwStart, cur.pwEnd = v, toks[i].start, toks[i].end
			}
		case "account":
			next()
		}
	}
	flush(len(s))
	return out
}

// withStandIns is the file with those entries' passwords replaced by
// stand-ins of the same shape, and everything else as it was.
func withStandIns(b []byte, moved []netrcEntry) []byte {
	moved = slices.Clone(moved)
	slices.SortFunc(moved, func(a, b netrcEntry) int { return b.pwStart - a.pwStart })
	out := slices.Clone(b)
	for _, e := range moved {
		out = slices.Concat(out[:e.pwStart], []byte(standInFor(e.Password)), out[e.pwEnd:])
	}
	return out
}

// netrcCredential is what an entry becomes in the vault: a GitHub token for
// GitHub's hosts (lent one repository at a time), else HTTP Basic auth to
// its host with the login and password, added by the proxy when a request
// to it has no Authorization of its own.
func netrcCredential(e netrcEntry) (title string, cred map[string]any) {
	host, _ := splitHostPort(e.Host)
	if host == "github.com" || host == "api.github.com" {
		p := credPresets["github"]
		return "GitHub (" + cmp.Or(e.Login, "netrc") + ")", map[string]any{"v": 1, "secret": e.Password, "hosts": p.Hosts, "env": p.Env, "header": p.Header}
	}
	up := e.Password
	if e.Login != "" {
		up = e.Login + ":" + e.Password
	}
	title = e.Host
	if e.Login != "" {
		title = e.Login + "@" + e.Host
	}
	return title, map[string]any{"v": 1, "secret": base64.StdEncoding.EncodeToString([]byte(up)), "hosts": []string{e.Host}, "header": "Authorization: Basic {secret}"}
}

func addNetrc(server string, only []string, keep bool) {
	home, _ := os.UserHomeDir()
	path := filepath.Join(home, ".netrc")
	if p := os.Getenv("NETRC"); p != "" {
		path = p
	}
	b, err := os.ReadFile(path)
	if err != nil {
		log.Fatalf("no .netrc to move: %v", err)
	}
	defer clear(b)
	entries := slices.DeleteFunc(parseNetrc(b), func(e netrcEntry) bool { return isStandIn(e.Password) })
	if len(only) > 0 {
		entries = slices.DeleteFunc(entries, func(e netrcEntry) bool { return !slices.Contains(only, e.Host) })
	}
	if len(entries) == 0 {
		log.Fatalf("%s has no passwords to move (moved ones hold %s)", path, standIn)
	}
	var moved []netrcEntry
	for _, e := range entries {
		title, cred := netrcCredential(e)
		id, err := sealCredential(server, title, cred)
		if err != nil {
			warnf("%s: %v (left in %s)", e.Host, err, path)
			continue
		}
		okf("sealed %s as #%d: sent only to %s, as %s", boldStyle.Render(title), id, strings.Join(cred["hosts"].([]string), ", "), authKind(cred))
		moved = append(moved, e)
	}
	if len(moved) == 0 {
		os.Exit(1)
	}
	if keep {
		warnf("%s still has them: anything running as you can read it. Run this again without --keep once tools work through prfect.", path)
	} else {
		info, err := os.Stat(path)
		mode := os.FileMode(0o600)
		if err == nil {
			mode = info.Mode().Perm()
		}
		rest := withStandIns(b, moved)
		defer clear(rest)
		tmp := path + ".prfect-tmp"
		if err := os.WriteFile(tmp, rest, mode); err != nil {
			log.Fatalf("sealed, but couldn't rewrite %s: %v: delete those entries yourself", path, err)
		}
		if err := os.Rename(tmp, path); err != nil {
			os.Remove(tmp)
			log.Fatalf("sealed, but couldn't rewrite %s: %v: delete those entries yourself", path, err)
		}
		okf("%s now holds a placeholder (%s…) in place of %s: tools still send Basic auth, and prfect fills it in", path, standIn, map[bool]string{true: "that password", false: "those passwords"}[len(moved) == 1])
	}
	notef("%s", dimStyle.Render("  In a session (prfect rex up) each request to those hosts asks you first, as any credential does."))
	refreshDaemonCatalog()
}

func authKind(cred map[string]any) string {
	if h, _ := cred["header"].(string); strings.HasPrefix(h, "Authorization: Basic") {
		return "HTTP Basic auth"
	}
	return "a bearer token"
}

func addNetrcFlags(c *cobra.Command) (only *[]string, keep *bool) {
	return c.Flags().StringSlice("host", nil, "netrc: move only this host's entry (repeatable)"),
		c.Flags().Bool("keep", false, "netrc: seal the passwords but leave them in the file")
}
