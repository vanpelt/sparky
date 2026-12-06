package main

import (
	"cmp"
	"encoding/base64"
	"log"
	"net/url"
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
	moveFileEntries(server, "netrc", path, parseNetrc, only, keep)
}

// moveFileEntries seals each host's password from a credentials file
// (.netrc, .git-credentials), then leaves a stand-in in its place and
// records the move. Entries already holding one are skipped.
func moveFileEntries(server, kind, path string, parse func([]byte) []netrcEntry, only []string, keep bool) {
	b, err := os.ReadFile(path)
	if err != nil {
		log.Fatalf("no %s to move: %v", tildePath(path), err)
	}
	defer clear(b)
	entries := slices.DeleteFunc(parse(b), func(e netrcEntry) bool { return isStandIn(e.Password) })
	if len(only) > 0 {
		entries = slices.DeleteFunc(entries, func(e netrcEntry) bool { return !slices.Contains(only, e.Host) })
	}
	if len(entries) == 0 {
		log.Fatalf("%s has no passwords to move (moved ones hold %s…)", tildePath(path), standIn)
	}
	var sealed []netrcEntry
	var moves []movedSecret
	for _, e := range entries {
		title, cred := netrcCredential(e)
		m := newMove(kind, path, e.Host)
		m.StandIn, m.Count = standInFor(e.Password), 1
		if h, _ := cred["header"].(string); strings.HasPrefix(h, "Authorization: Basic") {
			m.Encoding = "basic"
		}
		if !keep {
			cred["from"] = origins([]movedSecret{m})
		}
		id, err := sealCredential(server, title, cred)
		if err != nil {
			warnf("%s: %v (left in %s)", e.Host, err, tildePath(path))
			continue
		}
		okf("sealed %s as #%d: sent only to %s, as %s", boldStyle.Render(title), id, strings.Join(cred["hosts"].([]string), ", "), authKind(cred))
		m.Credential, m.Name = id, title
		sealed, moves = append(sealed, e), append(moves, m)
	}
	if len(sealed) == 0 {
		os.Exit(1)
	}
	if keep {
		warnf("%s still has them (--keep): anything running as you can read it.", tildePath(path))
	} else {
		rest := withStandIns(b, sealed)
		defer clear(rest)
		if err := writeFileAtomic(path, rest, 0o600); err != nil {
			log.Fatalf("sealed, but couldn't rewrite %s: %v: replace those passwords yourself", tildePath(path), err)
		}
		if err := recordMoves(moves...); err != nil {
			warnf("couldn't record the moves in %s: %v", tildePath(movedPath()), err)
		}
		okf("left %s in %s: tools still send Basic auth, and prfect fills in the real %s", map[bool]string{true: "a placeholder", false: "placeholders"}[len(sealed) == 1], tildePath(path), map[bool]string{true: "one", false: "ones"}[len(sealed) == 1])
	}
	notef("%s", dimStyle.Render("  In a session (prfect rex up) each request to those hosts asks you first, as any credential does."))
	refreshDaemonCatalog()
}

// parseGitCredentials reads git's store helper file: one URL a line,
// https://login:password@host, the password percent-encoded.
func parseGitCredentials(b []byte) []netrcEntry {
	var out []netrcEntry
	off := 0
	for _, line := range strings.SplitAfter(string(b), "\n") {
		start := off
		off += len(line)
		raw := strings.TrimRight(line, "\r\n")
		u, err := url.Parse(raw)
		if err != nil || u.User == nil || u.Host == "" {
			continue
		}
		pw, ok := u.User.Password()
		if !ok || pw == "" {
			continue
		}
		// The password's bytes as written: between the first ":" after the
		// scheme's "//" and the last "@" before the host.
		at := strings.LastIndex(raw, "@")
		auth := strings.Index(raw, "//") + 2
		colon := strings.Index(raw[auth:at], ":")
		if at < 0 || colon < 0 {
			continue
		}
		out = append(out, netrcEntry{Host: strings.ToLower(u.Host), Login: u.User.Username(), Password: pw,
			start: start, end: off, pwStart: start + auth + colon + 1, pwEnd: start + at})
	}
	return out
}

func addGitCredentials(server string, only []string, keep bool) {
	home, _ := os.UserHomeDir()
	moveFileEntries(server, "git-credentials", filepath.Join(home, ".git-credentials"), parseGitCredentials, only, keep)
}

func addNetrcFlags(c *cobra.Command) (only *[]string, keep *bool) {
	return c.Flags().StringSlice("host", nil, "netrc, git-credentials: move only this host's entry (repeatable)"),
		c.Flags().Bool("keep", false, "seal it, but leave the original where it was (no placeholder)")
}

func authKind(cred map[string]any) string {
	if h, _ := cred["header"].(string); strings.HasPrefix(h, "Authorization: Basic") {
		return "HTTP Basic auth"
	}
	return "a bearer token"
}
