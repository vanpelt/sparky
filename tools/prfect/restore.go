package main

// prfect restore: the move, backwards. Each record in moved.json says where
// a secret was and what stand-in was left there; restore opens the vault
// item through your tab (as download does), turns it back into what was
// there (encoding), and swaps the stand-in for it. A place that no longer
// holds that stand-in is left alone: you changed it since. The vault item
// stays: restoring only puts a copy back.

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"net/url"
	"os"
	"os/exec"
	"regexp"
	"slices"
	"strconv"
	"strings"

	"github.com/spf13/cobra"
)

func restoreCommand() *cobra.Command {
	c := &cobra.Command{
		Use:   "restore [<vault id> | <place>]...",
		Short: "Put secrets you moved into prfect back where they were",
		Long: `Undo prfect add's moves: put the real secret back where prfect left a
placeholder (a shell startup file, ~/.netrc, ~/.git-credentials, gh's
keychain item or hosts.yml, git's stored login). The secret comes from the
vault, through your open prfect tab, which asks you first.

Name what to restore by vault id, or by a place (~/.netrc, a variable such
as OPENAI_API_KEY, a host, gh, git); --all restores everything. With no
arguments it lists what was moved. The vault keeps its copy either way.

Once restored, the secret is back where anything running as you can read
it: prfect audit lists it again.`,
		Example: `  prfect restore
  prfect restore OPENAI_API_KEY
  prfect restore ~/.netrc
  prfect restore --all`,
		GroupID: "vault",
	}
	server := serverFlag(c)
	all := c.Flags().Bool("all", false, "restore every move recorded on this machine")
	dry := c.Flags().Bool("dry-run", false, "say what would be put back, and change nothing")
	asJSON := c.Flags().Bool("json", false, "list the moves as JSON (with no arguments)")
	browser := c.Flags().Bool("browser", true, "open prfect in your browser if no tab is open")
	c.Run = func(_ *cobra.Command, args []string) {
		moves, err := loadMoved()
		if err != nil {
			log.Fatalf("%s: %v", tildePath(movedPath()), err)
		}
		if len(args) == 0 && !*all {
			listMoves(moves, *asJSON)
			return
		}
		pick := moves
		if !*all {
			pick = slices.DeleteFunc(slices.Clone(moves), func(m movedSecret) bool { return !m.matches(args) })
		}
		if len(pick) == 0 {
			log.Fatalf("nothing recorded matches %s: prfect restore lists what was moved", strings.Join(args, " "))
		}
		if *dry {
			for _, m := range pick {
				notef("would put #%d %s back in %s", m.Credential, m.Name, m.where())
			}
			return
		}
		done := restoreMoves(strings.TrimRight(*server, "/"), pick, *browser)
		left := slices.DeleteFunc(moves, func(m movedSecret) bool {
			return slices.ContainsFunc(done, func(d movedSecret) bool { return d.sameAs(m) })
		})
		if err := writeMoved(left); err != nil {
			warnf("couldn't update %s: %v", tildePath(movedPath()), err)
		}
		if len(done) < len(pick) {
			os.Exit(1)
		}
	}
	return c
}

func listMoves(moves []movedSecret, asJSON bool) {
	if asJSON {
		if moves == nil {
			moves = []movedSecret{}
		}
		json.NewEncoder(os.Stdout).Encode(map[string]any{"moved": moves})
		return
	}
	if len(moves) == 0 {
		notef("Nothing moved into prfect on this machine.")
		return
	}
	for _, m := range moves {
		fmt.Printf("#%-5d %-28s %s  %s\n", m.Credential, m.Name, m.where(), dimStyle.Render(m.At.Local().Format("2006-01-02")))
	}
	notef("%s", dimStyle.Render("prfect restore <id or place> puts one back; --all puts back everything."))
}

// matches says whether a restore argument names this move: its vault id,
// file, variable, host, or a tool (gh, git).
func (m movedSecret) matches(args []string) bool {
	for _, a := range args {
		if id, err := strconv.ParseInt(strings.TrimPrefix(a, "#"), 10, 64); err == nil && id == m.Credential {
			return true
		}
		switch strings.ToLower(a) {
		case "gh":
			if strings.HasPrefix(m.Kind, "gh-") {
				return true
			}
		case "git":
			if m.Kind == "git-helper" || m.Kind == "git-credentials" {
				return true
			}
		}
		if a == m.Key || a == m.Service || a == m.Path || tildePath(a) == m.Path || strings.EqualFold(a, m.Name) {
			return true
		}
	}
	return false
}

func (m movedSecret) sameAs(o movedSecret) bool {
	return m.Credential == o.Credential && m.Kind == o.Kind && m.Path == o.Path && m.Key == o.Key && m.Service == o.Service && m.At.Equal(o.At)
}

func writeMoved(all []movedSecret) error {
	movedMu.Lock()
	defer movedMu.Unlock()
	if all == nil {
		all = []movedSecret{}
	}
	b, _ := json.MarshalIndent(all, "", "  ")
	return writeFileAtomic(movedPath(), append(b, '\n'), 0o600)
}

// restoreMoves opens each vault item once, through the tab, and puts it
// back everywhere it was moved from. It returns the moves it undid.
func restoreMoves(server string, moves []movedSecret, browser bool) []movedSecret {
	var ids []int64
	for _, m := range moves {
		if !slices.Contains(ids, m.Credential) {
			ids = append(ids, m.Credential)
		}
	}
	argv := []string{"prfect", "restore"}
	for _, id := range ids {
		argv = append(argv, strconv.FormatInt(id, 10))
	}
	link, err := startPairing(server, strings.Join(argv, " "), ids, browser)
	if err != nil {
		log.Fatal(err)
	}
	defer link.close()
	var done []movedSecret
	for _, id := range ids {
		meta, content, err := link.open(id)
		if err != nil {
			if !isItemErr(err) {
				log.Fatal(err)
			}
			warnf("#%d: %v", id, err)
			continue
		}
		c, err := parseCredential(id, meta, content)
		clear(content)
		if err != nil {
			warnf("#%d: %v", id, err)
			continue
		}
		for _, m := range moves {
			if m.Credential != id {
				continue
			}
			if err := putBack(m, c.Secret); err != nil {
				warnf("%s: %v", m.where(), err)
				continue
			}
			okf("put %s back in %s", boldStyle.Render(m.Name), m.where())
			done = append(done, m)
		}
		c.Secret = ""
	}
	if len(done) > 0 {
		notef("%s", dimStyle.Render("  The vault keeps its copy. Anything running as you can read these again: prfect audit lists them."))
	}
	return done
}

var errNotThere = errors.New("the placeholder isn't there any more (changed since the move): left as it is")

// putBack swaps m's stand-in for the original, made from the vault's
// secret by m.Encoding.
func putBack(m movedSecret, secret string) error {
	switch m.Kind {
	case "shell":
		// Only on lines that set this variable: two secrets of the same
		// shape leave the same stand-in.
		return rewriteFile(expandTilde(m.Path), func(b []byte) ([]byte, int) {
			name := regexp.MustCompile(`\b` + regexp.QuoteMeta(m.Key) + `\b`)
			lines := bytes.SplitAfter(b, []byte("\n"))
			n := 0
			for i, l := range lines {
				if name.Match(l) && bytes.Contains(l, []byte(m.StandIn)) {
					lines[i] = bytes.ReplaceAll(l, []byte(m.StandIn), []byte(secret))
					n++
				}
			}
			return bytes.Join(lines, nil), n
		})
	case "gh-hosts":
		return rewriteFile(expandTilde(m.Path), func(b []byte) ([]byte, int) {
			return bytes.ReplaceAll(b, []byte(m.StandIn), []byte(secret)), bytes.Count(b, []byte(m.StandIn))
		})
	case "netrc", "git-credentials":
		parse, put := parseNetrc, netrcToken
		if m.Kind == "git-credentials" {
			parse, put = parseGitCredentials, func(pw string) string {
				return strings.TrimPrefix(url.UserPassword("x", pw).String(), "x:")
			}
		}
		return rewriteFile(expandTilde(m.Path), func(b []byte) ([]byte, int) {
			for _, e := range parse(b) {
				if e.Host != m.Key || e.Password != m.StandIn {
					continue
				}
				pw, ok := fromEncoding(m.Encoding, secret, e.Login)
				if !ok {
					return b, 0
				}
				return slices.Concat(b[:e.pwStart], []byte(put(pw)), b[e.pwEnd:]), 1
			}
			return b, 0
		})
	case "gh-keychain":
		tok, encoded, err := ghKeychainToken(m.Key)
		if err != nil {
			return err
		}
		if tok != m.StandIn {
			return errNotThere
		}
		v := secret
		if encoded {
			v = goKeyringPrefix + base64.StdEncoding.EncodeToString([]byte(v))
		}
		return keychainSet(m.Service, m.Key, v)
	case "git-helper":
		user, pw, err := gitCredential(m.Service)
		if err != nil {
			return err
		}
		if pw != m.StandIn {
			return errNotThere
		}
		return gitApprove(m.Service, user, secret)
	}
	return fmt.Errorf("prfect doesn't know how to put back a %s secret", m.Kind)
}

// fromEncoding is the original password from the vault's secret: as is,
// or for "basic" the password in base64(login:password).
func fromEncoding(enc, secret, login string) (string, bool) {
	if enc != "basic" {
		return secret, true
	}
	b, err := base64.StdEncoding.DecodeString(secret)
	if err != nil {
		return "", false
	}
	up := string(b)
	clear(b)
	if login == "" {
		return up, true
	}
	pw, ok := strings.CutPrefix(up, login+":")
	return pw, ok
}

// netrcToken writes a password as .netrc reads it: quoted if it has
// spaces, quotes or backslashes.
func netrcToken(pw string) string {
	if !strings.ContainsAny(pw, " \t\r\n\"\\#") {
		return pw
	}
	return `"` + strings.NewReplacer(`\`, `\\`, `"`, `\"`).Replace(pw) + `"`
}

// rewriteFile applies f, and writes the file only if f changed something.
func rewriteFile(path string, f func([]byte) ([]byte, int)) error {
	b, err := os.ReadFile(path)
	if err != nil {
		return err
	}
	out, n := f(b)
	clear(b)
	if n == 0 {
		return errNotThere
	}
	defer clear(out)
	return writeFileAtomic(path, out, 0o600)
}

// keychainSet updates a generic password item with security's interactive
// mode, so the secret is on its stdin and never on a command line (ps).
func keychainSet(service, account, value string) error {
	q := func(s string) string { return `"` + strings.NewReplacer(`\`, `\\`, `"`, `\"`).Replace(s) + `"` }
	cmd := exec.Command("/usr/bin/security", "-i")
	in := "add-generic-password -U -s " + q(service) + " -a " + q(account) + " -w " + q(value) + "\n"
	cmd.Stdin = strings.NewReader(in)
	out, err := cmd.CombinedOutput()
	in = ""
	if err != nil || bytes.Contains(out, []byte("rror")) {
		return fmt.Errorf("couldn't write the keychain item: %v %s", err, strings.TrimSpace(string(out)))
	}
	return nil
}
