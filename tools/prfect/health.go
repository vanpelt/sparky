package main

// Credentials that stop working, and signing in again.
//
// Some credentials don't last: a gcloud login is good for as long as your
// organization's session length (often 12–16 hours) before Google wants
// you to sign in again (invalid_grant, invalid_rapt), and a gh login can be
// revoked. prfectd notices when a service refuses one it lent, keeps that
// with what to do about it (memory.go: health), and clears it the next
// time the credential works.
//
//	prfect relogin google      signs in again (gcloud opens your browser),
//	                           seals the new login in place of the old one,
//	                           and removes the copy gcloud wrote
//
// A new session that will likely want an expired credential (classify.go:
// needsClassifier) says so when it starts, not when an agent hits it.

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"maps"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/spf13/cobra"
)

// credResult hears from the proxy whether a lent credential worked.
func (d *daemon) credResult(c *credential, err error) {
	if d.mem == nil {
		return
	}
	if err == nil {
		if d.mem.well(c.id) {
			d.logf(true, "%s works again", c.name)
			d.notify()
		}
		return
	}
	h := diagnose(c, err)
	h.Since = d.now()
	if d.mem.sick(h) {
		d.logf(false, "%s stopped working: %s", c.name, h.Hint)
		d.notify()
	}
}

// diagnose says what a refusal means, and whether relogin can fix it.
func diagnose(c *credential, err error) credHealth {
	h := credHealth{ID: c.id, Name: c.name, Problem: err.Error()}
	msg := strings.ToLower(err.Error())
	switch {
	case c.Sign == signGoogle && c.google != nil && c.google.Type != "service_account" &&
		(strings.Contains(msg, "invalid_grant") || strings.Contains(msg, "invalid_rapt") || strings.Contains(msg, "reauth")):
		h.Fix, h.Hint = "relogin", "its gcloud login expired: sign in again"
	case c.Sign == signGoogle && c.google != nil && c.google.Type == "service_account":
		h.Hint = "Google refused the service account's key: it was disabled, deleted or replaced. Add a new key"
	case c.Sign == signOAuth && (strings.Contains(msg, "invalid_grant") || strings.Contains(msg, "bad_refresh_token") || strings.Contains(msg, "invalid_client")):
		h.Fix, h.Hint = "relogin", "its login expired or was revoked: sign in again"
	case strings.HasPrefix(c.Secret, "gho_"):
		h.Fix, h.Hint = "relogin", "GitHub no longer accepts your gh login: sign in again"
	default:
		h.Hint = "the service refused it (" + err.Error() + "): it may have been revoked. Add it again"
	}
	return h
}

// relogin signs in again for a credential, and replaces it in the vault.
func reloginCommand() *cobra.Command {
	var keepFile, expiring bool
	c := &cobra.Command{
		Use:     "relogin <credential>",
		GroupID: "vault",
		Short:   "Sign in again for a credential whose login expired, and replace it in the vault",
		Long: `Sign in again for a credential whose login expired, and seal the new one in
its place. You do the signing in; prfect knows how to start it and what to do
with the result.

  Google (a gcloud login)   gcloud auth application-default login opens your
                            browser; the new login is sealed with the old one's
                            name and project, and the file gcloud wrote is
                            removed (--keep-file keeps it)
  GitHub (your gh login)    gh auth login --web; the new token moves in as
                            with prfect add github --from-gh
  OAuth (an MCP server…)    prfect add oauth signs in again, in your browser

prfectd says which credentials need it (prfect daemon status, the prfect app).
The old item stays in your vault, hidden from sessions: your tab can delete it.`,
		Example: `  prfect relogin google
  prfect relogin github --expiring
  prfect relogin '#12'`,
		Args: cobra.ExactArgs(1),
		Run: func(_ *cobra.Command, args []string) {
			out, err := daemonCall("GET", "/v1/status", nil)
			if err != nil {
				log.Fatal(err)
			}
			var st daemonSnapshot
			if err := json.Unmarshal(out, &st); err != nil {
				log.Fatal(err)
			}
			e, err := findEntry(st.Catalog, args[0])
			if err != nil {
				log.Fatal(err)
			}
			self, _ := os.Executable()
			k := &known{catalogEntry: e}
			if expiring && !k.isGitHubToken() {
				log.Fatal("--expiring applies to personal GitHub credentials")
			}
			switch {
			case e.Sign == signGoogle:
				reloginGoogle(self, e, keepFile)
			case k.isGitHubToken():
				reloginGitHub(self, e, expiring || e.Sign == signOAuth)
			case e.Sign == signOAuth:
				reloginOAuth(self, e)
			default:
				log.Fatalf("prfect can't sign in for %s by itself: add it again with prfect add … --replaces %d", e.Name, e.ID)
			}
		},
	}
	c.Flags().BoolVar(&expiring, "expiring", false, "github: request a rotating gh login and require refresh support")
	c.Flags().BoolVar(&keepFile, "keep-file", false, "google: keep the file gcloud writes (by default it's removed once sealed)")
	return c
}

// findEntry finds a catalog entry by #id, exact name, or a word of it.
func findEntry(cat []catalogEntry, q string) (catalogEntry, error) {
	if n, err := strconv.ParseInt(strings.TrimPrefix(q, "#"), 10, 64); err == nil {
		for _, e := range cat {
			if e.ID == n {
				return e, nil
			}
		}
	}
	var hits []catalogEntry
	for _, e := range cat {
		if strings.EqualFold(e.Name, q) {
			return e, nil
		}
		if strings.Contains(strings.ToLower(e.Name), strings.ToLower(q)) {
			hits = append(hits, e)
		}
	}
	switch len(hits) {
	case 1:
		return hits[0], nil
	case 0:
		return catalogEntry{}, fmt.Errorf("no credential matches %q", q)
	}
	var names []string
	for _, h := range hits {
		names = append(names, fmt.Sprintf("#%d %s", h.ID, h.Name))
	}
	return catalogEntry{}, fmt.Errorf("%q matches %s: say which, by number", q, strings.Join(names, ", "))
}

func reloginGoogle(self string, e catalogEntry, keepFile bool) {
	gcloud, err := exec.LookPath("gcloud")
	if err != nil {
		log.Fatal("gcloud isn't installed: https://cloud.google.com/sdk/docs/install")
	}
	notef("Signing in to Google for %s: gcloud opens your browser.", boldStyle.Render(e.Name))
	login := exec.Command(gcloud, "auth", "application-default", "login", "--quiet")
	login.Stdin, login.Stdout, login.Stderr = os.Stdin, os.Stderr, os.Stderr
	if err := login.Run(); err != nil {
		log.Fatalf("gcloud didn't sign in: %v", err)
	}
	args := []string{"add", "google", "--from-gcloud", "--name", e.Name, "--replaces", strconv.FormatInt(e.ID, 10)}
	if e.Project != "" {
		args = append(args, "--project", e.Project)
	}
	add := exec.Command(self, args...)
	add.Stdout, add.Stderr = os.Stdout, os.Stderr
	add.Env = append(os.Environ(), "PRFECT_QUIET_FILE_WARNING=1")
	if err := add.Run(); err != nil {
		log.Fatalf("the new login wasn't sealed: %v", err)
	}
	if keepFile {
		warnf("%s still holds the new login (--keep-file).", tildePath(adcPath()))
		return
	}
	if err := os.Remove(adcPath()); err != nil && !errors.Is(err, os.ErrNotExist) {
		warnf("couldn't remove %s: %v", tildePath(adcPath()), err)
		return
	}
	okf("removed %s: the login is only in your vault now", tildePath(adcPath()))
}

// adcPath is where gcloud writes application default credentials.
func adcPath() string {
	dir := os.Getenv("CLOUDSDK_CONFIG")
	if dir == "" {
		home, _ := os.UserHomeDir()
		dir = filepath.Join(home, ".config", "gcloud")
	}
	return filepath.Join(dir, "application_default_credentials.json")
}

func reloginGitHub(self string, e catalogEntry, expiring bool) {
	gh, err := exec.LookPath("gh")
	if err != nil {
		log.Fatal("gh isn't installed: https://cli.github.com")
	}
	notef("Signing in to GitHub for %s: gh opens your browser.", boldStyle.Render(e.Name))
	login := exec.Command(gh, "auth", "login", "--web", "--hostname", "github.com", "--git-protocol", "https")
	if expiring {
		login.Args = append(login.Args, "--expiring")
	}
	login.Stdin, login.Stdout, login.Stderr = os.Stdin, os.Stderr, os.Stderr
	// gh holds a placeholder: its own login, not prfect's proxy.
	login.Env = ghEnv()
	if err := login.Run(); err != nil {
		log.Fatalf("gh didn't sign in: %v", err)
	}
	add := exec.Command(self, "add", "github", "--from-gh", "--name", e.Name, "--replaces", strconv.FormatInt(e.ID, 10))
	if e.RequireApproval {
		add.Args = append(add.Args, "--require-approval")
	}
	add.Args = append(add.Args, allowArgs(e.Allow)...)
	if expiring {
		add.Args = append(add.Args, "--expiring")
	}
	add.Stdout, add.Stderr = os.Stdout, os.Stderr
	if err := add.Run(); err != nil {
		log.Fatalf("GitHub credential transfer did not finish: %v", err)
	}
}

func withoutEnv(env []string, names ...string) []string {
	var out []string
	for _, kv := range env {
		k, _, _ := strings.Cut(kv, "=")
		drop := false
		for _, n := range names {
			drop = drop || k == n
		}
		if !drop {
			out = append(out, kv)
		}
	}
	return out
}

// memoryView is what prfectd remembers, as `prfect classify --memory` and
// the app show it.
type memoryView struct {
	Links    map[string]map[string]time.Time `json:"repo_links"`
	Health   []credHealth                    `json:"health"`
	Sessions []sessionRec                    `json:"sessions"` // the last ones, newest first
}

func (d *daemon) memoryRoutes(mux *http.ServeMux) {
	mux.HandleFunc("GET /v1/memory", func(w http.ResponseWriter, r *http.Request) {
		m := d.mem
		v := memoryView{Links: map[string]map[string]time.Time{}, Health: m.health()}
		if m != nil {
			m.mu.Lock()
			for src, others := range m.Links {
				v.Links[src] = maps.Clone(others)
			}
			for i := len(m.Sessions) - 1; i >= 0 && len(v.Sessions) < 20; i-- {
				v.Sessions = append(v.Sessions, *m.Sessions[i])
			}
			m.mu.Unlock()
		}
		json.NewEncoder(w).Encode(v)
	})
	// Forget a repository link (other "": every one from source).
	mux.HandleFunc("POST /v1/memory/forget", func(w http.ResponseWriter, r *http.Request) {
		var q struct{ Source, Other string }
		json.NewDecoder(io.LimitReader(r.Body, 1<<16)).Decode(&q)
		if !d.mem.unlink(q.Source, q.Other) {
			http.Error(w, "prfectd doesn't remember that", http.StatusNotFound)
			return
		}
		d.logf(true, "forgot: sessions from %s ask again before reaching %s", q.Source, cmpStr(q.Other, "other repositories"))
		d.notify()
		w.WriteHeader(http.StatusNoContent)
	})
}
