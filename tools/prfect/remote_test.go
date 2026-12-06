package main

import (
	"net/http"
	"net/url"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// A Touch ID approver forwarded in from another Mac (prfect rex approve
// --host) means you're at that Mac: this machine's own vault app, whose
// prompt would go to a screen nobody's looking at, steps aside until the
// forward goes, and the snapshot says who's in control.
func TestForwardedApproverTakesOverFromTheVault(t *testing.T) {
	r := newDaemonRig(t)
	r.env(t, "session:v")
	r.d.mu.Lock()
	r.d.vault = &macVault{ids: map[int64]bool{7: true}, seen: time.Now()}
	r.d.mu.Unlock()
	if !r.d.vaultHas(7) {
		t.Fatal("the vault should answer with no approver forwarded")
	}

	set := func(forwarded bool, allowed bool) {
		r.d.mu.Lock()
		r.d.approverID = approverIdentity{Pub: "far-key", Label: "media-m1"}
		r.d.forwarded = forwarded
		r.d.allowed["far-key"] = allowed
		r.d.mu.Unlock()
	}

	// Forwarded, but your tab hasn't allowed it: nothing changes.
	set(true, false)
	if !r.d.vaultHas(7) {
		t.Fatal("an approver the tab hasn't allowed mustn't take over")
	}
	if st := r.d.snapshot("", 0); st.ControlledFrom != "" {
		t.Fatalf("controlled from %q before it's allowed", st.ControlledFrom)
	}

	// Forwarded and allowed: requests go to that Mac.
	set(true, true)
	if r.d.vaultHas(7) {
		t.Fatal("the vault should step aside for a forwarded approver")
	}
	st := r.d.snapshot("", 0)
	if st.ControlledFrom != "media-m1" || len(st.Vault) != 0 || st.approvedBy() != "Touch ID on media-m1" {
		t.Fatalf("snapshot: controlled=%q vault=%v by=%q", st.ControlledFrom, st.Vault, st.approvedBy())
	}

	// This Mac's own approver (it has Touch ID): its vault answers.
	set(false, true)
	if !r.d.vaultHas(7) {
		t.Fatal("a local approver shouldn't push the vault aside")
	}
	if st := r.d.snapshot("", 0); st.ControlledFrom != "" {
		t.Fatalf("controlled from %q with a local approver", st.ControlledFrom)
	}
}

// gh's background update check (api.github.com/repos/cli/cli) carries the
// placeholder, so it would ask you for a cli/cli token from a pane that
// never asked: off for any GH_TOKEN, not only a GitHub App's.
func TestEnvSilencesGhUpdateCheckForAPlainToken(t *testing.T) {
	r := newDaemonRig(t)
	env := r.env(t, "session:g")
	if env["GH_TOKEN"] == "" {
		t.Fatalf("the rig's credential should own GH_TOKEN: %v", env)
	}
	if env["GH_NO_UPDATE_NOTIFIER"] != "1" {
		t.Fatalf("GH_NO_UPDATE_NOTIFIER missing: %v", env)
	}
}

// Inside a prfect pane, prfect's own release check goes direct: through
// the broker it would ask you to lend a GitHub credential for nothing.
// (Other proxies still apply: http.ProxyFromEnvironment reads them once a
// process, so that half isn't testable here.)
func TestReleaseClientSkipsPrfectsProxy(t *testing.T) {
	req, _ := newGet("https://api.github.com/repos/vanpelt/sparky/releases")
	proxy := releaseTransportProxy(t)
	for _, v := range []string{"PRFECT_SESSION", "PRFECT_BROKER"} {
		t.Setenv("PRFECT_SESSION", "")
		t.Setenv("PRFECT_BROKER", "")
		t.Setenv(v, "x")
		if u, err := proxy(req); u != nil || err != nil {
			t.Fatalf("%s set: proxied to %v (%v)", v, u, err)
		}
	}
}

func TestRemoteDaemonSock(t *testing.T) {
	for in, want := range map[string]string{
		"home-lab-m6":   "home-lab-m6",
		"":              "default",
		"../../etc":     ".._.._etc",
		"a b/c":         "a_b_c",
		"..":            "default",
		"devbox.ts.net": "devbox.ts.net",
	} {
		if got := safeHostName(in); got != want {
			t.Errorf("safeHostName(%q) = %q, want %q", in, got, want)
		}
	}
	old := daemonHost
	t.Cleanup(func() { daemonHost = old })
	daemonHost = "home-lab-m6"
	if got := daemonSock(); filepath.Base(filepath.Dir(got)) != "home-lab-m6" || !strings.HasSuffix(got, "prfectd.sock") {
		t.Fatalf("--host should point at the forwarded socket: %s", got)
	}
}

func newGet(u string) (*http.Request, error) { return http.NewRequest("GET", u, nil) }

func releaseTransportProxy(t *testing.T) func(*http.Request) (*url.URL, error) {
	t.Helper()
	tr, ok := releaseClient.Transport.(*http.Transport)
	if !ok || tr.Proxy == nil {
		t.Fatal("releaseClient should have a transport with a proxy func")
	}
	return tr.Proxy
}
