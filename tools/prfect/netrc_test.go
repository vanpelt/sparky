package main

import (
	"encoding/base64"
	"encoding/json"
	"strings"
	"testing"
)

const testNetrc = `# work
machine api.example.com login alice password s3cret
machine github.com
  login bob
  password ghp_abc123

default login anonymous password guest

machine nopass.example.com login carol

macdef init
cd /pub
quit

machine "quoted.example.com" login "d d" password "p w\"x"
`

func TestParseNetrc(t *testing.T) {
	es := parseNetrc([]byte(testNetrc))
	want := []netrcEntry{
		{Host: "api.example.com", Login: "alice", Password: "s3cret"},
		{Host: "github.com", Login: "bob", Password: "ghp_abc123"},
		{Host: "quoted.example.com", Login: "d d", Password: `p w"x`},
	}
	if len(es) != len(want) {
		t.Fatalf("got %d entries: %+v", len(es), es)
	}
	for i, w := range want {
		if es[i].Host != w.Host || es[i].Login != w.Login || es[i].Password != w.Password {
			t.Errorf("entry %d: got %+v, want %+v", i, es[i], w)
		}
	}
}

func TestNetrcStandIns(t *testing.T) {
	b := []byte(testNetrc)
	es := parseNetrc(b)
	out := string(withStandIns(b, []netrcEntry{es[0], es[1]}))
	for _, keep := range []string{"# work", "machine api.example.com login alice password prfect_placeholder\n", "  login bob\n  password ghp_prfect_placeholder\n",
		"default login anonymous password guest", "machine nopass.example.com login carol", "macdef init", `password "p w\"x"`} {
		if !strings.Contains(out, keep) {
			t.Errorf("lost %q:\n%s", keep, out)
		}
	}
	for _, gone := range []string{"s3cret", "ghp_abc123"} {
		if strings.Contains(out, gone) {
			t.Errorf("%q is still there:\n%s", gone, out)
		}
	}
	// Tools still read the entries, now with the stand-in.
	left := parseNetrc([]byte(out))
	if len(left) != 3 || !isStandIn(left[0].Password) || !isStandIn(left[1].Password) || left[2].Login != "d d" {
		t.Fatalf("after: %+v", left)
	}
}

func TestNetrcCredentials(t *testing.T) {
	es := parseNetrc([]byte(testNetrc))
	title, c := netrcCredential(es[0])
	if title != "alice@api.example.com" || c["header"] != "Authorization: Basic {secret}" {
		t.Fatalf("basic: %q %+v", title, c)
	}
	if got, _ := base64.StdEncoding.DecodeString(c["secret"].(string)); string(got) != "alice:s3cret" {
		t.Errorf("basic secret: %q", got)
	}
	title, c = netrcCredential(es[1])
	if title != "GitHub (bob)" || c["secret"] != "ghp_abc123" || c["env"] != "GH_TOKEN" {
		t.Errorf("github: %q %+v", title, c)
	}
	// Both pass the checks the broker and the tab make.
	for _, e := range es {
		title, c := netrcCredential(e)
		content, _ := json.Marshal(c)
		if _, err := parseCredential(1, SealMeta{Kind: credentialKind, Name: title}, content); err != nil {
			t.Errorf("%s: %v", e.Host, err)
		}
	}
}

func TestStandInKeepsTheShape(t *testing.T) {
	for secret, want := range map[string]string{
		"ghp_" + strings.Repeat("A", 36):     "ghp_prfect_placeholder" + strings.Repeat("x", 18),
		"sk-proj-abcdefghijklmnopqrstuvwxyz": "sk-proj-prfect_placeholderxxxxxxxx",
		"short":                              "prfect_placeholder",
		"hunter2hunter2hunter2hunter2":       "prfect_placeholderxxxxxxxxxx",
	} {
		got := standInFor(secret)
		if got != want {
			t.Errorf("%q: got %q, want %q", secret, got, want)
		}
		if len(secret) >= len(want) && len(got) != len(secret) {
			t.Errorf("%q: length %d, want %d", secret, len(got), len(secret))
		}
		if !isStandIn(got) || !holdsStandIn("Bearer "+got) {
			t.Errorf("%q isn't recognized", got)
		}
	}
	if isStandIn(newPlaceholder("ghp_x")) {
		t.Error("a session's placeholder is not a stand-in")
	}
}
