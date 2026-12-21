package main

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

// An expired gcloud login: Google refuses the refresh, prfectd says to sign
// in again, and forgets it once a token comes back.
func TestHealthGoogleReauth(t *testing.T) {
	g := newFakeGoogle(t)
	d := newDaemon("http://x", nil, "")
	d.mem = loadMemory("")
	expired := googleCred(t, strings.Replace(userADC, "1//real-refresh", "1//expired", 1))
	p, _ := newCredProxy([]*credential{expired}, time.Time{})
	p.upstream, p.onResult = g.transport(), d.credResult
	if _, err := p.googleToken(context.Background(), expired, nil, ""); err == nil {
		t.Fatal("the expired login got a token")
	}
	hs := d.mem.health()
	if len(hs) != 1 || hs[0].ID != 4 || hs[0].Fix != "relogin" || !strings.Contains(hs[0].Problem, "invalid_grant") {
		t.Fatalf("health: %+v", hs)
	}
	if st := d.snapshot("", 5); len(st.Health) != 1 || !st.Classifying {
		t.Fatalf("snapshot: %+v", st.Health)
	}
	// prfect relogin sealed a new one; it works.
	fresh := googleCred(t, userADC)
	if _, err := p.googleToken(context.Background(), fresh, nil, ""); err != nil {
		t.Fatal(err)
	}
	if hs := d.mem.health(); len(hs) != 0 {
		t.Fatalf("still unwell after it worked: %+v", hs)
	}
}

func TestDiagnose(t *testing.T) {
	sa := googleCred(t, (&fakeGoogle{key: mustRSA(t)}).saJSON())
	if h := diagnose(sa, errString("Google refused the token: invalid_grant (400)")); h.Fix != "" || !strings.Contains(h.Hint, "service account") {
		t.Errorf("a service account can't be signed in again: %+v", h)
	}
	gh := &credential{id: 7, name: "GitHub", Secret: "gho_abc"}
	if h := diagnose(gh, errString("api.github.com answered 401")); h.Fix != "relogin" {
		t.Errorf("a gh login: %+v", h)
	}
	other := &credential{id: 8, name: "Linear", Secret: "lin_api_x"}
	if h := diagnose(other, errString("api.linear.app answered 401")); h.Fix != "" || !strings.Contains(h.Hint, "Add it again") {
		t.Errorf("anything else: %+v", h)
	}
}

// A 401 from GitHub for a lent token is noticed; the next 200 clears it.
func TestHealthFromResponses(t *testing.T) {
	status := http.StatusUnauthorized
	up := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(status) }))
	defer up.Close()
	r := newBrokerRigWith(t, up, func(port string) []catalogEntry {
		return []catalogEntry{{ID: 7, Name: "GitHub", Hosts: []string{"api.github.com:" + port}, Env: "GH_TOKEN", Prefix: "gho_"}}
	})
	r.tab.secret = "gho_revoked"
	d := newDaemon("http://x", nil, "")
	d.mem = loadMemory("")
	r.b.proxy.onResult = d.credResult
	c := r.client("rex-01a2")
	auth := map[string]string{"Authorization": "token " + r.ph(7)}
	r.get(t, c, "api.github.com", "/repos/acme/app", auth)
	if hs := d.mem.health(); len(hs) != 1 || hs[0].Fix != "relogin" {
		t.Fatalf("a 401 wasn't noticed: %+v", hs)
	}
	status = http.StatusOK
	r.get(t, c, "api.github.com", "/repos/acme/app", auth)
	if hs := d.mem.health(); len(hs) != 0 {
		t.Fatalf("a 200 didn't clear it: %+v", hs)
	}
}

func TestFindEntry(t *testing.T) {
	cat := []catalogEntry{{ID: 3, Name: "GitHub"}, {ID: 9, Name: "Google (me)"}, {ID: 12, Name: "Google (work)"}}
	if e, err := findEntry(cat, "#9"); err != nil || e.ID != 9 {
		t.Errorf("#9: %+v %v", e, err)
	}
	if e, err := findEntry(cat, "github"); err != nil || e.ID != 3 {
		t.Errorf("github: %+v %v", e, err)
	}
	if _, err := findEntry(cat, "google"); err == nil || !strings.Contains(err.Error(), "#9 Google (me)") {
		t.Errorf("an ambiguous name should list the choices: %v", err)
	}
}

type errString string

func (e errString) Error() string { return string(e) }

func mustRSA(t *testing.T) *rsa.PrivateKey {
	k, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	return k
}
