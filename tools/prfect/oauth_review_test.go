package main

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"
)

func TestOAuthAuditOmitsSensitiveURLs(t *testing.T) {
	home := t.TempDir()
	config := `{"mcpServers":{"user":{"url":"https://alice:private@example.test/mcp"},"query":{"url":"https://example.test/mcp?key=private"},"fragment":{"url":"https://example.test/mcp#private"}}}`
	if err := os.WriteFile(filepath.Join(home, ".claude.json"), []byte(config), 0600); err != nil {
		t.Fatal(err)
	}
	findings := auditMCP(home)
	if len(findings) != 3 {
		t.Fatalf("got %d findings", len(findings))
	}
	for _, f := range findings {
		b, _ := json.Marshal(f)
		if f.Move != "" || f.Lends || strings.Contains(string(b), "private") || strings.Contains(string(b), "alice") {
			t.Fatal("sensitive URL leaked or offered for transfer")
		}
	}
}

func TestOAuthLegacyOnlyOnAbsence(t *testing.T) {
	for _, body := range []string{"", `{"issuer":"https://wrong.test"}`, `{`, "error"} {
		t.Run(body, func(t *testing.T) {
			f := newFakeOAuth(t)
			f.srv.Config.Handler = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.URL.Path == "/.well-known/oauth-authorization-server" && body != "" {
					if body == "error" {
						w.WriteHeader(500)
					}
					w.Write([]byte(body))
					return
				}
				http.NotFound(w, r)
			})
			d, err := discoverOAuth(t.Context(), oauthHTTP, "https://mcp.example.test/mcp")
			if body == "" {
				if err != nil || !d.Legacy {
					t.Fatal("missing fallback", err)
				}
			} else if err == nil {
				t.Fatal("ignored invalid metadata")
			}
		})
	}
	for _, endpoint := range []string{"://invalid", "http://example.test/register"} {
		d := &oauthDiscovery{AS: asMeta{RegistrationEndpoint: endpoint}}
		if _, err := registerOAuth(t.Context(), nil, d, "", "", false, oauthClient{}); err == nil {
			t.Fatal("invalid registration URL")
		}
	}
}

func TestOAuthManualRelogin(t *testing.T) {
	e := catalogEntry{ID: 5, Name: "test", OAuth: &oauthSpec{ClientID: "manual-id", Scope: "read write", Registration: "manual", AuthMethod: "client_secret_post", ClientSecret: "never-on-command-line"}}
	args := oauthReloginArgs(e, "https://example.test")
	if !slices.Equal(args, []string{"add", "oauth", "https://example.test", "--name", "test", "--replaces", "5", "--scope", "read write", "--client-id", "manual-id", "--client-secret"}) {
		t.Fatal("manual settings not preserved")
	}
	e.OAuth.Registration = "dynamic"
	if slices.Contains(oauthReloginArgs(e, "https://example.test"), "--client-id") {
		t.Fatal("reused a dynamic client")
	}
}

func TestOAuthSeparateProxies(t *testing.T) {
	f := newFakeOAuth(t)
	f.rotate = true
	p, c := oauthCredFor(t, f)
	q, err := newCredProxy([]*credential{c}, time.Time{})
	if err != nil {
		t.Fatal(err)
	}
	q.upstream = f.transport()
	p.oauthClaims = t.TempDir()
	q.oauthClaims = p.oauthClaims
	began, finish := make(chan struct{}), make(chan struct{})
	p.onRotate = func(*credential, string) { close(began); <-finish }
	done := make(chan error, 1)
	go func() { _, err := p.oauthToken(t.Context(), c); done <- err }()
	select {
	case <-began:
	case err := <-done:
		t.Fatal("returned before sealing", err)
	case <-time.After(3 * time.Second):
		t.Fatal("no rotation")
	}
	_, during := q.oauthToken(t.Context(), c)
	close(finish)
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	_, after := q.oauthToken(t.Context(), c)
	if during == nil || after == nil || f.refreshes.Load() != 1 {
		t.Fatal("another proxy reused the grant")
	}
}

func TestOAuthStandalone401AndIndependentAuth(t *testing.T) {
	f := newFakeOAuth(t)
	p, c := oauthCredFor(t, f)
	request := func(auth string) int {
		r := httptest.NewRequest("GET", "https://mcp.example.test/mcp", nil)
		if auth != "" {
			r.Header.Set("Authorization", auth)
		}
		w := httptest.NewRecorder()
		p.reverse("https", "mcp.example.test", []*credential{c}).ServeHTTP(w, r)
		return w.Code
	}
	if request("Bearer own") != 401 || f.refreshes.Load() != 0 {
		t.Fatal("used vault for independent authorization")
	}
	if request("") != 200 {
		t.Fatal("first refresh")
	}
	f.mu.Lock()
	clear(f.access)
	f.mu.Unlock()
	if request("") != 401 || request("") != 200 || f.refreshes.Load() != 2 {
		t.Fatal("401 did not refresh without a listener")
	}
}
