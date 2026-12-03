package main

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

// Every response says no-transform, so Cloudflare doesn't inject its Web
// Analytics beacon into the HTML and the served pages match the attested build.
func TestCacheControlForbidsTransforms(t *testing.T) {
	s := &Server{}
	h := s.securityHeaders(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
	for path, want := range map[string]string{"/": "no-cache", "/how.html": "no-cache", "/build.html": "no-cache", "/build.json": "no-cache", "/app.js": "no-cache", "/api/me": "no-store"} {
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, httptest.NewRequest("GET", path, nil))
		cc := rec.Header().Get("Cache-Control")
		if !strings.Contains(cc, want) || !strings.Contains(cc, "no-transform") {
			t.Errorf("%s: Cache-Control %q, want %s and no-transform", path, cc, want)
		}
	}
}

// No page talks to anyone but this server, the build page included: it gets
// GitHub's signature through the Worker (/build/attestation/<sha>.json).
func TestEveryPageConnectsOnlyToSelf(t *testing.T) {
	s := &Server{}
	h := s.securityHeaders(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
	for _, path := range []string{"/", "/index.html", "/build.html", "/build.js", "/how.html"} {
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, httptest.NewRequest("GET", path, nil))
		if csp := rec.Header().Get("Content-Security-Policy"); !strings.Contains(csp, "connect-src 'self';") {
			t.Errorf("%s: connect-src isn't just 'self': %s", path, csp)
		}
	}
}
