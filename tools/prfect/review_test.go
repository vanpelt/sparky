package main

// Cases from the review of the base-URL work (PR #165).

import (
	"context"
	"encoding/json"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func TestAWSCanonicalQuerySortsByName(t *testing.T) {
	if got := awsCanonicalQuery("a0=2&a=1&b=x&a=0"); got != "a=0&a=1&a0=2&b=x" {
		t.Fatalf("got %q", got)
	}
}

func TestResignAWSKeepsEncodedSlashes(t *testing.T) {
	c := awsCred(t, "")
	r, _ := http.NewRequest("POST", "https://bedrock-runtime.us-east-1.amazonaws.com/model/arn%3Aaws%3Abedrock%3Aus-east-1%3A1%3Ainference-profile%2Fus.anthropic.x/converse", nil)
	r.Header.Set("X-Amz-Date", "20261219T000000Z")
	r.Header.Set("Authorization", "AWS4-HMAC-SHA256 Credential="+c.placeholder+"/20261219/us-east-1/bedrock/aws4_request, SignedHeaders=host;x-amz-date, Signature=00")
	if err := resignAWS(r, c); err != nil {
		t.Fatal(err)
	}
	if got := r.URL.EscapedPath(); !strings.Contains(got, "inference-profile%2Fus.anthropic.x/converse") || strings.Count(got, "/") != 3 {
		t.Fatalf("path %q: the ARN's encoded slash was split", got)
	}
}

func TestAWSPresignedThroughInjectIsRefused(t *testing.T) {
	c := awsCred(t, "")
	p, _ := newCredProxy([]*credential{c}, time.Time{})
	r, _ := http.NewRequest("GET", "https://s3.us-east-1.amazonaws.com/b/k?X-Amz-Credential="+c.placeholder+"%2F20261219%2Fus-east-1%2Fs3%2Faws4_request&X-Amz-Signature=00", nil)
	p.inject(r, []*credential{c})
	if err, _ := r.Context().Value(failKey{}).(error); err == nil || !strings.Contains(err.Error(), "presigned") {
		t.Fatalf("a presigned URL went on: %v", err)
	}
}

func TestGHTargetTrailingDot(t *testing.T) {
	for _, h := range []string{"localhost.", "app.localhost.", "LOCALHOST.:8080"} {
		r := httptest.NewRequest("GET", "/x", nil)
		r.Host = h
		if _, err := ghTarget(r); err == nil {
			t.Errorf("%s: accepted", h)
		}
	}
	r := httptest.NewRequest("GET", "/x", nil)
	r.Host = "api.github.com."
	if h, err := ghTarget(r); err != nil || h != "api.github.com" {
		t.Errorf("api.github.com.: %q %v", h, err)
	}
}

// Closing a gh socket ends connections it already accepted.
func TestGHSocketCloseEndsConnections(t *testing.T) {
	ln, cfg, err := listenGH("test", http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.Write([]byte("ok")) }))
	if err != nil {
		t.Fatal(err)
	}
	sock := ln.Addr().String()
	c := &http.Client{Transport: &http.Transport{DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
		return (&net.Dialer{}).DialContext(ctx, "unix", sock)
	}}}
	if resp, err := c.Get("http://api.github.com/"); err != nil {
		t.Fatal(err)
	} else {
		resp.Body.Close()
	}
	closeGH(ln, cfg)
	// The kept-alive connection is gone too.
	if resp, err := c.Get("http://api.github.com/"); err == nil {
		resp.Body.Close()
		t.Fatal("a kept-alive connection outlived its socket")
	}
}

// A base-URL-only credential isn't added through HTTPS_PROXY, even when
// another credential for the same host is intercepted.
func TestBrokerInterceptOnlyAddsInterceptedCredentials(t *testing.T) {
	off := false
	r := newBrokerRig(t, func(port string) []catalogEntry {
		host := "api.example.test:" + port
		return []catalogEntry{
			{ID: 1, Name: "Proxied", Hosts: []string{host}, Header: "X-Api-Key: {secret}"},
			{ID: 2, Name: "Base only", Hosts: []string{host}, Header: "Authorization: Bearer {secret}", BaseURL: "https://" + host, BaseURLEnv: "B_URL", Intercept: &off},
		}
	})
	code, body := r.get(t, r.client("rex-1"), "api.example.test", "/x", map[string]string{"X-Api-Key": r.ph(1)})
	var echo map[string]string
	json.Unmarshal([]byte(body), &echo)
	if code != 200 || echo["key"] != testSecret || echo["auth"] != "" {
		t.Fatalf("got %d %s: the base-URL-only credential was added through the proxy", code, body)
	}
}

func TestAWSCatalogEntryGetsTheDefaultEnv(t *testing.T) {
	ks, err := validCatalog([]catalogEntry{{ID: 3, Name: "AWS", Hosts: []string{"*.amazonaws.com"}, Sign: signAWS}})
	if err != nil {
		t.Fatal(err)
	}
	if ks[0].Env != "AWS_SECRET_ACCESS_KEY" {
		t.Fatalf("env %q", ks[0].Env)
	}
}

// Google's token endpoint redirecting isn't followed: the refresh token
// would go with it.
func TestGoogleTokenDoesntFollowRedirects(t *testing.T) {
	g := newFakeGoogle(t)
	inner := g.srv.Config.Handler
	g.srv.Config.Handler = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/token" {
			http.Redirect(w, r, "http://evil.test/steal", http.StatusTemporaryRedirect)
			return
		}
		inner.ServeHTTP(w, r)
	})
	c := googleCred(t, userADC)
	p, _ := newCredProxy([]*credential{c}, time.Time{})
	p.upstream = g.transport()
	if _, err := p.googleToken(context.Background(), c, nil, ""); err == nil {
		t.Fatal("followed the redirect to a token")
	}
}

// A credential that changed under the same id gets a new token.
func TestGoogleTokenCacheFollowsTheKey(t *testing.T) {
	g := newFakeGoogle(t)
	a := googleCred(t, userADC)
	b := googleCred(t, strings.Replace(userADC, "1//real-refresh", "1//expired", 1))
	if a.fingerprint() == b.fingerprint() {
		t.Fatal("two keys, one fingerprint")
	}
	p, _ := newCredProxy([]*credential{a}, time.Time{})
	p.upstream = g.transport()
	if _, err := p.googleToken(context.Background(), a, nil, ""); err != nil {
		t.Fatal(err)
	}
	if _, err := p.googleToken(context.Background(), b, nil, ""); err == nil {
		t.Fatal("the other key got the first one's cached token")
	}
}
