package main

import (
	"net"
	"net/http"
	"strings"
)

// This origin holds the code that touches your keys: whoever can run script
// here can ask your passkey for PRF output and unwrap the vault. So the page
// gets the strictest policy it can live with:
//
//   - Only our own files run. No inline script, no eval (WebAssembly is
//     compiled, which 'wasm-unsafe-eval' allows, for SQLite), no other origin.
//   - Trusted Types: no string ever becomes HTML or script.
//   - Nothing can frame us, and we open no window others can reach (COOP).
//   - Fetches go to our own API only, so injected markup couldn't send data anywhere.
const contentSecurityPolicy = "default-src 'none'; " +
	"script-src 'self' 'wasm-unsafe-eval'; " +
	"style-src 'self'; " +
	"img-src 'self' data: blob:; " +
	"connect-src 'self'; " +
	"manifest-src 'self'; " +
	"base-uri 'none'; " +
	"form-action 'none'; " +
	"frame-ancestors 'none'; " +
	"require-trusted-types-for 'script'; " +
	"trusted-types 'none'"

// buildPageConnect is the one exception: /build.html asks GitHub's API whether
// the deploy workflow attested the manifest it checked (web/build.js). Only that
// page gets it; the vault keeps connect-src 'self'. The API answers with
// Access-Control-Allow-Origin: *, and needs no token for a public repo.
const buildPageConnect = "connect-src 'self' https://api.github.com"

func (s *Server) securityHeaders(h http.Handler) http.Handler {
	csp := contentSecurityPolicy
	if s.secure {
		csp += "; upgrade-insecure-requests"
	}
	buildCSP := strings.Replace(csp, "connect-src 'self'", buildPageConnect, 1)
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hd := w.Header()
		if r.URL.Path == "/build.html" {
			hd.Set("Content-Security-Policy", buildCSP)
		} else {
			hd.Set("Content-Security-Policy", csp)
		}
		hd.Set("X-Content-Type-Options", "nosniff")
		hd.Set("X-Frame-Options", "DENY")
		hd.Set("Referrer-Policy", "no-referrer")
		hd.Set("Cross-Origin-Opener-Policy", "same-origin")
		hd.Set("Cross-Origin-Resource-Policy", "same-origin")
		hd.Set("Cross-Origin-Embedder-Policy", "require-corp")
		hd.Set("Permissions-Policy", "camera=(), microphone=(), geolocation=(), payment=(), usb=(), "+
			"publickey-credentials-get=(self), publickey-credentials-create=(self)")
		if s.secure {
			hd.Set("Strict-Transport-Security", "max-age=63072000; includeSubDomains")
		}
		// no-transform: nothing between here and the browser may rewrite a
		// response. Cloudflare honours it and skips injecting its Web Analytics
		// beacon, which otherwise changes the HTML so it no longer matches the
		// attested web build (release/web-build.py check).
		if strings.HasPrefix(r.URL.Path, "/api/") {
			hd.Set("Cache-Control", "no-store, no-transform")
		} else {
			// Pages and scripts: always revalidate, so a deploy is never mixed with
			// a stale cached module (the code here is the security boundary).
			hd.Set("Cache-Control", "no-cache, no-transform")
		}
		h.ServeHTTP(w, r)
	})
}

// trustedIPHeader names a header that carries the client's address, set by a
// proxy in front of us (the Cloudflare Worker sets X-Prfect-Client-IP from
// CF-Connecting-IP). Only enable it when nothing else can reach the server.
var trustedIPHeader string

func clientIP(r *http.Request) string {
	if trustedIPHeader != "" {
		if ip := strings.TrimSpace(r.Header.Get(trustedIPHeader)); net.ParseIP(ip) != nil {
			return ip
		}
	}
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		return r.RemoteAddr
	}
	return host
}
