package main

import (
	"archive/zip"
	"bytes"
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

func infoPlist(v string) []byte {
	return []byte(`<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0"><dict>
<key>CFBundleIdentifier</key><string>sh.cvp.prfect.app</string>
<key>CFBundleShortVersionString</key><string>` + v + `</string>
</dict></plist>`)
}

// fakeApp writes a minimal prfect.app (version v, one marker file) at dir.
func fakeApp(t *testing.T, dir, v, marker string) string {
	t.Helper()
	app := filepath.Join(dir, "prfect.app")
	os.MkdirAll(filepath.Join(app, "Contents", "MacOS"), 0o755)
	os.WriteFile(filepath.Join(app, "Contents", "Info.plist"), infoPlist(v), 0o644)
	os.WriteFile(filepath.Join(app, "Contents", "MacOS", "PrfectApp"), []byte(marker), 0o755)
	return app
}

// fakeAppRelease serves release v with an app zip whose bundle says
// bundleVersion, and stubs the signature and provenance checks.
func fakeAppRelease(t *testing.T, v, bundleVersion string, corrupt bool) {
	t.Helper()
	if runtime.GOOS != "darwin" {
		t.Skip("the app is for macOS")
	}
	var buf bytes.Buffer
	zw := zip.NewWriter(&buf)
	for name, body := range map[string][]byte{
		"prfect.app/Contents/Info.plist":       infoPlist(bundleVersion),
		"prfect.app/Contents/MacOS/PrfectApp":  []byte("new app"),
		"prfect.app/Contents/Resources/prfect": []byte("new prfect"),
	} {
		h := &zip.FileHeader{Name: name, Method: zip.Deflate}
		h.SetMode(0o755)
		w, _ := zw.CreateHeader(h)
		w.Write(body)
	}
	zw.Close()
	archive := buf.Bytes()
	sum := sha256.Sum256(archive)
	if corrupt {
		sum[0] ^= 1
	}
	asset := appAsset(v)
	mux := http.NewServeMux()
	mux.HandleFunc("/dl/prfect-v"+v+"/SHA256SUMS", func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprintf(w, "%x  prfect-%s-macos-universal.zip\n%x  %s\n", sha256.Sum256(nil), v, sum, asset)
	})
	mux.HandleFunc("/dl/prfect-v"+v+"/"+asset, func(w http.ResponseWriter, r *http.Request) { w.Write(archive) })
	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)
	oldDL, oldApp, oldArchive := releaseDownload, verifyApp, verifyArchive
	releaseDownload = srv.URL + "/dl"
	verifyApp = func(string) error { return nil }
	verifyArchive = func(string, string) error { return nil }
	t.Cleanup(func() { releaseDownload, verifyApp, verifyArchive = oldDL, oldApp, oldArchive })
}

func readMarker(t *testing.T, app string) string {
	b, _ := os.ReadFile(filepath.Join(app, "Contents", "MacOS", "PrfectApp"))
	return string(b)
}

func TestUpgradeApp(t *testing.T) {
	fakeAppRelease(t, "0.7.0", "0.7.0", false)
	dir := t.TempDir()
	app := fakeApp(t, dir, "0.6.0", "old app")
	if err := upgradeApp(context.Background(), "0.7.0", app); err != nil {
		t.Fatal(err)
	}
	if got := readMarker(t, app); got != "new app" {
		t.Fatalf("app not replaced: %q", got)
	}
	if v, err := appVersion(app); err != nil || v != "0.7.0" {
		t.Fatalf("version %q %v", v, err)
	}
	if b, _ := os.ReadFile(filepath.Join(app, "Contents", "Resources", "prfect")); string(b) != "new prfect" {
		t.Fatalf("bundled prfect not replaced: %q", b)
	}
	if entries, _ := os.ReadDir(dir); len(entries) != 1 {
		t.Fatalf("leftovers next to the app: %v", entries)
	}
}

// Every way the new bundle can be wrong leaves the old one untouched.
func TestUpgradeAppRefusesAndKeepsTheOldApp(t *testing.T) {
	for name, setup := range map[string]func(t *testing.T){
		"checksum": func(t *testing.T) { fakeAppRelease(t, "0.7.0", "0.7.0", true) },
		"version":  func(t *testing.T) { fakeAppRelease(t, "0.7.0", "0.6.9", false) },
		"signature": func(t *testing.T) {
			fakeAppRelease(t, "0.7.0", "0.7.0", false)
			verifyApp = func(string) error { return errors.New("not signed by team " + releaseTeam) }
		},
		"provenance": func(t *testing.T) {
			fakeAppRelease(t, "0.7.0", "0.7.0", false)
			verifyArchive = func(string, string) error { return errors.New("build provenance check failed") }
		},
	} {
		t.Run(name, func(t *testing.T) {
			setup(t)
			dir := t.TempDir()
			app := fakeApp(t, dir, "0.6.0", "old app")
			if err := upgradeApp(context.Background(), "0.7.0", app); err == nil {
				t.Fatal("upgrade should have failed")
			}
			if got := readMarker(t, app); got != "old app" {
				t.Fatalf("old app changed: %q", got)
			}
			if entries, _ := os.ReadDir(dir); len(entries) != 1 {
				t.Fatalf("leftovers next to the app: %v", entries)
			}
		})
	}
}

func TestCheckAppPath(t *testing.T) {
	if runtime.GOOS != "darwin" {
		t.Skip("the app is for macOS")
	}
	dir := t.TempDir()
	app := fakeApp(t, dir, "0.6.0", "x")
	if got, err := checkAppPath(app + "/"); err != nil || !strings.HasSuffix(got, "prfect.app") {
		t.Fatalf("%q %v", got, err)
	}
	if _, err := checkAppPath(dir); err == nil {
		t.Fatal("a folder that isn't a bundle should be refused")
	}
	if v, err := appVersion(app); err != nil || v != "0.6.0" {
		t.Fatalf("appVersion = %q, %v", v, err)
	}
}
