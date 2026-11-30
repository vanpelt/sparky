package main

import (
	"archive/tar"
	"archive/zip"
	"bytes"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

func TestNewer(t *testing.T) {
	for _, c := range []struct {
		a, b string
		want bool
	}{
		{"0.2.0", "0.1.0", true},
		{"0.10.0", "0.9.9", true},
		{"1.0.0", "1.0.0", false},
		{"0.1.0", "0.2.0", false},
		{"0.2.0", "dev", false}, // development builds are never "older"
		{"0.2.0-rc1", "0.1.0", false},
		{"", "0.1.0", false},
	} {
		if got := newer(c.a, c.b); got != c.want {
			t.Errorf("newer(%q, %q) = %v", c.a, c.b, got)
		}
	}
}

// fakeReleases serves a releases list and one release's files.
func fakeReleases(t *testing.T, v string, files map[string][]byte, corrupt bool) {
	t.Helper()
	asset, _, err := releaseAsset(v)
	if err != nil {
		t.Skip(err)
	}
	archive := makeArchive(t, asset, files)
	sum := sha256.Sum256(archive)
	if corrupt {
		sum[0] ^= 1
	}
	mux := http.NewServeMux()
	mux.HandleFunc("/releases", func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprintf(w, `[
			{"tag_name": "other-tool-v9.9.9"},
			{"tag_name": "prfect-v0.3.0-rc1", "prerelease": true},
			{"tag_name": "prfect-v0.4.0", "draft": true},
			{"tag_name": "prfect-v%s"},
			{"tag_name": "prfect-v0.1.0"}]`, v)
	})
	mux.HandleFunc("/dl/prfect-v"+v+"/SHA256SUMS", func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprintf(w, "%x  something-else.tar.gz\n%x  %s\n", sha256.Sum256(nil), sum, asset)
	})
	mux.HandleFunc("/dl/prfect-v"+v+"/"+asset, func(w http.ResponseWriter, r *http.Request) { w.Write(archive) })
	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)

	oldAPI, oldDL, oldVerify, oldArchive := releasesAPI, releaseDownload, verifyBinary, verifyArchive
	releasesAPI, releaseDownload = srv.URL+"/releases", srv.URL+"/dl"
	verifyBinary = func(string) error { return nil } // the fake files aren't signed
	verifyArchive = func(string, string) error { return nil } // nor attested
	t.Cleanup(func() {
		releasesAPI, releaseDownload, verifyBinary, verifyArchive = oldAPI, oldDL, oldVerify, oldArchive
	})
}

func makeArchive(t *testing.T, name string, files map[string][]byte) []byte {
	var buf bytes.Buffer
	if strings.HasSuffix(name, ".zip") {
		zw := zip.NewWriter(&buf)
		for n, b := range files {
			w, _ := zw.Create(n)
			w.Write(b)
		}
		zw.Close()
	} else {
		gz := gzip.NewWriter(&buf)
		tw := tar.NewWriter(gz)
		for n, b := range files {
			tw.WriteHeader(&tar.Header{Name: n, Mode: 0o755, Size: int64(len(b)), Typeflag: tar.TypeReg})
			tw.Write(b)
		}
		tw.Close()
		gz.Close()
	}
	return buf.Bytes()
}

func releaseFiles() map[string][]byte {
	f := map[string][]byte{"prfect": []byte("new prfect"), "README": []byte("ignored")}
	if runtime.GOOS == "darwin" {
		f["prfect-se"] = []byte("new helper")
	}
	return f
}

func TestLatestRelease(t *testing.T) {
	fakeReleases(t, "0.2.0", releaseFiles(), false)
	got, err := latestRelease(context.Background())
	if err != nil || got != "0.2.0" {
		t.Fatalf("latestRelease = %q, %v; want 0.2.0 (skipping drafts, pre-releases and other tools)", got, err)
	}
}

func TestUpgradeTo(t *testing.T) {
	fakeReleases(t, "0.2.0", releaseFiles(), false)
	dir := t.TempDir()
	os.WriteFile(filepath.Join(dir, "prfect-bin"), []byte("old"), 0o755)
	if err := upgradeTo(context.Background(), "0.2.0", dir, "prfect-bin"); err != nil {
		t.Fatal(err)
	}
	if b, _ := os.ReadFile(filepath.Join(dir, "prfect-bin")); string(b) != "new prfect" {
		t.Fatalf("binary not replaced: %q", b)
	}
	if runtime.GOOS == "darwin" {
		if b, _ := os.ReadFile(filepath.Join(dir, "prfect-se")); string(b) != "new helper" {
			t.Fatalf("helper not installed: %q", b)
		}
	}
	if entries, _ := os.ReadDir(dir); len(entries) != len(releaseFiles())-1 {
		t.Fatalf("leftovers in %s: %v", dir, entries)
	}
}

func TestUpgradeRejectsBadChecksum(t *testing.T) {
	fakeReleases(t, "0.2.0", releaseFiles(), true)
	dir := t.TempDir()
	os.WriteFile(filepath.Join(dir, "prfect"), []byte("old"), 0o755)
	err := upgradeTo(context.Background(), "0.2.0", dir, "prfect")
	if err == nil || !strings.Contains(err.Error(), "checksum mismatch") {
		t.Fatalf("want checksum mismatch, got %v", err)
	}
	if b, _ := os.ReadFile(filepath.Join(dir, "prfect")); string(b) != "old" {
		t.Fatal("binary changed despite a bad checksum")
	}
}

func TestUpgradeRejectsBadSignature(t *testing.T) {
	fakeReleases(t, "0.2.0", releaseFiles(), false)
	verifyBinary = func(string) error { return fmt.Errorf("not signed by team %s", releaseTeam) }
	dir := t.TempDir()
	os.WriteFile(filepath.Join(dir, "prfect"), []byte("old"), 0o755)
	if err := upgradeTo(context.Background(), "0.2.0", dir, "prfect"); err == nil {
		t.Fatal("upgrade accepted an unsigned binary")
	}
	if b, _ := os.ReadFile(filepath.Join(dir, "prfect")); string(b) != "old" {
		t.Fatal("binary changed despite a bad signature")
	}
}

func TestUpgradeRejectsMissingFile(t *testing.T) {
	fakeReleases(t, "0.2.0", map[string][]byte{"README": []byte("x")}, false)
	if err := upgradeTo(context.Background(), "0.2.0", t.TempDir(), "prfect"); err == nil {
		t.Fatal("upgrade accepted an archive without prfect")
	}
}

func TestUpgradeRejectsBadProvenance(t *testing.T) {
	fakeReleases(t, "0.2.0", releaseFiles(), false)
	verifyArchive = func(string, string) error { return fmt.Errorf("build provenance check failed") }
	dir := t.TempDir()
	os.WriteFile(filepath.Join(dir, "prfect"), []byte("old"), 0o755)
	if err := upgradeTo(context.Background(), "0.2.0", dir, "prfect"); err == nil {
		t.Fatal("upgrade accepted an archive whose provenance failed")
	}
	if b, _ := os.ReadFile(filepath.Join(dir, "prfect")); string(b) != "old" {
		t.Fatal("binary changed despite failed provenance")
	}
}

func TestProvenanceSkipsOldReleases(t *testing.T) {
	if err := verifyProvenance("/nonexistent", "0.1.0"); err != nil {
		t.Fatalf("0.1.0 predates attestations, got %v", err)
	}
}
