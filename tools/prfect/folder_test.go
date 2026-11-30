package main

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"
	"crypto/ecdh"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"io"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

// Go's archive/tar and web/tar.js must read each other's archives, including
// paths too long for plain ustar.
const tarJS = `
import { writeTarGz, readTarAny } from "./web/tar.js";
const goTar = Buffer.from(process.argv[1], "base64");
const files = (await readTarAny(new Uint8Array(goTar))).map((f) => ({ path: f.path, text: new TextDecoder().decode(f.data) }));
const long = "deep/".repeat(30) + "from-js.txt";
const jsTar = await writeTarGz([{ path: "js/a.txt", data: new TextEncoder().encode("from js") }, { path: long, data: new TextEncoder().encode("long one") }]);
console.log(JSON.stringify({ files, jsTar: Buffer.from(jsTar).toString("base64") }));
`

func TestTarInterop(t *testing.T) {
	if _, err := exec.LookPath("node"); err != nil {
		t.Skip("node not installed")
	}
	src := t.TempDir()
	long := strings.Repeat("nested/", 20) + "deep.txt"
	for p, body := range map[string]string{"a.txt": "alpha", "sub/b.md": "# bravo", long: "charlie"} {
		must(t, os.MkdirAll(filepath.Join(src, filepath.Dir(p)), 0o700))
		must(t, os.WriteFile(filepath.Join(src, p), []byte(body), 0o600))
	}
	must(t, os.Symlink("/etc/passwd", filepath.Join(src, "link"))) // skipped, not followed
	data, n, err := tarDir(src, 1<<20)
	must(t, err)
	if n != 3 {
		t.Fatalf("packed %d files, want 3 (symlink skipped)", n)
	}

	out, err := exec.Command("node", "--input-type=module", "-e", tarJS, base64.StdEncoding.EncodeToString(data)).CombinedOutput()
	if err != nil {
		t.Fatalf("node: %v\n%s", err, out)
	}
	var res struct {
		Files []struct{ Path, Text string }
		JsTar string
	}
	must(t, jsonUnmarshal(out, &res))
	got := map[string]string{}
	for _, f := range res.Files {
		got[f.Path] = f.Text
	}
	if got["a.txt"] != "alpha" || got["sub/b.md"] != "# bravo" || got[long] != "charlie" || len(got) != 3 {
		t.Fatalf("JS read Go's tar as %v", got)
	}

	jsTar, _ := base64.StdEncoding.DecodeString(res.JsTar)
	dest := t.TempDir()
	n, err = extractTar(jsTar, dest)
	must(t, err)
	b1, _ := os.ReadFile(filepath.Join(dest, "js", "a.txt"))
	b2, _ := os.ReadFile(filepath.Join(dest, filepath.FromSlash(strings.Repeat("deep/", 30)+"from-js.txt")))
	if n != 2 || string(b1) != "from js" || string(b2) != "long one" {
		t.Fatalf("Go read JS's tar: n=%d %q %q", n, b1, b2)
	}
}

// Whoever sealed a folder chose its paths, so extraction must stay inside dest.
func TestExtractStaysInside(t *testing.T) {
	var buf bytes.Buffer
	tw := tar.NewWriter(&buf)
	for _, name := range []string{"../../escape.txt", "/abs/escape.txt", "ok/../fine.txt"} {
		tw.WriteHeader(&tar.Header{Name: name, Mode: 0o644, Size: 1, Typeflag: tar.TypeReg})
		tw.Write([]byte("x"))
	}
	tw.WriteHeader(&tar.Header{Name: "evil-link", Linkname: "/etc/passwd", Typeflag: tar.TypeSymlink})
	tw.Close()
	parent := t.TempDir()
	dest := filepath.Join(parent, "out")
	must(t, os.Mkdir(dest, 0o700))
	n, err := extractTar(buf.Bytes(), dest)
	must(t, err)
	if n != 3 {
		t.Fatalf("extracted %d", n)
	}
	for _, p := range []string{"escape.txt", "abs/escape.txt", "fine.txt"} {
		if _, err := os.Stat(filepath.Join(dest, p)); err != nil {
			t.Fatalf("%s not inside dest: %v", p, err)
		}
	}
	if _, err := os.Lstat(filepath.Join(dest, "evil-link")); err == nil {
		t.Fatal("symlink was extracted")
	}
	if entries, _ := os.ReadDir(parent); len(entries) != 1 {
		t.Fatalf("something escaped dest: %v", entries)
	}
}

func TestItemLabels(t *testing.T) {
	s := newTestServer(t)
	acct, _ := ecdh.P256().GenerateKey(rand.Reader)
	pub := acct.PublicKey().Bytes()
	alice := &User{Handle: []byte("a"), Name: "alice"}
	must(t, s.store.CreateUser(alice))
	must(t, s.store.SetupAccount(alice.ID, defaultSuite, pub, []byte("w"), []byte("r"), []byte("a")))
	must(t, s.store.AddToken(alice.ID, "cron", "prf_alice"))
	must(t, s.store.AddSession("alice", alice.ID))

	box, _ := seal(boxSuites[2], pub, SealMeta{Name: "x"}, []byte("x"))
	label, _ := sealLabel(boxSuites[2], pub, ItemLabel{Title: "Taxes 2026", Kind: "folder", Files: 3})
	upload := func(lbl string) int {
		req := httpReq(t, s, "POST", "/api/blobs", box, "prf_alice")
		if lbl != "" {
			req.Header.Set("X-Prfect-Label", lbl)
		}
		return httpCode(t, req)
	}
	if code := upload(b64u([]byte("not a box"))); code != 400 {
		t.Fatalf("junk label accepted: %d", code)
	}
	if code := upload(b64u(label)); code != 200 {
		t.Fatalf("upload with label: %d", code)
	}
	var list []struct {
		ID    int64
		Label string
	}
	s.do("GET", "/api/blobs", "alice", nil, &list)
	lb, _ := unb64u(list[0].Label)
	meta, content, err := open(dhkemKey(acct), lb)
	if err != nil || meta.Name != labelName || !strings.Contains(string(content), "Taxes 2026") {
		t.Fatalf("label round trip: %v %s", err, content)
	}
	renamed, _ := sealLabel(boxSuites[2], pub, ItemLabel{Title: "Taxes (final)", Kind: "folder", Files: 3})
	if code := s.do("PATCH", "/api/blobs/1", "prf_alice", map[string]string{"label": b64u(renamed)}, nil); code != 401 {
		t.Fatalf("a token renamed an item: %d", code)
	}
	if code := s.do("PATCH", "/api/blobs/1", "alice", map[string]string{"label": b64u(renamed)}, nil); code != 200 {
		t.Fatalf("rename: %d", code)
	}
	if code := s.do("PATCH", "/api/blobs/99", "alice", map[string]string{"label": b64u(renamed)}, nil); code != 404 {
		t.Fatalf("renamed a missing item: %d", code)
	}
	s.do("GET", "/api/blobs", "alice", nil, &list)
	lb, _ = unb64u(list[0].Label)
	if _, content, _ := open(dhkemKey(acct), lb); !strings.Contains(string(content), "final") {
		t.Fatalf("rename didn't stick: %s", content)
	}
}

func jsonUnmarshal(b []byte, v any) error { return json.Unmarshal(b, v) }

func httpReq(t *testing.T, s *testServer, method, path string, body []byte, auth string) *http.Request {
	req, _ := http.NewRequest(method, s.ts.URL+path, bytes.NewReader(body))
	req.Header.Set("Authorization", "Bearer "+auth)
	return req
}

func httpCode(t *testing.T, req *http.Request) int {
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	return resp.StatusCode
}

// A tiny gzip that expands past the cap must stop, not fill the disk.
func TestExtractStopsGzipBomb(t *testing.T) {
	defer func(v int64) { maxExtract = v }(maxExtract)
	maxExtract = 64 << 20 // the same check, without writing 2 GB in a test
	var buf bytes.Buffer
	gz := gzip.NewWriter(&buf)
	tw := tar.NewWriter(gz)
	size := maxExtract + 1
	tw.WriteHeader(&tar.Header{Name: "big", Mode: 0o644, Size: size, Typeflag: tar.TypeReg})
	zeros := make([]byte, 1<<20)
	for written := int64(0); written < size; written += int64(len(zeros)) {
		if size-written < int64(len(zeros)) {
			zeros = zeros[:size-written]
		}
		tw.Write(zeros)
	}
	tw.Close()
	gz.Close()
	if buf.Len() > 8<<20 {
		t.Fatalf("bomb isn't small: %d", buf.Len())
	}
	if _, err := extractTar(buf.Bytes(), t.TempDir()); err == nil || !strings.Contains(err.Error(), "expands") {
		t.Fatalf("bomb not stopped: %v", err)
	}
}

// Saving a database replaces the item in place, guarded by its version.
func TestReplaceBlobVersions(t *testing.T) {
	s := newTestServer(t)
	acct, _ := ecdh.P256().GenerateKey(rand.Reader)
	pub := acct.PublicKey().Bytes()
	alice := &User{Handle: []byte("a"), Name: "alice"}
	must(t, s.store.CreateUser(alice))
	must(t, s.store.SetupAccount(alice.ID, defaultSuite, pub, []byte("w"), []byte("r"), []byte("a")))
	must(t, s.store.AddToken(alice.ID, "cron", "prf_alice"))
	must(t, s.store.AddSession("alice", alice.ID))

	v1, _ := seal(boxSuites[2], pub, SealMeta{Name: "db.sqlite", Kind: "database"}, []byte("SQLite format 3\x00 v1"))
	if code := httpCode(t, httpReq(t, s, "POST", "/api/blobs", v1, "prf_alice")); code != 200 {
		t.Fatalf("upload: %d", code)
	}
	var keyBefore string
	s.store.db.QueryRow(`SELECT object_key FROM blobs WHERE id = 1`).Scan(&keyBefore)

	put := func(body []byte, auth, ifMatch string) (int, map[string]any) {
		req, _ := http.NewRequest("PUT", s.ts.URL+"/api/blobs/1", bytes.NewReader(body))
		req.AddCookie(&http.Cookie{Name: "prfect_sid", Value: auth})
		if strings.HasPrefix(auth, "prf_") {
			req.Header.Set("Authorization", "Bearer "+auth)
		}
		if ifMatch != "" {
			req.Header.Set("If-Match", ifMatch)
		}
		resp, err := http.DefaultClient.Do(req)
		must(t, err)
		defer resp.Body.Close()
		var out map[string]any
		json.NewDecoder(resp.Body).Decode(&out)
		return resp.StatusCode, out
	}
	v2, _ := seal(boxSuites[2], pub, SealMeta{Name: "db.sqlite", Kind: "database"}, []byte("SQLite format 3\x00 v2"))
	if code, _ := put(v2, "prf_alice", "1"); code != 401 {
		t.Fatalf("an upload token replaced an item: %d", code)
	}
	if code, _ := put(v2, "alice", ""); code != 428 {
		t.Fatalf("replace without If-Match: %d", code)
	}
	if code, out := put(v2, "alice", "1"); code != 200 || out["version"] != float64(2) {
		t.Fatalf("save v2: %d %v", code, out)
	}
	if _, err := s.srv.blobs.Get(context.Background(), keyBefore); err == nil {
		t.Fatal("old version's object wasn't deleted")
	}
	v3, _ := seal(boxSuites[2], pub, SealMeta{Name: "db.sqlite", Kind: "database"}, []byte("SQLite format 3\x00 v3"))
	if code, out := put(v3, "alice", "1"); code != 409 || out["version"] != float64(2) {
		t.Fatalf("stale save wasn't refused: %d %v", code, out)
	}
	var objects int
	s.store.db.QueryRow(`SELECT count(*) FROM blobs`).Scan(&objects)
	if code, out := put(v3, "alice", "*"); code != 200 || out["version"] != float64(3) {
		t.Fatalf("overwrite: %d %v", code, out)
	}
	resp := httpDo(t, s, "GET", "/api/blobs/1", "alice")
	got, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.Header.Get("X-Prfect-Version") != "3" {
		t.Fatalf("download version header: %q", resp.Header.Get("X-Prfect-Version"))
	}
	if _, pt, err := open(dhkemKey(acct), got); err != nil || !bytes.HasSuffix(pt, []byte("v3")) {
		t.Fatalf("latest version: %v %q", err, pt)
	}
	if objects != 1 {
		t.Fatalf("rows: %d", objects)
	}
	if !isSQLite([]byte("SQLite format 3\x00rest")) || isSQLite([]byte("SQLite format 2")) {
		t.Fatal("isSQLite")
	}
}

func httpDo(t *testing.T, s *testServer, method, path, session string) *http.Response {
	req, _ := http.NewRequest(method, s.ts.URL+path, nil)
	req.AddCookie(&http.Cookie{Name: "prfect_sid", Value: session})
	resp, err := http.DefaultClient.Do(req)
	must(t, err)
	return resp
}
