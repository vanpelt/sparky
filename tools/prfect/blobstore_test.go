package main

import (
	"bytes"
	"context"
	"crypto/ecdh"
	"crypto/rand"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"

	"github.com/johannesboyne/gofakes3"
	"github.com/johannesboyne/gofakes3/backend/s3mem"
)

// fakeS3 runs an in-process S3 API (gofakes3) so the S3Store is exercised over
// real HTTP with real SigV4 requests, no network or credentials needed.
func fakeS3(t *testing.T) *S3Store {
	backend := s3mem.New()
	if err := backend.CreateBucket("vault"); err != nil {
		t.Fatal(err)
	}
	ts := httptest.NewServer(gofakes3.New(backend).Server())
	t.Cleanup(ts.Close)
	s, err := NewS3Store(ts.URL, "vault", "prfect", "AKID", "SECRET", "us-east-1")
	if err != nil {
		t.Fatal(err)
	}
	return s
}

func TestBlobStores(t *testing.T) {
	fs, err := NewFileStore(filepath.Join(t.TempDir(), "blobs"))
	if err != nil {
		t.Fatal(err)
	}
	for _, store := range []BlobStore{fs, fakeS3(t)} {
		t.Run(strings.SplitN(store.String(), ":", 2)[0], func(t *testing.T) {
			ctx := context.Background()
			data := make([]byte, 300_000)
			rand.Read(data)
			key := newObjectKey()

			if err := store.Put(ctx, key, bytes.NewReader(data), int64(len(data))); err != nil {
				t.Fatal(err)
			}
			rc, err := store.Get(ctx, key)
			if err != nil {
				t.Fatal(err)
			}
			got, _ := io.ReadAll(rc)
			rc.Close()
			if !bytes.Equal(got, data) {
				t.Fatalf("roundtrip mismatch: %d bytes back", len(got))
			}
			if err := store.Delete(ctx, key); err != nil {
				t.Fatal(err)
			}
			if _, err := store.Get(ctx, key); !errors.Is(err, ErrNotFound) {
				t.Fatalf("after delete: want ErrNotFound, got %v", err)
			}
			if err := store.Delete(ctx, key); err != nil {
				t.Fatalf("deleting a missing key should be a no-op: %v", err)
			}
			// a short body must not leave an object behind
			if err := store.Put(ctx, key, bytes.NewReader(data[:10]), 20); err == nil {
				t.Fatal("short body accepted")
			}
			if _, err := store.Get(ctx, key); !errors.Is(err, ErrNotFound) {
				t.Fatalf("short put left an object: %v", err)
			}
		})
	}
	if _, err := fs.Get(context.Background(), "../../etc/passwd"); err == nil {
		t.Fatal("file store allowed a path escape")
	}
}

// TestServerBlobsOnS3 drives the HTTP API (ingest token upload, session
// download, delete) with an S3 backend, checking that SQLite holds no bytes.
func TestServerBlobsOnS3(t *testing.T) {
	dir := t.TempDir()
	store, err := OpenStore(filepath.Join(dir, "t.db"))
	if err != nil {
		t.Fatal(err)
	}
	s3 := fakeS3(t)
	srv, err := NewServer(store, s3, "localhost", []string{"http://localhost"})
	if err != nil {
		t.Fatal(err)
	}
	ts := httptest.NewServer(srv.Routes())
	defer ts.Close()

	priv, _ := ecdh.P256().GenerateKey(rand.Reader)
	u := &User{Handle: []byte("h"), Name: "alice"}
	must(t, store.CreateUser(u))
	must(t, store.SetupAccount(u.ID, defaultSuite, priv.PublicKey().Bytes(), []byte("w"), []byte("r"), []byte("a")))
	must(t, store.AddToken(u.ID, "studio-mac", "prf_test"))
	must(t, store.AddSession("sid", u.ID))

	do := func(method, path string, body []byte, auth string) (*http.Response, []byte) {
		req, _ := http.NewRequest(method, ts.URL+path, bytes.NewReader(body))
		if auth != "" {
			req.Header.Set("Authorization", "Bearer "+auth)
		} else {
			req.AddCookie(&http.Cookie{Name: "prfect_sid", Value: "sid"})
		}
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		b, _ := io.ReadAll(resp.Body)
		resp.Body.Close()
		return resp, b
	}

	box, _ := seal(boxSuites[2], priv.PublicKey().Bytes(), SealMeta{Name: "a.txt"}, []byte("sealed on the mac"))
	if resp, b := do("POST", "/api/blobs", []byte("\x01not-a-box-but-long-enough-to-pass-the-length-check-xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx"), "prf_test"); resp.StatusCode != 400 {
		t.Fatalf("v1/garbage box accepted: %d %s", resp.StatusCode, b)
	}
	if resp, b := do("POST", "/api/blobs", box, "prf_test"); resp.StatusCode != 200 {
		t.Fatalf("upload: %d %s", resp.StatusCode, b)
	}
	var key string
	var inline int
	store.db.QueryRow(`SELECT object_key FROM blobs`).Scan(&key)
	store.db.QueryRow(`SELECT count(*) FROM pragma_table_info('blobs') WHERE type = 'BLOB' AND name != 'label'`).Scan(&inline) // label: a small sealed title, never content
	if key == "" || inline != 0 {
		t.Fatalf("expected an object key and no blob columns; key=%q blobcols=%d", key, inline)
	}
	if _, err := s3.Get(context.Background(), key); err != nil {
		t.Fatalf("object not in S3: %v", err)
	}

	resp, got := do("GET", "/api/blobs/1", nil, "")
	if resp.StatusCode != 200 || !bytes.Equal(got, box) || resp.Header.Get("Content-Length") != fmt.Sprint(len(box)) {
		t.Fatalf("download: %d, %d bytes", resp.StatusCode, len(got))
	}
	if _, pt, err := open(dhkemKey(priv), got); err != nil || string(pt) != "sealed on the mac" {
		t.Fatalf("open downloaded box: %v", err)
	}
	if resp, _ := do("GET", "/api/blobs/1", nil, "prf_test"); resp.StatusCode != 401 {
		t.Fatalf("ingest token could download: %d", resp.StatusCode)
	}

	do("DELETE", "/api/blobs/1", nil, "")
	if _, err := s3.Get(context.Background(), key); !errors.Is(err, ErrNotFound) {
		t.Fatalf("object survived delete: %v", err)
	}
}

func must(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}
