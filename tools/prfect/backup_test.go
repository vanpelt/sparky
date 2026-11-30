package main

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"sync"
	"testing"
)

// fakeR2 answers like cloud/worker.ts's R2Gateway.
func fakeR2(t *testing.T) (*httptest.Server, map[string][]byte) {
	var mu sync.Mutex
	objs := map[string][]byte{}
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		defer mu.Unlock()
		key := strings.TrimPrefix(r.URL.Path, "/")
		switch r.Method {
		case "GET":
			b, ok := objs[key]
			if !ok {
				http.NotFound(w, r)
				return
			}
			w.Write(b)
		case "PUT":
			b, _ := io.ReadAll(r.Body)
			if int64(len(b)) != r.ContentLength {
				http.Error(w, "length", 400)
				return
			}
			objs[key] = b
			w.WriteHeader(204)
		case "DELETE":
			delete(objs, key)
			w.WriteHeader(204)
		}
	}))
	t.Cleanup(ts.Close)
	return ts, objs
}

func TestHTTPStoreAndDBBackup(t *testing.T) {
	ts, objs := fakeR2(t)
	blobs, err := OpenBlobStore(ts.URL)
	must(t, err)
	ctx := context.Background()

	// Blob round trip, and ErrNotFound for a missing key.
	must(t, blobs.Put(ctx, "ab/abcdef", strings.NewReader("sealed"), 6))
	r, err := blobs.Get(ctx, "ab/abcdef")
	must(t, err)
	b, _ := io.ReadAll(r)
	r.Close()
	if string(b) != "sealed" {
		t.Fatalf("got %q", b)
	}
	if _, err := blobs.Get(ctx, "nope"); err != ErrNotFound {
		t.Fatalf("missing key: %v", err)
	}
	must(t, blobs.Delete(ctx, "ab/abcdef"))

	// First boot: nothing to restore. Make a user, snapshot.
	dir := t.TempDir()
	path := filepath.Join(dir, "prfect.db")
	must(t, restoreDB(ctx, blobs, path))
	store, err := OpenStore(path)
	must(t, err)
	u := &User{Handle: []byte("h-alice"), Name: "alice"}
	must(t, store.CreateUser(u))
	bk := newDBBackup(store, blobs, path)
	must(t, bk.snapshot(ctx))
	if !strings.HasPrefix(string(objs["db/prfect.db"]), "SQLite format 3\x00") {
		t.Fatal("no database copy uploaded")
	}
	store.db.Close()

	// A fresh disk (new container): restore brings alice back.
	path2 := filepath.Join(t.TempDir(), "prfect.db")
	must(t, restoreDB(ctx, blobs, path2))
	store2, err := OpenStore(path2)
	must(t, err)
	defer store2.db.Close()
	got, err := store2.UserByName("alice")
	must(t, err)
	if got.ID != u.ID {
		t.Fatalf("restored user %d, want %d", got.ID, u.ID)
	}

	// A copy that isn't SQLite stops startup instead of starting empty.
	objs["db/bad.db"] = []byte("garbage")
	if err := restoreDB(ctx, blobs, filepath.Join(t.TempDir(), "bad.db")); err == nil {
		t.Fatal("restored garbage")
	}
}
