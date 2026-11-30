package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"io"
	"log"
	"os"
	"path/filepath"
	"sync"
	"time"
)

// On Cloudflare the container's disk is scratch space: it is gone whenever
// the container sleeps or a new version rolls out. The SQLite file (metadata
// only: users, wrapped key slots, sessions, blob index) is small, so instead
// of Litestream we keep a copy of it in the blob store, which is R2 there:
//
//   - at boot, if there's no local file, fetch the last copy;
//   - after every change (polled once a second, by the WAL file's size and
//     mtime), snapshot with VACUUM INTO and upload it if the bytes differ;
//   - on SIGTERM, one last snapshot before exiting;
//   - and the first snapshot of each day is kept too, under db/daily/.
//
// A crash without SIGTERM can lose at most the last second of changes.
// Nothing in the copy is secret beyond what the server already sees: the key
// material in it is wrapped by keys only passkeys can produce.
type dbBackup struct {
	store *Store
	blobs BlobStore
	path  string
	key   string

	mu       sync.Mutex
	lastSum  [32]byte
	lastStat string
	lastDay  string
}

func backupKey(dbPath string) string { return "db/" + filepath.Base(dbPath) }

// restoreDB fetches the last copy when there's no local database. A missing
// copy is fine (first boot); any other error stops startup, rather than
// silently starting an empty vault that would then overwrite the real one.
func restoreDB(ctx context.Context, blobs BlobStore, dbPath string) error {
	if _, err := os.Stat(dbPath); err == nil {
		return nil
	}
	r, err := blobs.Get(ctx, backupKey(dbPath))
	if errors.Is(err, ErrNotFound) {
		log.Printf("backup: no copy of %s in %s yet, starting fresh", dbPath, blobs)
		return nil
	} else if err != nil {
		return fmt.Errorf("fetching %s: %w", backupKey(dbPath), err)
	}
	defer r.Close()
	b, err := io.ReadAll(r)
	if err != nil {
		return err
	}
	if !bytes.HasPrefix(b, []byte("SQLite format 3\x00")) {
		return fmt.Errorf("%s in %s isn't a SQLite file", backupKey(dbPath), blobs)
	}
	log.Printf("backup: restored %s (%d bytes) from %s", dbPath, len(b), blobs)
	return os.WriteFile(dbPath, b, 0o600)
}

func newDBBackup(store *Store, blobs BlobStore, dbPath string) *dbBackup {
	b := &dbBackup{store: store, blobs: blobs, path: dbPath, key: backupKey(dbPath)}
	b.lastStat = b.stat()
	return b
}

// stat changes whenever SQLite commits (the WAL grows) or checkpoints.
func (b *dbBackup) stat() string {
	s := ""
	for _, p := range []string{b.path, b.path + "-wal"} {
		if fi, err := os.Stat(p); err == nil {
			s += fmt.Sprintf("%d:%d;", fi.Size(), fi.ModTime().UnixNano())
		}
	}
	return s
}

func (b *dbBackup) run(ctx context.Context) {
	t := time.NewTicker(time.Second)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			if st := b.stat(); st != b.lastStat {
				if err := b.snapshot(ctx); err != nil {
					log.Printf("backup: %v", err)
					continue // retry next tick
				}
				b.lastStat = st
			}
		}
	}
}

// snapshot uploads a consistent copy if it differs from the last one.
func (b *dbBackup) snapshot(ctx context.Context) error {
	b.mu.Lock()
	defer b.mu.Unlock()
	tmp := filepath.Join(filepath.Dir(b.path), fmt.Sprintf(".snapshot-%d.db", time.Now().UnixNano()))
	defer os.Remove(tmp)
	if _, err := b.store.db.ExecContext(ctx, "VACUUM INTO ?", tmp); err != nil {
		return fmt.Errorf("snapshot: %w", err)
	}
	data, err := os.ReadFile(tmp)
	if err != nil {
		return err
	}
	sum := sha256.Sum256(data)
	if sum == b.lastSum {
		return nil
	}
	if err := b.blobs.Put(ctx, b.key, bytes.NewReader(data), int64(len(data))); err != nil {
		return err
	}
	b.lastSum = sum
	if day := time.Now().UTC().Format("2006-01-02"); day != b.lastDay {
		if err := b.blobs.Put(ctx, "db/daily/"+day+"-"+filepath.Base(b.path), bytes.NewReader(data), int64(len(data))); err == nil {
			b.lastDay = day
		}
	}
	return nil
}
