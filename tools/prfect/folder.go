package main

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"strings"
)

// Folders are sealed as one item: a gzipped tar of the folder's regular files. One
// box per folder (not per file) means the server learns a single size, not
// how many files there are or how big each one is, and the folder is the
// thing the user names. web/tar.js reads and writes the same format.
//
// Compressing before encrypting is fine here: the CRIME/BREACH attacks need an
// attacker mixing their own data with a secret and watching sizes over many
// tries, and a vault item is sealed once. Single files aren't compressed;
// they're usually compressed already (photos, video, PDFs).

const folderType = "application/gzip"

// maxExtract caps what one folder may expand to, so a small "gzip bomb"
// sealed by any token holder can't fill the disk on `prfect download`.
var maxExtract int64 = 2 << 30

// ItemLabel is an item's title, sealed as its own small box (blobs.label) so
// the vault can list names without downloading items, and renaming doesn't
// re-encrypt anything.
type ItemLabel struct {
	Title string `json:"title"`
	Kind  string `json:"kind"` // file | folder
	Files int    `json:"files,omitempty"`
}

const labelName = "prfect-label"

// Database items are plain SQLite files, edited in the browser with SQLite's
// own WebAssembly build (web/db.js) and saved back as new versions.
const sqliteType = "application/vnd.sqlite3"

func isSQLite(b []byte) bool { return bytes.HasPrefix(b, []byte("SQLite format 3\x00")) }

func sealLabel(suite *BoxSuite, accountPub []byte, l ItemLabel) ([]byte, error) {
	j, _ := json.Marshal(l)
	return seal(suite, accountPub, SealMeta{Name: labelName, Size: len(j)}, j)
}

// tarDir packs root's regular files (paths relative to root, with forward
// slashes). Symlinks and special files are skipped.
func tarDir(root string, limit int) ([]byte, int, error) {
	var buf bytes.Buffer
	gz := gzip.NewWriter(&buf)
	tw := tar.NewWriter(gz)
	n := 0
	err := filepath.WalkDir(root, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if !d.Type().IsRegular() {
			return nil
		}
		info, err := d.Info()
		if err != nil {
			return err
		}
		rel, _ := filepath.Rel(root, p)
		hdr := &tar.Header{Name: filepath.ToSlash(rel), Mode: 0o644, Size: info.Size(), ModTime: info.ModTime(), Typeflag: tar.TypeReg}
		if err := tw.WriteHeader(hdr); err != nil {
			return err
		}
		f, err := os.Open(p)
		if err != nil {
			return err
		}
		defer f.Close()
		if _, err := io.Copy(tw, f); err != nil {
			return err
		}
		n++
		if buf.Len() > limit { // compressed so far (gzip buffers a little)
			return fmt.Errorf("folder is over %d MB compressed; the vault's per-item limit", limit>>20)
		}
		return nil
	})
	if err == nil {
		err = tw.Close()
	}
	if err == nil {
		err = gz.Close()
	}
	if err == nil && buf.Len() > limit {
		err = fmt.Errorf("folder is over %d MB compressed; the vault's per-item limit", limit>>20)
	}
	return buf.Bytes(), n, err
}

// safeTarPath maps an archive path into dest, refusing anything that would
// land outside it. Archives come out of the vault, but whoever sealed one
// chose its paths.
func safeTarPath(dest, name string) (string, error) {
	clean := path.Clean("/" + strings.ReplaceAll(name, "\\", "/"))
	if clean == "/" || strings.Contains(name, "\x00") {
		return "", fmt.Errorf("bad path %q in folder", name)
	}
	return filepath.Join(dest, filepath.FromSlash(clean[1:])), nil
}

// extractTar writes a (gzipped) archive's regular files under dest.
func extractTar(data []byte, dest string) (int, error) {
	var r io.Reader = bytes.NewReader(data)
	if len(data) > 2 && data[0] == 0x1f && data[1] == 0x8b {
		gz, err := gzip.NewReader(r)
		if err != nil {
			return 0, err
		}
		r = gz
	}
	tr := tar.NewReader(r)
	n := 0
	var total int64
	for {
		hdr, err := tr.Next()
		if errors.Is(err, io.EOF) {
			return n, nil
		}
		if err != nil {
			return n, err
		}
		if hdr.Typeflag != tar.TypeReg {
			continue // directories are implied; links and devices are skipped
		}
		p, err := safeTarPath(dest, hdr.Name)
		if err != nil {
			return n, err
		}
		if err := os.MkdirAll(filepath.Dir(p), 0o700); err != nil {
			return n, err
		}
		f, err := os.OpenFile(p, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
		if err != nil {
			return n, err
		}
		total += hdr.Size
		if total > maxExtract {
			f.Close()
			return n, fmt.Errorf("folder expands past %d MB; stopping", maxExtract>>20)
		}
		_, err = io.Copy(f, io.LimitReader(tr, hdr.Size))
		if cerr := f.Close(); err == nil {
			err = cerr
		}
		if err != nil {
			return n, err
		}
		n++
	}
}
