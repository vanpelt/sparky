package main

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"

	"github.com/minio/minio-go/v7"
	"github.com/minio/minio-go/v7/pkg/credentials"
)

// BlobStore holds the sealed boxes' bytes. SQLite keeps only metadata and the
// object key. Since every object is already HPKE ciphertext, the store needs no
// trust: a leaked bucket reveals sizes and timestamps, nothing else.
type BlobStore interface {
	// Put stores exactly size bytes from r under key.
	Put(ctx context.Context, key string, r io.Reader, size int64) error
	Get(ctx context.Context, key string) (io.ReadCloser, error)
	Delete(ctx context.Context, key string) error
	String() string
}

// newObjectKey is random, not derived from the user or filename, so object
// names don't leak who owns what to anyone who can list the bucket.
func newObjectKey() string {
	b := make([]byte, 16)
	rand.Read(b)
	k := hex.EncodeToString(b)
	return k[:2] + "/" + k // fan out across prefixes
}

// OpenBlobStore parses -blobs:
//
//	./blobs, file:./blobs          local directory (default)
//	s3://bucket[/prefix]           S3-compatible; configure with
//	  S3_ENDPOINT                  e.g. https://<acct>.r2.cloudflarestorage.com (default AWS)
//	  AWS_ACCESS_KEY_ID / AWS_SECRET_ACCESS_KEY / AWS_REGION ("auto" for R2)
//	http://host[/prefix]           plain GET/PUT/DELETE of <url>/<key>: the R2 binding
//	                               the Cloudflare Worker exposes to the container (cloud/)
func OpenBlobStore(spec string) (BlobStore, error) {
	if strings.HasPrefix(spec, "http://") || strings.HasPrefix(spec, "https://") {
		return &HTTPStore{base: strings.TrimRight(spec, "/"), c: http.DefaultClient}, nil
	}
	if rest, ok := strings.CutPrefix(spec, "s3://"); ok {
		bucket, prefix, _ := strings.Cut(rest, "/")
		return NewS3Store(os.Getenv("S3_ENDPOINT"), bucket, prefix,
			os.Getenv("AWS_ACCESS_KEY_ID"), os.Getenv("AWS_SECRET_ACCESS_KEY"), os.Getenv("AWS_REGION"))
	}
	return NewFileStore(strings.TrimPrefix(spec, "file:"))
}

// ---- local directory ----

type FileStore struct{ dir string }

func NewFileStore(dir string) (*FileStore, error) {
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, err
	}
	return &FileStore{dir}, nil
}

func (f *FileStore) String() string { return "file:" + f.dir }

func (f *FileStore) path(key string) (string, error) {
	if key == "" || strings.Contains(key, "..") || filepath.IsAbs(key) {
		return "", fmt.Errorf("bad object key %q", key)
	}
	return filepath.Join(f.dir, filepath.FromSlash(key)), nil
}

// Put writes to a temp file and renames, so a crash never leaves a torn object.
func (f *FileStore) Put(_ context.Context, key string, r io.Reader, size int64) error {
	p, err := f.path(key)
	if err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(p), 0o700); err != nil {
		return err
	}
	tmp, err := os.CreateTemp(filepath.Dir(p), ".put-*")
	if err != nil {
		return err
	}
	defer os.Remove(tmp.Name()) // no-op after a successful rename
	n, err := io.Copy(tmp, io.LimitReader(r, size+1))
	if err == nil && n != size {
		err = fmt.Errorf("got %d bytes, expected %d", n, size)
	}
	if cerr := tmp.Close(); err == nil {
		err = cerr
	}
	if err != nil {
		return err
	}
	return os.Rename(tmp.Name(), p)
}

func (f *FileStore) Get(_ context.Context, key string) (io.ReadCloser, error) {
	p, err := f.path(key)
	if err != nil {
		return nil, err
	}
	file, err := os.Open(p)
	if errors.Is(err, os.ErrNotExist) {
		return nil, ErrNotFound
	}
	return file, err
}

func (f *FileStore) Delete(_ context.Context, key string) error {
	p, err := f.path(key)
	if err != nil {
		return err
	}
	if err := os.Remove(p); err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	return nil
}

// ---- S3-compatible (AWS S3, Cloudflare R2, MinIO, ...) ----

type S3Store struct {
	c              *minio.Client
	bucket, prefix string
	endpoint       string
}

func NewS3Store(endpoint, bucket, prefix, accessKey, secretKey, region string) (*S3Store, error) {
	if bucket == "" {
		return nil, errors.New("s3: bucket required (s3://bucket/prefix)")
	}
	if endpoint == "" {
		endpoint = "https://s3.amazonaws.com"
	}
	u, err := url.Parse(endpoint)
	if err != nil || u.Host == "" {
		return nil, fmt.Errorf("s3: bad endpoint %q (want https://host)", endpoint)
	}
	c, err := minio.New(u.Host, &minio.Options{
		Creds:        credentials.NewStaticV4(accessKey, secretKey, ""),
		Secure:       u.Scheme == "https",
		Region:       region,
		BucketLookup: minio.BucketLookupPath, // works everywhere, incl. R2 and local fakes
	})
	if err != nil {
		return nil, err
	}
	if prefix != "" && !strings.HasSuffix(prefix, "/") {
		prefix += "/"
	}
	return &S3Store{c: c, bucket: bucket, prefix: prefix, endpoint: u.Host}, nil
}

func (s *S3Store) String() string {
	return fmt.Sprintf("s3://%s/%s (%s)", s.bucket, s.prefix, s.endpoint)
}

func (s *S3Store) Put(ctx context.Context, key string, r io.Reader, size int64) error {
	_, err := s.c.PutObject(ctx, s.bucket, s.prefix+key, r, size, minio.PutObjectOptions{
		ContentType: "application/octet-stream",
	})
	return err
}

func (s *S3Store) Get(ctx context.Context, key string) (io.ReadCloser, error) {
	obj, err := s.c.GetObject(ctx, s.bucket, s.prefix+key, minio.GetObjectOptions{})
	if err != nil {
		return nil, err
	}
	// GetObject is lazy; Stat surfaces a missing key now rather than mid-response.
	if _, err := obj.Stat(); err != nil {
		obj.Close()
		if minio.ToErrorResponse(err).Code == minio.NoSuchKey {
			return nil, ErrNotFound
		}
		return nil, err
	}
	return obj, nil
}

func (s *S3Store) Delete(ctx context.Context, key string) error {
	return s.c.RemoveObject(ctx, s.bucket, s.prefix+key, minio.RemoveObjectOptions{})
}

// ---- plain HTTP (the Worker's R2 binding, reached from the container) ----

// HTTPStore speaks the smallest object protocol there is: PUT, GET and DELETE
// on <base>/<key>, 404 for a missing key. On Cloudflare the container calls
// http://r2.internal/..., and the Worker answers it with its R2 binding, so
// no storage credentials exist anywhere (cloud/worker.ts).
type HTTPStore struct {
	base string
	c    *http.Client
}

func (h *HTTPStore) String() string { return h.base }

func (h *HTTPStore) url(key string) (string, error) {
	if key == "" || strings.Contains(key, "..") || strings.HasPrefix(key, "/") {
		return "", fmt.Errorf("bad object key %q", key)
	}
	return h.base + "/" + key, nil
}

func (h *HTTPStore) do(ctx context.Context, method, key string, body io.Reader, size int64) (*http.Response, error) {
	u, err := h.url(key)
	if err != nil {
		return nil, err
	}
	req, err := http.NewRequestWithContext(ctx, method, u, body)
	if err != nil {
		return nil, err
	}
	if body != nil {
		req.ContentLength = size
	}
	return h.c.Do(req)
}

func (h *HTTPStore) Put(ctx context.Context, key string, r io.Reader, size int64) error {
	resp, err := h.do(ctx, "PUT", key, io.LimitReader(r, size), size)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode/100 != 2 {
		msg, _ := io.ReadAll(io.LimitReader(resp.Body, 512))
		return fmt.Errorf("put %s: %s %s", key, resp.Status, msg)
	}
	return nil
}

func (h *HTTPStore) Get(ctx context.Context, key string) (io.ReadCloser, error) {
	resp, err := h.do(ctx, "GET", key, nil, 0)
	if err != nil {
		return nil, err
	}
	switch {
	case resp.StatusCode == http.StatusNotFound:
		resp.Body.Close()
		return nil, ErrNotFound
	case resp.StatusCode/100 != 2:
		resp.Body.Close()
		return nil, fmt.Errorf("get %s: %s", key, resp.Status)
	}
	return resp.Body, nil
}

func (h *HTTPStore) Delete(ctx context.Context, key string) error {
	resp, err := h.do(ctx, "DELETE", key, nil, 0)
	if err != nil {
		return err
	}
	resp.Body.Close()
	if resp.StatusCode/100 != 2 && resp.StatusCode != http.StatusNotFound {
		return fmt.Errorf("delete %s: %s", key, resp.Status)
	}
	return nil
}
