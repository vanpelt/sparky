// prfect: end-to-end encryption where the passkey *is* the key.
//
//	prfect serve    [-addr :8787] [-db prfect.db] [-blobs DIR|s3://bucket/prefix] [-rp-id localhost] [-origin http://localhost:8787]
//	prfect login    -server URL           (enroll this machine as a trusted device; login.go)
//	prfect upload   -server URL path...   (encrypt-only: never holds a decryption key)
//	prfect download -server URL id...     (decrypts via your browser tab; see pair.go)
//	prfect selftest
package main

import (
	"bytes"
	"context"
	"crypto/ecdh"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"log"
	"mime"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"syscall"
	"time"
)

func main() {
	if len(os.Args) < 2 {
		usage()
	}
	switch os.Args[1] {
	case "serve":
		serve(os.Args[2:])
	case "upload":
		uploadCmd(os.Args[2:])
	case "download":
		downloadCmd(os.Args[2:])
	case "ingest", "open": // the old names, for a while
		fmt.Fprintf(os.Stderr, "note: `prfect %s` is now `prfect %s`\n", os.Args[1], map[string]string{"ingest": "upload", "open": "download"}[os.Args[1]])
		if os.Args[1] == "ingest" {
			uploadCmd(os.Args[2:])
		} else {
			downloadCmd(os.Args[2:])
		}
	case "login":
		loginCmd(os.Args[2:])
	case "logout":
		logoutCmd(os.Args[2:])
	case "selftest":
		selftest()
	case "version", "-version", "--version":
		fmt.Println("prfect", version)
	default:
		usage()
	}
}

func usage() {
	fmt.Fprintln(os.Stderr, `usage:
  prfect serve    [-addr :8787] [-db prfect.db] [-blobs DIR|s3://bucket/prefix|http://host] [-rp-id localhost] [-origin http://localhost:8787] [-backup-db]
  prfect login    [-server URL] [-touchid] [-keystore auto|secure-enclave|file]
  prfect upload   [-server URL] [-title T] file-or-folder...    (as this trusted device)
  prfect upload   [-server URL] -token prf_... [-pin FINGERPRINT] file-or-folder...
  prfect download [-server URL] [-dir .] [-force] item-id...    (needs prfect login)
  prfect logout   [-server URL]
  prfect selftest
  prfect version

The server is $PRFECT_SERVER, or https://prfect.cvp.sh.
For a local server: PRFECT_SERVER=http://localhost:8787`)
	os.Exit(2)
}

func serve(args []string) {
	fs := flag.NewFlagSet("serve", flag.ExitOnError)
	addr := fs.String("addr", ":8787", "listen address")
	dbPath := fs.String("db", "prfect.db", "SQLite database path (metadata only)")
	blobSpec := fs.String("blobs", "", "where sealed boxes live: a directory (default <db>.blobs), s3://bucket/prefix or http://host/prefix (see README)")
	rpID := fs.String("rp-id", "localhost", "WebAuthn relying party id (the site's domain)")
	origin := fs.String("origin", "", "allowed origin(s), comma separated (default http://localhost<addr>)")
	backup := fs.Bool("backup-db", false, "keep a copy of the database in the blob store, and restore it at boot (for hosts with scratch disks, like Cloudflare Containers)")
	ipHeader := fs.String("client-ip-header", "", "trust this header for the client's IP (only behind a proxy that sets it, e.g. X-Prfect-Client-IP from the Cloudflare Worker)")
	fs.Parse(args)
	if *origin == "" {
		*origin = "http://localhost" + *addr
	}
	trustedIPHeader = *ipHeader

	if *blobSpec == "" {
		*blobSpec = strings.TrimSuffix(*dbPath, filepath.Ext(*dbPath)) + ".blobs"
	}
	blobs, err := OpenBlobStore(*blobSpec)
	if err != nil {
		log.Fatal(err)
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	if *backup {
		if err := restoreDB(ctx, blobs, *dbPath); err != nil {
			log.Fatalf("backup: %v", err)
		}
	}
	store, err := OpenStore(*dbPath)
	if err != nil {
		log.Fatal(err)
	}
	if n, err := store.MigrateV1Blobs(ctx, blobs); err != nil {
		log.Fatalf("moving inline blobs to %s: %v", blobs, err)
	} else if n > 0 {
		log.Printf("moved %d inline blob(s) from SQLite into %s", n, blobs)
	}
	var bk *dbBackup
	if *backup {
		bk = newDBBackup(store, blobs, *dbPath)
		if err := bk.snapshot(ctx); err != nil { // also proves the store is writable
			log.Fatalf("backup: %v", err)
		}
		go bk.run(ctx)
	}
	srv, err := NewServer(store, blobs, *rpID, strings.Split(*origin, ","))
	if err != nil {
		log.Fatal(err)
	}
	hs := &http.Server{Addr: *addr, Handler: srv.Routes()}
	go func() {
		<-ctx.Done()
		log.Printf("shutting down")
		if bk != nil {
			c, cancel := context.WithTimeout(context.Background(), 10*time.Second)
			if err := bk.snapshot(c); err != nil {
				log.Printf("backup: final snapshot: %v", err)
			}
			cancel()
		}
		c, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		hs.Shutdown(c) // long polls don't finish on their own; they get cut off
		hs.Close()
	}()
	log.Printf("prfect listening on %s (rp-id %s, origin %s, db %s, blobs %s)", *addr, *rpID, *origin, *dbPath, blobs)
	if err := hs.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
		log.Fatal(err)
	}
}

// ---- upload ----

func pinPath() string {
	dir, _ := os.UserConfigDir()
	return filepath.Join(dir, "prfect", "pins.json")
}

func uploadCmd(args []string) {
	fs := flag.NewFlagSet("upload", flag.ExitOnError)
	server := fs.String("server", defaultServer(), "prfect server URL (or $PRFECT_SERVER)")
	token := fs.String("token", os.Getenv("PRFECT_TOKEN"), "ingest token (or $PRFECT_TOKEN); default: this machine's trusted device")
	pin := fs.String("pin", "", "expected account key fingerprint (default: trust on first use)")
	title := fs.String("title", "", "title shown in the vault (default: the file or folder name; one path only)")
	fs.Parse(args)
	if fs.NArg() == 0 {
		usage()
	}
	if *title != "" && fs.NArg() > 1 {
		log.Fatal("-title applies to a single file or folder")
	}
	*server = strings.TrimRight(*server, "/")
	if *token == "" {
		// No token: act as this machine's trusted device (prfect login).
		_, _, t, err := deviceSession(*server)
		if err != nil {
			log.Fatal(err)
		}
		*token = t
	}

	// 1. Fetch the account public key. This is the only key ingest ever has.
	req, _ := http.NewRequest("GET", *server+"/api/pubkey", nil)
	req.Header.Set("Authorization", "Bearer "+*token)
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		log.Fatal(err)
	}
	var pk struct {
		User        string `json:"user"`
		Suite       byte   `json:"suite"`
		PublicKey   string `json:"publicKey"`
		Fingerprint string `json:"fingerprint"`
		Error       string `json:"error"`
	}
	json.NewDecoder(resp.Body).Decode(&pk)
	resp.Body.Close()
	if resp.StatusCode != 200 {
		log.Fatalf("pubkey: %s", pk.Error)
	}
	raw, err := base64.RawURLEncoding.DecodeString(strings.TrimRight(pk.PublicKey, "="))
	if err != nil {
		log.Fatal(err)
	}
	if pk.Suite == 0 {
		pk.Suite = defaultSuite // servers from before suites were named
	}
	suite, err := suiteByID(pk.Suite)
	if err != nil {
		log.Fatalf("%v: the account moved to a newer format, so update prfect", err)
	}
	if _, err := suite.PublicKey(raw); err != nil {
		log.Fatal(err)
	}
	fp := fingerprint(raw) // computed locally, never trust the server's claim

	// 2. Pin it. A malicious server could otherwise swap in its own key and
	//    read everything ingested from then on.
	pins := map[string]string{}
	if b, err := os.ReadFile(pinPath()); err == nil {
		json.Unmarshal(b, &pins)
	}
	key := *server + "#" + pk.User
	switch {
	case *pin != "" && *pin != fp:
		log.Fatalf("REFUSING: account key %s does not match -pin %s", fp, *pin)
	case pins[key] != "" && pins[key] != fp:
		log.Fatalf("REFUSING: account key changed! pinned %s, server now says %s\n(delete it from %s if you rotated on purpose)", pins[key], fp, pinPath())
	case pins[key] == "":
		pins[key] = fp
		os.MkdirAll(filepath.Dir(pinPath()), 0o700)
		b, _ := json.MarshalIndent(pins, "", "  ")
		os.WriteFile(pinPath(), b, 0o600)
		fmt.Printf("pinned %s's account key %s (trust on first use; compare with the web UI)\n", pk.User, fp)
	}

	// 3. Seal and upload each file. After this the plaintext only exists on
	//    this machine and on whichever device holds the passkey.
	host, _ := os.Hostname()
	for _, path := range fs.Args() {
		st, err := os.Stat(path)
		if err != nil {
			log.Fatal(err)
		}
		name := filepath.Base(filepath.Clean(path))
		meta := SealMeta{Name: name, Source: host, Modified: st.ModTime().Unix()}
		label := ItemLabel{Title: name, Kind: "file"}
		var content []byte
		if st.IsDir() {
			// A folder is one item: a tar of its files (folder.go).
			var n int
			if content, n, err = tarDir(path, maxBlob); err != nil {
				log.Fatalf("%s: %v", path, err)
			}
			meta.Type, meta.Kind, meta.Files = folderType, "folder", n
			label.Kind, label.Files = "folder", n
		} else {
			if content, err = os.ReadFile(path); err != nil {
				log.Fatal(err)
			}
			meta.Type = mime.TypeByExtension(filepath.Ext(path))
			if isSQLite(content) { // opens in the vault's database editor
				meta.Type, meta.Kind, label.Kind = sqliteType, "database", "database"
			}
		}
		meta.Size = len(content)
		if *title != "" {
			label.Title = *title
		}
		box, err := seal(suite, raw, meta, content)
		if err != nil {
			log.Fatal(err)
		}
		sealedLabel, err := sealLabel(suite, raw, label)
		if err != nil {
			log.Fatal(err)
		}
		req, _ := http.NewRequest("POST", *server+"/api/blobs", bytes.NewReader(box))
		req.Header.Set("Authorization", "Bearer "+*token)
		req.Header.Set("Content-Type", "application/octet-stream")
		req.Header.Set("X-Prfect-Label", b64u(sealedLabel))
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			log.Fatal(err)
		}
		body, _ := io.ReadAll(resp.Body)
		resp.Body.Close()
		if resp.StatusCode != 200 {
			log.Fatalf("%s: %s", path, body)
		}
		what := name
		if meta.Kind == "folder" {
			what = fmt.Sprintf("%s/ (%d files)", name, meta.Files)
		}
		fmt.Printf("sealed %s (%d bytes -> %d) %s", what, len(content), len(box), body)
	}
}

// ---- selftest: seal/open roundtrip + store smoke test ----

func selftest() {
	priv, _ := ecdh.P256().GenerateKey(rand.Reader)
	msg := []byte("the server never sees this")
	box, err := seal(boxSuites[defaultSuite], priv.PublicKey().Bytes(), SealMeta{Name: "hello.txt", Size: len(msg)}, msg)
	check(err)
	meta, pt, err := open(dhkemKey(priv), box)
	check(err)
	if meta.Name != "hello.txt" || !bytes.Equal(pt, msg) {
		log.Fatal("roundtrip mismatch")
	}
	if len(box) != 1+65+4+len(`{"name":"hello.txt","size":26}`)+len(msg)+16 {
		log.Fatalf("unexpected v2 box size %d", len(box))
	}
	box[len(box)-1] ^= 1
	if _, _, err := open(dhkemKey(priv), box); err == nil {
		log.Fatal("tamper not detected")
	}
	dir, _ := os.MkdirTemp("", "prfect")
	defer os.RemoveAll(dir)
	st, err := OpenStore(filepath.Join(dir, "t.db"))
	check(err)
	u := &User{Handle: []byte("h"), Name: "t"}
	check(st.CreateUser(u))
	check(st.SetupAccount(u.ID, defaultSuite, priv.PublicKey().Bytes(), []byte("w"), []byte("r"), []byte("a")))
	if st.SetupAccount(u.ID, defaultSuite, priv.PublicKey().Bytes(), nil, nil, nil) == nil {
		log.Fatal("setup should be once-only")
	}
	fmt.Println("selftest ok", time.Now().Format(time.Kitchen))
}

func check(err error) {
	if err != nil {
		log.Fatal(err)
	}
}

// productionServer is where the CLI goes unless told otherwise.
const productionServer = "https://prfect.cvp.sh"

// version is set at release time (-ldflags "-X main.version=...").
var version = "dev"

// defaultServer is $PRFECT_SERVER, or prfect.cvp.sh. For local development:
// PRFECT_SERVER=http://localhost:8787 (or -server).
func defaultServer() string {
	if v := os.Getenv("PRFECT_SERVER"); v != "" {
		return v
	}
	return productionServer
}
