// prfect: end-to-end encryption where the passkey *is* the key.
//
//	prfect login           enroll this machine as a trusted device (login.go)
//	prfect upload path...  encrypt-only: never holds a decryption key
//	prfect download id...  decrypts via your browser tab (pair.go)
//	prfect upgrade         self-update from GitHub Releases (update.go)
//	prfect serve           the server (server.go)
//
// The commands and their help live in cli.go.
package main

import (
	"bytes"
	"context"
	"crypto/ecdh"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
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

	"github.com/spf13/cobra"
)

func serveCommand() *cobra.Command {
	c := &cobra.Command{
		Use:   "serve",
		Short: "Run a prfect server",
		Long: `Run the prfect server: the web vault, its API, and storage for sealed boxes.
It stores only ciphertext and public keys; it can't decrypt anything.`,
		Example: `prfect serve
prfect serve --rp-id vault.example.com --origin https://vault.example.com --blobs s3://bucket/prfect`,
		GroupID: "host",
		Args:    cobra.NoArgs,
	}
	f := c.Flags()
	addr := f.String("addr", ":8787", "listen address")
	dbPath := f.String("db", "", "SQLite database (metadata only) (default ~/.prfect/<rp-id>/prfect.db)")
	blobSpec := f.String("blobs", "", "sealed-box storage: a directory, s3://bucket/prefix or http://host/prefix (default <db>.blobs)")
	rpID := f.String("rp-id", "localhost", "WebAuthn relying party ID: the site's domain")
	origin := f.String("origin", "", "allowed origins, comma separated (default http://localhost<addr>)")
	backup := f.Bool("backup-db", false, "copy the database to blob storage, and restore it at boot")
	ipHeader := f.String("client-ip-header", "", "trust this header for client IPs (only behind a proxy that sets it)")
	saltVersion := f.Int("prf-salt-version", prfSaltVersion, "PRF salt version for passkey slots; older slots upgrade at their next sign-in (docs/ROTATION.md)")
	c.Run = func(*cobra.Command, []string) {
		if _, ok := prfSalts[*saltVersion]; !ok {
			log.Fatalf("--prf-salt-version: no salt version %d", *saltVersion)
		}
		prfSaltVersion = *saltVersion
		if *origin == "" {
			*origin = "http://localhost" + *addr
		}
		trustedIPHeader = *ipHeader

		if *dbPath == "" {
			p, err := defaultDBPath(*rpID)
			if err != nil {
				log.Fatal(err)
			}
			*dbPath = p
		}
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
	return c
}

// defaultDBPath keeps each server's data out of the working tree, in one folder
// per relying party: ~/.prfect/localhost, ~/.prfect/prfect.<tailnet>.ts.net.
// Passkeys are bound to the rp-id, so data from different hosts can't be mixed
// anyway.
func defaultDBPath(rpID string) (string, error) {
	home, err := os.UserHomeDir()
	if err != nil {
		return "", fmt.Errorf("no home directory for the default --db (pass --db): %w", err)
	}
	host := filepath.Base(filepath.Clean(rpID)) // an rp-id is a bare domain; keep it one path element
	if host == "." || host == string(filepath.Separator) {
		host = "localhost"
	}
	dir := filepath.Join(home, ".prfect", host)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return "", err
	}
	return filepath.Join(dir, "prfect.db"), nil
}

// ---- upload ----

func pinPath() string {
	dir, _ := os.UserConfigDir()
	return filepath.Join(dir, "prfect", "pins.json")
}

func uploadCommand() *cobra.Command {
	c := &cobra.Command{
		Use:     "upload [flags] <file-or-folder>...",
		Aliases: []string{"ingest"},
		Short:   "Encrypt files or folders into your vault",
		Long: `Seal each file or folder to your account's public key and upload it.
This machine can add to the vault but can't read it.

By default it signs in as this trusted device (see prfect login).
With an upload token from the web vault it needs no login, which suits
scripts and servers; add --pin so the server can't substitute its own key.

Everything is sealed post-quantum (X-Wing), to the account's suite-3 key.
A trusted device confirms that key with your vault tab the first time;
a token needs --pq-pin, which the vault shows next to the token.`,
		Example: `prfect upload notes.md photos/
prfect upload --title "Board deck" deck.pdf
prfect upload --token prf_… --pin 3f2a… --pq-pin 9c1d… backup.tar`,
		GroupID: "vault",
		Args:    needArgs("file or folder"),
	}
	f := c.Flags()
	server := serverFlag(c)
	token := f.String("token", os.Getenv("PRFECT_TOKEN"), "upload token from the web vault (or $PRFECT_TOKEN)")
	pin := f.String("pin", "", "account key fingerprint to require (default: trust on first use)")
	title := f.String("title", "", "title in the vault (one path only; default: the file name)")
	pqPin := f.String("pq-pin", "", "with --token: the post-quantum key's fingerprint, from the vault (needed the first time)")
	c.Run = func(_ *cobra.Command, args []string) {
		if *title != "" && len(args) > 1 {
			log.Fatal("--title applies to a single file or folder")
		}
		sl := newSealer(*server, *token, *pin, *pqPin)
		*server, *token = sl.server, sl.token

		// 3. Seal and upload each file. After this the plaintext only exists on
		//    this machine and on whichever device holds the passkey.
		host, _ := os.Hostname()
		for _, path := range args {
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
			id, sealed, err := sl.put(meta, label, content)
			if err != nil {
				log.Fatalf("%s: %v", path, err)
			}
			what := name
			if meta.Kind == "folder" {
				what = fmt.Sprintf("%s/ (%d files)", name, meta.Files)
			}
			okf("sealed %s as #%d %s", what, id, dimStyle.Render(fmt.Sprintf("(%s → %s sealed, post-quantum)", humanBytes(len(content)), humanBytes(sealed))))
		}
	}
	return c
}

// sealer can seal items to the account and upload them: as this trusted
// device, or with an upload token. It never holds a key that opens anything.
type sealer struct {
	server, token string
	suite         *BoxSuite
	pub           []byte
}

// newSealer signs in, fetches the account's key and pins it (steps 1-2b of
// prfect upload). Problems are fatal: it's for commands.
func newSealer(serverV, tokenV, pinV, pqPinV string) *sealer {
	server, token, pin, pqPin := &serverV, &tokenV, &pinV, &pqPinV
	*server = strings.TrimRight(*server, "/")
	var dev *deviceConfig
	var followKey []byte
	if *token == "" {
		// No token: act as this machine's trusted device (prfect login).
		d, _, t, err := deviceSession(*server)
		var moved *errPinMoved
		if errors.As(err, &moved) {
			// Rotated, and this device has no hand-off key yet: confirm the
			// new key with the tab once (follow.go), then carry on.
			link, perr := startPairing(*server, "prfect upload (confirming a rotated account key)", nil, true)
			if perr != nil {
				log.Fatalf("%v\n(%v)", moved, perr)
			}
			link.close()
			d, _, t, err = deviceSession(*server)
		}
		if err != nil {
			log.Fatal(err)
		}
		dev, *token = d, t
	} else {
		// "prf_….<F>": F is the token's rotation hand-off key, never sent.
		*token, followKey = splitToken(*token)
	}

	// 1. Fetch the account public key. This is the only key ingest ever has.
	req, _ := http.NewRequest("GET", *server+"/api/pubkey", nil)
	req.Header.Set("Authorization", "Bearer "+*token)
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		log.Fatal(err)
	}
	var pk struct {
		User        string        `json:"user"`
		Suite       byte          `json:"suite"`
		PublicKey   string        `json:"publicKey"`
		Fingerprint string        `json:"fingerprint"`
		Keys        []pubKeyEntry `json:"keys"`
		Expires     int64         `json:"tokenExpires"`
		Error       string        `json:"error"`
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
	//    A trusted device pinned at enrollment (and follows rotations in
	//    deviceSession); a token pins in pins.json and follows here.
	pins := tokenPins{}
	if b, err := os.ReadFile(pinPath()); err == nil {
		json.Unmarshal(b, &pins)
	}
	key := *server + "#" + pk.User
	if dev != nil {
		if pk.PublicKey != dev.AccountPub {
			log.Fatalf("REFUSING: the server's account key %s isn't the one this device pinned", fp)
		}
	} else {
		first := pins[key] == "" && *pin == ""
		changed, n, err := checkTokenPin(pins, key, *pin, fp, raw, followKey, func() ([]Rotation, error) {
			l, err := fetchRotations(*server, *token)
			if err != nil {
				return nil, err
			}
			return l.Rotations, nil
		})
		if err != nil {
			log.Fatal(err)
		}
		if changed {
			os.MkdirAll(filepath.Dir(pinPath()), 0o700)
			b, _ := json.MarshalIndent(pins, "", "  ")
			os.WriteFile(pinPath(), b, 0o600)
		}
		switch {
		case n > 0:
			okf("followed %s to the new account key %s %s", plural(n, "key rotation"), boldStyle.Render(fp), dimStyle.Render("(statement verified with this token's hand-off key)"))
		case first:
			notef("pinned %s's account key %s %s", pk.User, boldStyle.Render(fp), dimStyle.Render("(first use: compare it with the web vault)"))
		}
		if pk.Expires > 0 {
			if left := time.Until(time.Unix(pk.Expires, 0)); left < 14*24*time.Hour {
				warnf("this upload token expires in %s (%s): make a new one in the vault", left.Round(time.Hour), time.Unix(pk.Expires, 0).Format("2 Jan 2006"))
			}
		}
	}

	// 2b. Seal to the suite-3 key, once it's authenticated (pq.go). The
	//     P-256 key pinned above is only the account's identity now.
	listed := listedKey(pk.Keys, pqSuite)
	var pub []byte
	var changed bool
	if dev != nil {
		pub, changed, err = pqKeyForDevice(dev, listed, func() ([]byte, error) {
			notef("Asking your vault tab to confirm the post-quantum key (once per key)…")
			link, err := startPairing(*server, "prfect upload (confirming the post-quantum key)", nil, true)
			if err != nil {
				return nil, err
			}
			defer link.close()
			return link.pqKey()
		})
		if err == nil && changed {
			// Only the key: the pairing above may have saved this device's
			// hand-off key, which dev doesn't have.
			err = updateDevice(*server, dev, func(c *deviceConfig) { c.PQPub = dev.PQPub })
		}
	} else {
		var n int
		pub, changed, n, err = pqKeyForToken(pins, key+"#3", *pqPin, listed, followKey, func() ([]Rotation, error) {
			l, err := fetchRotations(*server, *token)
			if err != nil {
				return nil, err
			}
			return l.Rotations, nil
		})
		if err == nil && (changed || n > 0) {
			b, _ := json.MarshalIndent(pins, "", "  ")
			err = os.WriteFile(pinPath(), b, 0o600)
		}
		if err == nil && n > 0 {
			okf("followed %s to the new post-quantum key %s %s", plural(n, "key rotation"), boldStyle.Render(fingerprint(pub)), dimStyle.Render("(statement verified with this token's hand-off key)"))
			changed = false // said already
		}
	}
	if err != nil {
		log.Fatal(err)
	}
	if changed {
		notef("pinned the post-quantum key %s", boldStyle.Render(fingerprint(pub)))
	}
	suite, raw = boxSuites[pqSuite], pub
	return &sealer{server: *server, token: *token, suite: suite, pub: raw}
}

// put seals one item and its label, and uploads them. It returns the new
// item's id and the sealed size.
func (s *sealer) put(meta SealMeta, label ItemLabel, content []byte) (int64, int, error) {
	box, err := seal(s.suite, s.pub, meta, content)
	if err != nil {
		return 0, 0, err
	}
	sealedLabel, err := sealLabel(s.suite, s.pub, label)
	if err != nil {
		return 0, 0, err
	}
	req, _ := http.NewRequest("POST", s.server+"/api/blobs", bytes.NewReader(box))
	req.Header.Set("Authorization", "Bearer "+s.token)
	req.Header.Set("Content-Type", "application/octet-stream")
	req.Header.Set("X-Prfect-Label", b64u(sealedLabel))
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		return 0, 0, err
	}
	body, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.StatusCode != 200 {
		return 0, 0, errors.New(strings.TrimSpace(string(body)))
	}
	var made struct{ ID int64 }
	json.Unmarshal(body, &made)
	return made.ID, len(box), nil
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
	okf("selftest passed")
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
// PRFECT_SERVER=http://localhost:8787 (or --server).
func defaultServer() string {
	if v := os.Getenv("PRFECT_SERVER"); v != "" {
		return v
	}
	return productionServer
}
