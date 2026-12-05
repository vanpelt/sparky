package main

// The Mac app's vault, as prfectd sees it (docs/VAULT-APP.md).
//
// The app keeps each credential in a device box, sealed to its Secure
// Enclave keys. prfectd never holds those keys, nor a box it could open:
//
//   - The app registers (POST /v1/vault): its public keys and which
//     credentials its vault holds, again every minute. While it's
//     registered, a request for one of those credentials waits for the app
//     instead of asking your tab, and the app answers it on /v1/answer with
//     the secret (or a deny), after Touch ID or under an unlock in force.
//   - A refresh (POST /v1/vault/refresh) asks your tab to seal every
//     credential to the app's public keys, and hands the app the boxes. The
//     tab seals them (web/crypto.js sealDeviceBox), so prfectd only ever
//     carries them sealed.
//
// The app is trusted the way the pane's approvals are: it's a process of
// yours on this socket (0600, peer uid checked). A same-user process could
// also answer a request with a secret of its own choosing; checking the
// caller's code signature is the next step (VAULT-APP.md).

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net/http"
	"os"
	"time"

	"github.com/spf13/cobra"
)

// vaultHeartbeat: a registration lasts this long without being renewed
// (the app renews every minute), so an app that quit stops holding
// requests and your tab answers them again.
const vaultHeartbeat = 150 * time.Second

// vaultBox is one sealed credential, as the tab sends it and the app keeps
// it: the box, and what the catalog needs to list it (no secret).
type vaultBox struct {
	ID    int64    `json:"id"`
	Name  string   `json:"name"`
	Hosts []string `json:"hosts"`
	Env   string   `json:"env,omitempty"`
	Box   string   `json:"box"` // base64url: 0x01 ‖ ephemeral P-256 ‖ ML-KEM-768 ciphertext ‖ AES-256-GCM
}

// vaultPlain is what a box opens to: the credential as the tab would have
// lent it (its sealed metadata and content), so parseCredential takes it.
type vaultPlain struct {
	Name    string `json:"name"`
	Kind    string `json:"kind"`
	Content string `json:"content"` // base64url
}

// macVault is the app's registration.
type macVault struct {
	pub  []byte
	ids  map[int64]bool
	seen time.Time
}

// vaultAnswer is the app's answer to a request that waits for its vault.
type vaultAnswer struct {
	plain []byte
	ttl   time.Duration
	err   error
}

// vaultHas says whether the app's vault holds credential id now.
func (d *daemon) vaultHas(id int64) bool {
	d.mu.Lock()
	defer d.mu.Unlock()
	v := d.vault
	return v != nil && time.Since(v.seen) < vaultHeartbeat && v.ids[id]
}

// vaultCredential reads what the app opened into a credential.
func vaultCredential(id int64, plain []byte) (*credential, error) {
	var p vaultPlain
	if err := json.Unmarshal(plain, &p); err != nil {
		return nil, fmt.Errorf("#%d: the vault's copy isn't valid: %v", id, err)
	}
	content, err := base64.RawURLEncoding.DecodeString(p.Content)
	if err != nil {
		return nil, fmt.Errorf("#%d: the vault's copy isn't valid: %v", id, err)
	}
	return parseCredential(id, SealMeta{Name: p.Name, Kind: p.Kind}, content)
}

// sealForVault asks your tab to seal every credential to the Mac app's
// vault keys (pub: BoxPublicKeys.rawRepresentation).
func (t tabAsker) sealForVault(pub []byte, info *rexInfo) ([]vaultBox, error) {
	link, err := startPairingWith(t.srv, "prfect app", nil, pairOpts{onHello: t.onHello, browser: t.browser, wait: 5 * time.Minute, rex: info,
		purpose: "Keep your credentials in the prfect app on " + info.Session + ", sealed to its Secure Enclave, so it can lend them with Touch ID without this tab."})
	if err != nil {
		return nil, err
	}
	defer link.close()
	if err := link.send(pairMsg{Type: "vault", Pub: b64u(pub)}); err != nil {
		return nil, err
	}
	w, err := link.c.next(time.Now().Add(5 * time.Minute))
	if err != nil {
		return nil, err
	}
	var reply pairMsg
	if err := link.in.open(w, &reply); err != nil {
		return nil, err
	}
	switch reply.Type {
	case "vault":
		return reply.Boxes, nil
	case "deny":
		return nil, errDenied{reply.Reason}
	default:
		return nil, fmt.Errorf("your prfect tab doesn't know this request (%q): reload it to get the newest version", reply.Type)
	}
}

// vaultRoutes adds the vault's endpoints to the control socket.
func (d *daemon) vaultRoutes(mux *http.ServeMux) {
	fail := func(w http.ResponseWriter, code int, err error) { http.Error(w, err.Error(), code) }
	// The app's registration, renewed every minute.
	mux.HandleFunc("POST /v1/vault", func(w http.ResponseWriter, r *http.Request) {
		var q struct {
			Pub string  `json:"pub"`
			IDs []int64 `json:"ids"`
		}
		if err := json.NewDecoder(io.LimitReader(r.Body, 1<<20)).Decode(&q); err != nil {
			fail(w, http.StatusBadRequest, err)
			return
		}
		pub, err := base64.RawURLEncoding.DecodeString(q.Pub)
		if err != nil || len(pub) != 1+65+1184 || pub[0] != 1 {
			fail(w, http.StatusBadRequest, errors.New("pub: a vault's public keys (0x01 ‖ P-256 ‖ ML-KEM-768)"))
			return
		}
		ids := map[int64]bool{}
		for _, id := range q.IDs {
			ids[id] = true
		}
		d.mu.Lock()
		changed := d.vault == nil || len(d.vault.ids) != len(ids)
		d.vault = &macVault{pub: pub, ids: ids, seen: time.Now()}
		d.mu.Unlock()
		if changed {
			d.logf(true, "the prfect app's vault holds %d credential%s: it answers for them", len(ids), pluralS(len(ids)))
			d.notify()
		}
		json.NewEncoder(w).Encode(map[string]bool{"ok": true})
	})
	// The app quit, or forgot its vault.
	mux.HandleFunc("DELETE /v1/vault", func(w http.ResponseWriter, r *http.Request) {
		d.mu.Lock()
		had := d.vault != nil
		d.vault = nil
		d.mu.Unlock()
		if had {
			d.logf(true, "the prfect app's vault stepped aside: your tab answers again")
			d.notify()
		}
		json.NewEncoder(w).Encode(map[string]bool{"ok": true})
	})
	// A refresh: your tab seals every credential to the app's keys.
	mux.HandleFunc("POST /v1/vault/refresh", func(w http.ResponseWriter, r *http.Request) {
		var q struct {
			Pub string `json:"pub"`
		}
		json.NewDecoder(io.LimitReader(r.Body, 1<<16)).Decode(&q)
		pub, err := base64.RawURLEncoding.DecodeString(q.Pub)
		if err != nil || len(pub) != 1+65+1184 || pub[0] != 1 {
			fail(w, http.StatusBadRequest, errors.New("pub: a vault's public keys (0x01 ‖ P-256 ‖ ML-KEM-768)"))
			return
		}
		t, ok := d.ask.(tabAsker)
		if !ok {
			fail(w, http.StatusNotImplemented, errors.New("no tab to refresh from"))
			return
		}
		d.mu.Lock()
		info := d.info()
		d.mu.Unlock()
		boxes, err := t.sealForVault(pub, &info)
		if err != nil {
			d.logf(false, "the vault wasn't refreshed: %v", err)
			fail(w, http.StatusBadGateway, err)
			return
		}
		d.logf(true, "your tab sealed %d credential%s for the prfect app's vault", len(boxes), pluralS(len(boxes)))
		json.NewEncoder(w).Encode(map[string]any{"boxes": boxes})
	})
}

// daemonVaultCommand is how the app reaches the endpoints above: JSON in on
// stdin, JSON out on stdout. Hidden: it's the app's, not yours.
func daemonVaultCommand() *cobra.Command {
	return &cobra.Command{
		Use:    "vault <register|refresh|leave>",
		Short:  "The prfect app's vault (docs/VAULT-APP.md)",
		Hidden: true,
		Args:   cobra.ExactArgs(1),
		Run: func(_ *cobra.Command, args []string) {
			var method, path string
			switch args[0] {
			case "register":
				method, path = "POST", "/v1/vault"
			case "refresh":
				method, path = "POST", "/v1/vault/refresh"
			case "leave":
				method, path = "DELETE", "/v1/vault"
			default:
				log.Fatalf("vault: register, refresh or leave, not %q", args[0])
			}
			var body any
			if method == "POST" {
				in, err := io.ReadAll(io.LimitReader(os.Stdin, 1<<20))
				if err != nil {
					log.Fatal(err)
				}
				body = json.RawMessage(bytes.TrimSpace(in))
			}
			out, err := daemonCall(method, path, body)
			if err != nil {
				log.Fatal(err)
			}
			os.Stdout.Write(out)
		},
	}
}
