package main

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	_ "embed"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"net/http"
	"os"
	"os/exec"
	"os/user"
	"path/filepath"
	"runtime"
	"strings"
	"time"

	"github.com/spf13/cobra"
)

// The CLI side of trusted devices (the server side is devices.go).
//
//	prfect login    enroll this machine: approve it once in the browser
//	prfect logout   forget it here (remove it in the web UI to revoke)
//
// The device key lives in the Secure Enclave when there is one (se.swift,
// compiled on first use), otherwise in a 0600 file. The server records which,
// as reported by the device: an unsigned CLI has no way to *prove* where its
// key lives (that takes App Attest, which needs a signed app).

//go:embed se.swift
var seSource []byte

func configDir() string {
	dir, _ := os.UserConfigDir()
	return filepath.Join(dir, "prfect")
}

type deviceConfig struct {
	ID         string `json:"id"`
	User       string `json:"user"`
	Label      string `json:"label"`
	Storage    string `json:"storage"` // secure-enclave | file | file-broker
	KeyFile    string `json:"keyFile"`
	AccountPub string `json:"accountPub"` // pinned when the enrollment was approved
	Suite      byte   `json:"suite"`
	PQPub      string `json:"pqPub,omitempty"` // the suite-3 key, as the tab confirmed it (pq.go)
	// Follow is this device's rotation hand-off key, from the tab over the
	// pairing channel: it verifies the statements that let the pin follow a
	// key rotation (follow.go). Empty until the first pairing.
	Follow string `json:"follow,omitempty"`
	// Remote is this Mac's remote key, a device of its own (remotekey.go):
	// it signs while the screen is locked, and prfect uses it only then,
	// while a forwarded approver is in control.
	Remote *deviceConfig `json:"remote,omitempty"`

	isRemote bool // this is a Remote: saveDevice puts it back there
}

func devicesPath() string { return filepath.Join(configDir(), "devices.json") }

func loadDevices() map[string]*deviceConfig {
	m := map[string]*deviceConfig{}
	if b, err := os.ReadFile(devicesPath()); err == nil {
		json.Unmarshal(b, &m)
	}
	return m
}

func saveDevices(m map[string]*deviceConfig) error {
	os.MkdirAll(configDir(), 0o700)
	b, _ := json.MarshalIndent(m, "", "  ")
	return os.WriteFile(devicesPath(), b, 0o600)
}

// ---- key storage ----

type deviceKey interface {
	Public() []byte // uncompressed P-256
	Sign(msg []byte) ([]byte, error)
	Storage() string
}

// seHelper returns the compiled Secure Enclave helper, building it if needed.
func seHelper() (string, error) {
	if runtime.GOOS != "darwin" {
		return "", errors.New("the Secure Enclave is macOS-only")
	}
	// A release ships prfect-se next to prfect, built and signed with it
	// (.github/workflows/prfect-release.yml). Otherwise compile se.swift once.
	if exe, err := os.Executable(); err == nil {
		if exe, err = filepath.EvalSymlinks(exe); err == nil {
			if bin := filepath.Join(filepath.Dir(exe), "prfect-se"); isFile(bin) {
				return bin, nil
			}
		}
	}
	h := sha256.Sum256(seSource)
	bin := filepath.Join(configDir(), fmt.Sprintf("prfect-se-%x", h[:6]))
	if _, err := os.Stat(bin); err == nil {
		return bin, nil
	}
	if _, err := exec.LookPath("xcrun"); err != nil {
		return "", errors.New("no Xcode command line tools (xcode-select --install)")
	}
	os.MkdirAll(configDir(), 0o700)
	src := bin + ".swift"
	if err := os.WriteFile(src, seSource, 0o600); err != nil {
		return "", err
	}
	defer os.Remove(src)
	notef("building the Secure Enclave helper (once, ~15s)…")
	if out, err := exec.Command("xcrun", "swiftc", "-O", "-o", bin, src).CombinedOutput(); err != nil {
		return "", fmt.Errorf("swiftc: %v\n%s", err, out)
	}
	if err := exec.Command(bin, "check").Run(); err != nil {
		os.Remove(bin)
		return "", errors.New("no Secure Enclave on this Mac")
	}
	return bin, nil
}

func runSE(bin string, stdin any, args ...string) (map[string]string, error) {
	cmd := exec.Command(bin, args...)
	if stdin != nil {
		b, _ := json.Marshal(stdin)
		cmd.Stdin = bytes.NewReader(b)
	}
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	out, err := cmd.Output()
	if err != nil {
		return nil, fmt.Errorf("%s %s: %v %s", filepath.Base(bin), args[0], err, strings.TrimSpace(stderr.String()))
	}
	var m map[string]string
	return m, json.Unmarshal(out, &m)
}

type seKey struct {
	bin    string
	pub    []byte
	blob   string // CryptoKit dataRepresentation, base64: useless off this Mac
	remote bool   // signs while the screen is locked (remotekey.go)
}

func (k *seKey) Public() []byte { return k.pub }
func (k *seKey) Storage() string {
	if k.remote {
		return storageRemote
	}
	return "secure-enclave"
}
func (k *seKey) Sign(msg []byte) ([]byte, error) { return k.SignFor(msg, "") }

// SignFor signs with reason as the Touch ID prompt's text, for a key that asks.
func (k *seKey) SignFor(msg []byte, reason string) ([]byte, error) {
	in := map[string]string{"key": k.blob, "msg": base64.StdEncoding.EncodeToString(msg)}
	if reason != "" {
		in["reason"] = reason
	}
	r, err := runSE(k.bin, in, "sign")
	if err != nil {
		return nil, err
	}
	return base64.StdEncoding.DecodeString(r["sig"])
}

type fileKey struct{ k *ecdsa.PrivateKey }

// storageBroker is a sandbox broker's device key (sandbox_broker.go), as its
// device reports it. The device record's MAC covers it, so your tab knows
// this device lends to other machines: it asks you about every credential,
// never auto-approves, and gives it nothing but credentials.
const storageBroker = "file-broker"

type brokerKey struct{ *fileKey }

func (brokerKey) Storage() string { return storageBroker }

func (f *fileKey) Public() []byte  { b, _ := f.k.PublicKey.Bytes(); return b }
func (f *fileKey) Storage() string { return "file" }
func (f *fileKey) Sign(msg []byte) ([]byte, error) {
	r, s, err := ecdsa.Sign(rand.Reader, f.k, deviceDigest(f.k.Curve, msg))
	if err != nil {
		return nil, err
	}
	n := (f.k.Curve.Params().BitSize + 7) / 8
	sig := make([]byte, 2*n)
	r.FillBytes(sig[:n])
	s.FillBytes(sig[n:])
	return sig, nil
}

// keyFile on disk: {"storage": ..., "pub": b64, "key": b64}. For the Secure
// Enclave, "key" is the opaque handle; for file keys, it's PKCS#8.
type keyFile struct {
	Storage string `json:"storage"`
	Pub     []byte `json:"pub"`
	Key     []byte `json:"key"`
}

func newDeviceKey(keystore string, touchID bool) (deviceKey, keyFile, error) {
	if keystore == storageBroker {
		k, kf, err := newDeviceKey("file", touchID)
		if err != nil {
			return nil, kf, err
		}
		kf.Storage = storageBroker
		return brokerKey{k.(*fileKey)}, kf, nil
	}
	if keystore == "auto" || keystore == "secure-enclave" {
		bin, err := seHelper()
		if err == nil {
			args := []string{"create"}
			if touchID {
				args = append(args, "--touchid")
			}
			r, err := runSE(bin, nil, args...)
			if err != nil {
				return nil, keyFile{}, err
			}
			pub, _ := base64.StdEncoding.DecodeString(r["pub"])
			blob, _ := base64.StdEncoding.DecodeString(r["key"])
			return &seKey{bin, pub, r["key"], false}, keyFile{"secure-enclave", pub, blob}, nil
		}
		if keystore == "secure-enclave" {
			return nil, keyFile{}, err
		}
		warnf("no Secure Enclave key (%v); using a software key file instead", err)
	}
	if touchID {
		return nil, keyFile{}, errors.New("--touchid needs the Secure Enclave")
	}
	// P-384: the Secure Enclave has only P-256, but a software key can step
	// past the 256-bit curves the NSA advisory flags (POST-QUANTUM.md).
	k, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	if err != nil {
		return nil, keyFile{}, err
	}
	der, _ := x509.MarshalPKCS8PrivateKey(k)
	fk := &fileKey{k}
	return fk, keyFile{"file", fk.Public(), der}, nil
}

func loadDeviceKey(path string) (deviceKey, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var kf keyFile
	if err := json.Unmarshal(b, &kf); err != nil {
		return nil, err
	}
	switch kf.Storage {
	case "secure-enclave", storageRemote:
		bin, err := seHelper()
		if err != nil {
			return nil, err
		}
		return &seKey{bin, kf.Pub, base64.StdEncoding.EncodeToString(kf.Key), kf.Storage == storageRemote}, nil
	case "file", storageBroker:
		k, err := x509.ParsePKCS8PrivateKey(kf.Key)
		if err != nil {
			return nil, err
		}
		ek, ok := k.(*ecdsa.PrivateKey)
		if !ok {
			return nil, errors.New("device key file: not ECDSA")
		}
		if kf.Storage == storageBroker {
			return brokerKey{&fileKey{ek}}, nil
		}
		return &fileKey{ek}, nil
	}
	return nil, fmt.Errorf("device key file: unknown storage %q", kf.Storage)
}

func keystoreDefault() string {
	if v := os.Getenv("PRFECT_KEYSTORE"); v != "" {
		return v
	}
	return "auto"
}

// ---- prfect login / logout ----

func deviceInfo() DeviceInfo {
	host, _ := os.Hostname()
	who := ""
	if u, err := user.Current(); err == nil {
		who = u.Username
	}
	return DeviceInfo{Host: host, User: who, OS: osName(), Arch: runtime.GOARCH}
}

func osName() string {
	if runtime.GOOS == "darwin" {
		if v, err := exec.Command("sw_vers", "-productVersion").Output(); err == nil {
			return "macOS " + strings.TrimSpace(string(v))
		}
	}
	return runtime.GOOS
}

// spaced formats a fingerprint for reading aloud: "3fa9 1c0b …".
func spaced(fp string) string {
	var parts []string
	for i := 0; i < len(fp); i += 4 {
		parts = append(parts, fp[i:min(i+4, len(fp))])
	}
	return strings.Join(parts, " ")
}

func jsonDo(method, url, bearer string, body, out any) error {
	var rd *bytes.Reader
	if body != nil {
		b, _ := json.Marshal(body)
		rd = bytes.NewReader(b)
	} else {
		rd = bytes.NewReader(nil)
	}
	req, _ := http.NewRequest(method, url, rd)
	req.Header.Set("User-Agent", fmt.Sprintf("prfect-cli (%s; %s)", runtime.GOOS, runtime.GOARCH))
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	if bearer != "" {
		req.Header.Set("Authorization", "Bearer "+bearer)
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode != 200 {
		var e struct{ Error string }
		json.NewDecoder(resp.Body).Decode(&e)
		return fmt.Errorf("%s %s: %d %s", method, strings.TrimPrefix(url, "http"), resp.StatusCode, e.Error)
	}
	if out != nil {
		return json.NewDecoder(resp.Body).Decode(out)
	}
	return nil
}

func loginCommand() *cobra.Command {
	c := &cobra.Command{
		Use:   "login",
		Short: "Make this machine a trusted device",
		Long: `Create a device key (in the Secure Enclave on Macs) and approve it in your
browser. After that, upload and download work from this machine.

--remote adds a remote key to a Mac that's enrolled already: a second Secure
Enclave key that signs while the screen is locked. prfect uses it only then,
and only while another Mac's Touch ID is forwarded here and in control
(prfect rex approve --host this-mac), so a Mac mini nobody sits at can ask
your tab for things without someone unlocking it. Your tab labels the key,
and never auto-approves for it.

--broker enrolls a machine that will lend credentials to remote sandboxes
(prfect broker serve). Your tab asks you about every credential it wants,
and never gives it your files.`,
		Example: `prfect login
prfect login --touchid
prfect login --remote`,
		GroupID: "vault",
		Args:    cobra.NoArgs,
	}
	f := c.Flags()
	server := serverFlag(c)
	keystore := f.String("keystore", keystoreDefault(), "where to keep the device key: auto, secure-enclave or file")
	touchID := f.Bool("touchid", false, "require Touch ID each time the key is used (Secure Enclave only)")
	browser := f.Bool("browser", true, "open the approval page in your browser")
	force := f.Bool("force", false, "enroll again, even if already enrolled")
	remote := f.Bool("remote", false, "add a remote key: it signs while the screen is locked, only while another Mac is in control")
	asBroker := f.Bool("broker", false, "enroll as a sandbox broker: your tab asks about every credential it wants")
	c.Run = func(*cobra.Command, []string) {
		srv := strings.TrimRight(*server, "/")
		if *asBroker {
			if *remote || *touchID {
				log.Fatal("--broker doesn't go with --remote or --touchid: nobody sits at a broker")
			}
			*keystore = storageBroker
		}

		devs := loadDevices()
		var key deviceKey
		var kf keyFile
		var err error
		if *remote {
			if err := remoteLogin(devs, srv, *force, *touchID); errors.Is(err, errAlreadyRemote) {
				okf("this Mac's remote key is enrolled with %s as %q", srv, devs[srv].Remote.Label)
				notef("%s", dimStyle.Render("To enroll it again: "+cmdLine("login --remote --force", srv)))
				return
			} else if err != nil {
				log.Fatal(err)
			}
			key, kf, err = newRemoteKey()
		} else {
			if d := devs[srv]; d != nil && *asBroker && d.Storage != storageBroker && !*force {
				log.Fatalf("this machine is already a trusted device of %s, and not as a broker. Run the broker as its own user or on its own machine, or pass --force to replace this enrollment", d.User)
			} else if d != nil && !*force {
				okf("already enrolled with %s as %q (%s key, account %s)", srv, d.Label, d.Storage, d.User)
				notef("%s", dimStyle.Render("To enroll again: "+cmdLine("login --force", srv)))
				return
			}
			key, kf, err = newDeviceKey(*keystore, *touchID)
		}
		if err != nil {
			log.Fatal(err)
		}
		var started struct{ ID, Fingerprint string }
		if err := jsonDo("POST", srv+"/api/enroll", "", map[string]any{
			"pub": b64u(key.Public()), "storage": key.Storage(), "info": deviceInfo(),
		}, &started); err != nil {
			log.Fatal(err)
		}
		fp := fingerprint(key.Public()) // computed here, never taken from the server
		// The link's #fragment never reaches the server. Its last part is a
		// secret the approving tab MACs the account key with, so the server
		// can't hand this device a key of its own to pin (checkEnrollPin).
		pinSecret := make([]byte, 16)
		rand.Read(pinSecret)
		link := fmt.Sprintf("%s/#enroll=%s.%s.%s", srv, started.ID, fp, b64u(pinSecret))
		if key.Storage() == storageRemote || key.Storage() == storageBroker {
			// The tab checks the storage the server reports against this,
			// so the server can't pass a remote key off as a device key,
			// which the tab would auto-approve for. The same goes for a
			// broker. A tab from before these drops a link that says so.
			link += "." + key.Storage()
		}
		where := map[string]string{"secure-enclave": "in the Secure Enclave", storageRemote: "in the Secure Enclave (a remote key: it signs while the screen is locked)", "file": "in a software key file", storageBroker: "in a software key file, as a sandbox broker"}[key.Storage()]
		notef("Device key created %s.\n\n  fingerprint  %s\n\nApprove this device in your browser, and check it shows the same fingerprint.", where, boldStyle.Render(spaced(fp)))
		if *browser && launchBrowser(link) == nil {
			notef("If no tab opened, visit:\n  %s", link)
		} else {
			notef("enroll-url: %s", link)
		}

		var st struct {
			Status     string
			User       string
			DeviceID   string `json:"deviceId"`
			AccountPub string `json:"accountPub"`
			Suite      byte
			Pin        *enrollPin `json:"pin"`
		}
		for deadline := time.Now().Add(enrollTTL); ; time.Sleep(time.Second) {
			if time.Now().After(deadline) {
				log.Fatal("timed out waiting for approval")
			}
			if err := jsonDo("GET", srv+"/api/enroll/"+started.ID+"/status", "", nil, &st); err != nil {
				log.Fatal(err)
			}
			if st.Status != "pending" {
				break
			}
		}
		if st.Status != "approved" {
			log.Fatal("denied in the browser")
		}
		// Pin what the tab vouched for, never what the server says.
		pin, err := checkEnrollPin(pinSecret, started.ID, st.AccountPub, st.Pin)
		if err != nil {
			log.Fatalf("%v\nNothing was saved. Remove the new device under Trusted devices in your vault.", err)
		}

		// On a Mac that has never run prfect, this is the first thing that
		// needs the config folder (a prfect-se shipped beside the binary
		// means nothing was compiled into it).
		if err := os.MkdirAll(configDir(), 0o700); err != nil {
			log.Fatal(err)
		}
		keyPath := filepath.Join(configDir(), "device-"+st.DeviceID[:12]+".key")
		b, _ := json.Marshal(kf)
		if err := os.WriteFile(keyPath, b, 0o600); err != nil {
			log.Fatal(err)
		}
		dc := &deviceConfig{ID: st.DeviceID, User: st.User, Label: deviceInfo().Host, Storage: key.Storage(),
			KeyFile: keyPath, AccountPub: b64u(pin.Pub), Suite: pin.Suite, PQPub: b64u(pin.PQPub), isRemote: *remote}
		if len(pin.PQPub) == 0 {
			dc.PQPub = ""
		}
		var replaced *deviceConfig // the remote key this one replaces (--remote --force)
		if *remote {
			dc.Label += " (remote key)"
			replaced = devs[srv].Remote
		}
		save := saveDevice
		if *remote {
			save = enrollRemote
		}
		if err := save(srv, dc); err != nil {
			log.Fatalf("%v\nRemove the new device under Trusted devices in your vault.", err)
		}
		if replaced != nil {
			os.Remove(replaced.KeyFile)
			notef("Remove the old %q under Trusted devices in the web vault.", replaced.Label)
		}
		if *remote {
			okf("enrolled this Mac's remote key with %s %s", st.User, dimStyle.Render("(account key "+fingerprint(pin.Pub)+", confirmed by your vault tab)"))
			notef("It signs only while the screen is locked and another Mac's Touch ID is in control: run %s there.", cmdStyle.Render("prfect rex approve --host <this Mac>"))
		} else {
			okf("enrolled: this machine is a trusted device of %s %s", st.User, dimStyle.Render("(account key "+fingerprint(pin.Pub)+", confirmed by your vault tab)"))
		}
		// The tab that approved is still listening: get this device's rotation
		// hand-off key from it now, so a later key rotation needs no tab
		// (follow.go). Best effort: the first download gets it otherwise.
		if link, err := startPairingWith(srv, "prfect login (fetching the rotation hand-off key)", nil, pairOpts{wait: 20 * time.Second, online: true, as: dc}); err == nil {
			link.close()
			notef("%s", dimStyle.Render("got this device's rotation hand-off key from your tab"))
		} else {
			notef("%s", dimStyle.Render("no rotation hand-off key yet ("+err.Error()+"); the first `prfect download` fetches it"))
		}
		if *asBroker {
			notef("Next: %s", cmdStyle.Render("prfect broker serve --config broker.json"))
		} else if !*remote {
			notef("Next: %s or %s", cmdStyle.Render(cmdLine("upload <file>", srv)), cmdStyle.Render(cmdLine("download <id>", srv)))
		}
	}
	return c
}

func logoutCommand() *cobra.Command {
	c := &cobra.Command{
		Use:   "logout",
		Short: "Forget this machine's device key",
		Long: `Delete this machine's device key. Also remove the device under
Trusted devices in the web vault.`,
		GroupID: "vault",
		Args:    cobra.NoArgs,
	}
	server := serverFlag(c)
	remote := c.Flags().Bool("remote", false, "forget only this Mac's remote key (prfect login --remote)")
	c.Run = func(*cobra.Command, []string) {
		srv := strings.TrimRight(*server, "/")
		if *remote {
			r, err := forgetRemote(srv)
			if err != nil {
				log.Fatal(err)
			}
			okf("forgot this Mac's remote key for %s", srv)
			notef("To revoke it, also remove %q under Trusted devices in the web vault.", r.Label)
			return
		}
		devs := loadDevices()
		d := devs[srv]
		if d == nil {
			notef("not enrolled with %s", srv)
			return
		}
		os.Remove(d.KeyFile)
		if d.Remote != nil {
			os.Remove(d.Remote.KeyFile)
			notef("Also remove %q under Trusted devices in the web vault.", d.Remote.Label)
		}
		delete(devs, srv)
		saveDevices(devs)
		okf("forgot this device's key for %s", srv)
		notef("To revoke it, also remove %q under Trusted devices in the web vault.", d.Label)
	}
	return c
}

// deviceSession signs in with the device key and returns a short-lived token.
func deviceSession(srv string) (*deviceConfig, deviceKey, string, error) {
	return deviceSessionAs(srv, pickDevice(srv))
}

// deviceSessionAs signs in as d: srv's device or its remote key.
func deviceSessionAs(srv string, d *deviceConfig) (*deviceConfig, deviceKey, string, error) {
	if d == nil {
		return nil, nil, "", fmt.Errorf("this machine isn't a trusted device of %s yet: run `%s`", srv, cmdLine("login", srv))
	}
	key, err := loadDeviceKey(d.KeyFile)
	if err != nil {
		return nil, nil, "", fmt.Errorf("device key: %v (run `%s`)", err, cmdLine("login --force", srv))
	}
	var ch struct{ Nonce string }
	if err := jsonDo("POST", srv+"/api/devices/challenge", "", nil, &ch); err != nil {
		return nil, nil, "", err
	}
	sig, err := key.Sign(deviceAuthMessage(ch.Nonce, d.ID))
	if err != nil {
		return nil, nil, "", err
	}
	var auth struct {
		Token      string
		AccountPub string `json:"accountPub"`
		PQPub      string `json:"pqPub"`
	}
	if err := jsonDo("POST", srv+"/api/devices/auth", "", map[string]any{"device": d.ID, "nonce": ch.Nonce, "sig": b64u(sig)}, &auth); err != nil {
		return nil, nil, "", err
	}
	if auth.AccountPub != d.AccountPub {
		// Rotated? Follow it if a statement verifies (follow.go). If not, the
		// error is an *errPinMoved, returned along with the session, so that a
		// pairing can confirm the new key with the tab (startPairing).
		if err := followDevice(srv, d, auth.Token, auth.AccountPub); err != nil {
			return d, key, auth.Token, err
		}
	}
	if d.PQPub != "" && auth.PQPub != "" && auth.PQPub != d.PQPub {
		// The post-quantum key was rotated. Follow it the same way; if no
		// statement verifies, keep the old pin: pairing still works with it
		// (the tab keeps retired keys), and upload asks the tab (pq.go).
		followDevicePQ(srv, d, auth.Token, auth.PQPub)
	}
	return d, key, auth.Token, nil
}

// checkEnrollPin verifies the account keys the approving tab sent for this
// device to pin: MAC'd with the link's secret, which only the CLI and the tab
// have (the #fragment never reaches the server). serverPub is what the server
// reports; it must agree, or one of them is lying, and only the tab can't.
func checkEnrollPin(secret []byte, id, serverPub string, pin *enrollPin) (*enrollPin, error) {
	if pin == nil {
		return nil, errors.New("REFUSING: your vault tab didn't confirm the account key for this device, so the only word for it is the server's.\n" +
			"Is the server older than this prfect? Update it, or the vault page (reload it), and run prfect login again")
	}
	m := hmac.New(sha256.New, secret)
	m.Write(enrollPinMessage(id, pin.Suite, pin.Pub, pin.PQPub))
	if !hmac.Equal(m.Sum(nil), pin.MAC) {
		return nil, errors.New("REFUSING: the account key the server relayed isn't the one your vault tab approved (its MAC doesn't check out). Someone between your tab and this machine changed it")
	}
	suite, err := suiteByID(pin.Suite)
	if err != nil {
		return nil, fmt.Errorf("%v: the account uses a newer format, so update prfect (prfect upgrade)", err)
	}
	if _, err := suite.PublicKey(pin.Pub); err != nil {
		return nil, err
	}
	if len(pin.PQPub) > 0 {
		if _, err := boxSuites[pqSuite].PublicKey(pin.PQPub); err != nil {
			return nil, err
		}
	}
	if serverPub != b64u(pin.Pub) {
		s, _ := unb64u(serverPub)
		return nil, fmt.Errorf("REFUSING: the server says the account key is %s, but your vault tab holds %s. Don't trust this server", fingerprint(s), fingerprint(pin.Pub))
	}
	return pin, nil
}

func isFile(p string) bool {
	fi, err := os.Stat(p)
	return err == nil && fi.Mode().IsRegular()
}
