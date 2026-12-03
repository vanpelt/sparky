package main

import (
	"bytes"
	"crypto/hmac"
	"errors"
	"fmt"
	"strings"
)

// Following an account key rotation from the CLI (docs/ROTATION.md).
//
// A trusted device and an upload token both pin the account key, and refuse
// to seal to any other: that is what stops a malicious server from swapping
// in its own key. When the vault holder rotates the key, the tab MACs a
// statement "old key → new key" for each follower, under the follower's
// hand-off key F = HMAC(device-MAC key, "prfect/v1/follow" || 0 || follower).
// Only the vault holder can compute F (the device-MAC key comes from the
// master key), and the server never sees it:
//
//   - a device gets F over the pairing channel, which the tab answers with
//     the account private key the device pinned (pair.go), at `prfect login`
//     and on later pairings;
//   - a token carries F after a dot ("prf_….<F>"), and the CLI never sends
//     that part.
//
// The CLI walks the chain of statements from its pin to the server's current
// key, checking each MAC, and re-pins. A forged statement fails the MAC, so
// the server can at worst withhold one, and then the CLI refuses as before.
// A device without F (enrolled before this existed) asks an unlocked tab
// instead: the pairing proves the tab holds the pinned key, and the tab tells
// it the new key and F over the encrypted channel.

// errNoHandoff: the CLI can't verify a rotation by itself.
var errNoHandoff = errors.New("no rotation hand-off this machine can verify")

// followChain finds, among rots, a chain of statements from the key with
// fingerprint fromFP to target, each MAC'd under followKey. It returns the
// target's suite and how many rotations it followed.
func followChain(rots []Rotation, followKey []byte, fromFP string, target []byte) (byte, int, error) {
	if len(followKey) == 0 {
		return 0, 0, errNoHandoff
	}
	cur := fromFP
	for steps := 0; steps <= len(rots); steps++ {
		var next *Rotation
		for i := range rots {
			r := &rots[i]
			if fingerprint(r.OldPub) == cur && hmac.Equal(r.MAC, rotationMAC(followKey, r.OldSuite, r.OldPub, r.NewSuite, r.NewPub, r.At)) {
				next = r
				break
			}
		}
		if next == nil {
			return 0, steps, errNoHandoff
		}
		suite, err := suiteByID(next.NewSuite)
		if err != nil {
			return 0, steps, fmt.Errorf("%v: the account moved to a newer format, so update prfect (prfect upgrade)", err)
		}
		if _, err := suite.PublicKey(next.NewPub); err != nil {
			return 0, steps, err
		}
		if bytes.Equal(next.NewPub, target) {
			return next.NewSuite, steps + 1, nil
		}
		cur = fingerprint(next.NewPub)
	}
	return 0, 0, errNoHandoff
}

type rotationList struct {
	Follower  string     `json:"follower"`
	Suite     byte       `json:"suite"`
	PublicKey string     `json:"publicKey"`
	Rotations []Rotation `json:"rotations"`
}

func fetchRotations(srv, bearer string) (*rotationList, error) {
	var l rotationList
	if err := jsonDo("GET", srv+"/api/account/rotations", bearer, nil, &l); err != nil {
		return nil, err
	}
	return &l, nil
}

// errPinMoved: the server's account key isn't the one this device pinned,
// and no statement verified. deviceSession still returns the session with
// it, so a pairing can confirm the new key with the tab (pair.go).
type errPinMoved struct{ pinned, server string }

func (e *errPinMoved) Error() string {
	p, _ := unb64u(e.pinned)
	s, _ := unb64u(e.server)
	return fmt.Sprintf("REFUSING: the server's account key (%s) differs from the one this device pinned (%s), "+
		"and no rotation hand-off verified.\nIf you rotated the key in the vault, unlock your prfect tab and run this again: "+
		"the tab confirms the new key itself. Otherwise, don't trust this server", fingerprint(s), fingerprint(p))
}

// followDevice re-pins a device after a rotation it can verify by itself.
func followDevice(srv string, d *deviceConfig, token, serverPub string) error {
	moved := &errPinMoved{d.AccountPub, serverPub}
	fk, _ := unb64u(d.Follow)
	target, err := unb64u(serverPub)
	if len(fk) == 0 || err != nil {
		return moved
	}
	pinned, _ := unb64u(d.AccountPub)
	l, err := fetchRotations(srv, token)
	if err != nil {
		return moved
	}
	suite, n, err := followChain(l.Rotations, fk, fingerprint(pinned), target)
	if errors.Is(err, errNoHandoff) {
		return moved
	} else if err != nil {
		return err
	}
	d.AccountPub, d.Suite = serverPub, suite
	devs := loadDevices()
	devs[srv] = d
	if err := saveDevices(devs); err != nil {
		return err
	}
	okf("followed %s to the new account key %s %s", plural(n, "key rotation"), boldStyle.Render(fingerprint(target)),
		dimStyle.Render("(statement verified with this device's hand-off key)"))
	return nil
}

// followDevicePQ re-pins the device's post-quantum key after a rotation it
// can verify by itself, and reports whether it did.
func followDevicePQ(srv string, d *deviceConfig, token, serverPQ string) bool {
	fk, _ := unb64u(d.Follow)
	target, err := unb64u(serverPQ)
	if len(fk) == 0 || err != nil {
		return false
	}
	pinned, _ := unb64u(d.PQPub)
	l, err := fetchRotations(srv, token)
	if err != nil {
		return false
	}
	suite, n, err := followChain(l.Rotations, fk, fingerprint(pinned), target)
	if err != nil || suite != pqSuite {
		return false
	}
	d.PQPub = b64u(target)
	devs := loadDevices()
	devs[srv] = d
	if saveDevices(devs) != nil {
		return false
	}
	okf("followed %s to the new post-quantum key %s %s", plural(n, "key rotation"), boldStyle.Render(fingerprint(target)),
		dimStyle.Render("(statement verified with this device's hand-off key)"))
	return true
}

func plural(n int, what string) string {
	if n == 1 {
		return "a " + what
	}
	return fmt.Sprintf("%d %ss", n, what)
}

// splitToken separates an upload token from its hand-off key: "prf_….<F>".
// Only the part before the dot is ever sent to the server.
func splitToken(tok string) (string, []byte) {
	auth, f, ok := strings.Cut(tok, ".")
	if !ok {
		return tok, nil
	}
	fk, err := unb64u(f)
	if err != nil || len(fk) != 32 {
		return auth, nil
	}
	return auth, fk
}

// tokenPins is pins.json: "server#user" → the pinned fingerprint, plus
// "server#user#followed" → earlier fingerprints it followed from, so a
// cron line with an old --pin still matches after a rotation. (Kept as a flat
// string map, which older CLIs read.)
type tokenPins map[string]string

func (p tokenPins) followed(key, fp string) bool {
	for _, f := range strings.Split(p[key+"#followed"], ",") {
		if f == fp {
			return true
		}
	}
	return false
}

func (p tokenPins) follow(key, to string) {
	if old := p[key]; old != "" {
		if h := p[key+"#followed"]; h != "" {
			p[key+"#followed"] = h + "," + old
		} else {
			p[key+"#followed"] = old
		}
	}
	p[key] = to
}

// checkTokenPin decides whether an upload token may seal to the server's key
// raw (fingerprint fp). anchor is the pinned fingerprint, or --pin on first
// use. It follows a rotation when the token's hand-off key verifies one, and
// reports whether pins changed.
func checkTokenPin(pins tokenPins, key, pin, fp string, raw []byte, fk []byte, rotations func() ([]Rotation, error)) (changed bool, followedN int, err error) {
	return checkPin(identityPin, pins, key, pin, fp, raw, fk, rotations)
}

// pinKind names the key a pin is for, and its flag, in checkPin's messages.
type pinKind struct{ key, flag string }

var (
	identityPin = pinKind{"account key", "--pin"}
	pqPin       = pinKind{"post-quantum key", "--pq-pin"}
)

func checkPin(k pinKind, pins tokenPins, key, pin, fp string, raw []byte, fk []byte, rotations func() ([]Rotation, error)) (changed bool, followedN int, err error) {
	anchor := pins[key]
	if pin != "" && pin == fp && anchor != fp { // told to trust exactly this key: the user's call, as before
		pins.follow(key, fp)
		return true, 0, nil
	}
	if pin != "" && anchor != "" && pin != anchor && !pins.followed(key, pin) {
		return false, 0, fmt.Errorf("REFUSING: %s %s isn't the %s this machine pinned (%s), or one it followed a rotation from", k.flag, pin, k.key, anchor)
	}
	if anchor == "" {
		anchor = pin
	}
	switch {
	case anchor == "":
		pins[key] = fp // trust on first use
		return true, 0, nil
	case anchor == fp:
		if pins[key] == "" {
			pins[key] = fp
			return true, 0, nil
		}
		return false, 0, nil
	}
	if len(fk) == 0 {
		return false, 0, fmt.Errorf("REFUSING: %s changed! pinned %s, server now says %s.\n"+
			"This token can't verify a rotation: it was made before rotation hand-offs, or copied without the part after the dot.\n"+
			"If you rotated the key in the vault, check its fingerprint there, then make a new token (or pass the new %s and delete the old pin from %s)",
			k.key, anchor, fp, k.flag, pinPath())
	}
	rots, err := rotations()
	if err != nil {
		return false, 0, fmt.Errorf("REFUSING: %s changed (pinned %s, server says %s), and the rotation list didn't load: %v", k.key, anchor, fp, err)
	}
	if _, n, err := followChain(rots, fk, anchor, raw); err != nil {
		return false, 0, fmt.Errorf("REFUSING: %s changed! pinned %s, server now says %s, and %v. Don't trust this server, or check the fingerprint in the vault", k.key, anchor, fp, err)
	} else {
		followedN = n
	}
	if pins[key] == "" {
		pins[key] = anchor
	}
	pins.follow(key, fp)
	return true, followedN, nil
}
