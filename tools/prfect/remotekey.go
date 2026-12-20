package main

// A remote key lets a Mac nobody sits at answer while its screen is locked.
//
// A device key is kSecAttrAccessibleWhenUnlockedThisDeviceOnly (se.swift):
// it can't sign while the screen is locked (lock.go), so a Mac mini that
// another Mac controls (prfect rex approve) can't ask your tab anything
// most of the time. Its remote key is a second Secure Enclave key, made
// AfterFirstUnlockThisDeviceOnly: it signs while the screen is locked, once
// someone has unlocked the Mac since it booted.
//
// The key is enrolled as a device of its own (prfect login --remote), and
// your tab labels it: it never auto-approves for it, and the device record
// that says it's a remote key is MAC'd by your vault, so the server can't
// relabel one. prfect uses it only when the screen is locked and a
// forwarded approver is in control; otherwise it uses the device key and
// waits for an unlock, as before. A Mac nobody controls keeps the lock.

import (
	"encoding/base64"
	"errors"
	"fmt"
	"os"
	"time"
)

// storageRemote is a remote key's storage, as its device reports it.
const storageRemote = "secure-enclave-remote"

// remoteInControl says whether another Mac's approver is forwarded here
// (prfect rex approve). A test replaces it.
var remoteInControl = func() bool { return forwardedApprover() != nil }

// hasRemoteKey says whether this Mac has a remote key for srv.
func hasRemoteKey(srv string) bool {
	d := loadDevices()[srv]
	return d != nil && d.Remote != nil
}

// pickDevice is the device to sign in as for srv: its remote key while the
// screen is locked and another Mac is in control, else its device key.
// nil: not enrolled.
func pickDevice(srv string) *deviceConfig {
	d := loadDevices()[srv]
	if d != nil && d.Remote != nil && screenLocked() && remoteInControl() {
		r := *d.Remote
		r.isRemote = true
		return &r
	}
	return d
}

// waitSigner returns the device to sign in as for srv once one can sign:
// right away when the screen is unlocked or the remote key signs, else
// when either comes true, or errLocked after wait. waiting, if set, is
// told once that it's waiting. nil, nil: not enrolled (deviceSessionAs
// says so).
func waitSigner(srv string, wait time.Duration, waiting func()) (*deviceConfig, error) {
	deadline := time.Now().Add(wait)
	for told := false; ; told = true {
		d := pickDevice(srv)
		if d == nil || d.isRemote || !screenLocked() {
			return d, nil
		}
		if !time.Now().Before(deadline) {
			return nil, errLocked
		}
		if !told && waiting != nil {
			waiting()
		}
		time.Sleep(lockPoll)
	}
}

// saveDevice writes d back where it came from: srv's device, or its remote
// key. Saving the device keeps the remote key saved now, never the one d
// was loaded with, which may have been replaced or removed since; and only
// one of the same account, so a login --force into another account leaves
// no key here that would upload to the old one. Saving a remote key needs
// it to still be the one enrolled (enrollRemote replaces it).
func saveDevice(srv string, d *deviceConfig) error {
	devs := loadDevices()
	cur := devs[srv]
	if d.isRemote {
		if cur == nil || cur.Remote == nil || cur.Remote.ID != d.ID {
			return fmt.Errorf("this Mac's remote key for %s was replaced or removed meanwhile", srv)
		}
		cur.Remote = d
		return saveDevices(devs)
	}
	d.Remote = nil
	var dropped *deviceConfig
	if cur != nil && cur.Remote != nil {
		if cur.Remote.User == d.User {
			d.Remote = cur.Remote
		} else {
			dropped = cur.Remote
		}
	}
	devs[srv] = d
	if err := saveDevices(devs); err != nil {
		return err
	}
	if dropped != nil {
		os.Remove(dropped.KeyFile)
	}
	return nil
}

// enrollRemote files r as srv's remote key, in place of any it had. It
// must belong to the device's account: approved in another one, it would
// upload to a different vault whenever the screen is locked.
func enrollRemote(srv string, r *deviceConfig) error {
	devs := loadDevices()
	cur := devs[srv]
	if cur == nil {
		return fmt.Errorf("this machine isn't a trusted device of %s any more", srv)
	}
	if r.User != cur.User {
		return fmt.Errorf("REFUSING: the remote key was approved in account %s, but this Mac is a device of %s", r.User, cur.User)
	}
	r.isRemote = true
	cur.Remote = r
	return saveDevices(devs)
}

// updateDevice applies set to the saved record of d (srv's device, or its
// remote key) and saves it, leaving the rest of the record as it is now:
// another instance of the device (a pairing, say) may have saved more
// since d was loaded.
func updateDevice(srv string, d *deviceConfig, set func(*deviceConfig)) error {
	devs := loadDevices()
	cur := devs[srv]
	if cur != nil && d.isRemote {
		cur = cur.Remote
	}
	if cur == nil || cur.ID != d.ID {
		return fmt.Errorf("this machine's device key for %s was replaced or removed meanwhile", srv)
	}
	set(cur)
	return saveDevices(devs)
}

// newRemoteKey makes a remote key in the Secure Enclave. There's no
// software fallback: a key file signs while locked already, and is no
// remote key.
func newRemoteKey() (deviceKey, keyFile, error) {
	bin, err := seHelper()
	if err != nil {
		return nil, keyFile{}, fmt.Errorf("a remote key needs the Secure Enclave: %w", err)
	}
	r, err := runSE(bin, nil, "create", "--after-first-unlock")
	if err != nil {
		return nil, keyFile{}, err
	}
	k := &seKey{bin: bin, blob: r["key"], remote: true}
	k.pub, _ = base64.StdEncoding.DecodeString(r["pub"])
	blob, _ := base64.StdEncoding.DecodeString(r["key"])
	return k, keyFile{storageRemote, k.pub, blob}, nil
}

// remoteLogin checks prfect login --remote can go ahead: the device is
// enrolled (the remote key is filed under it), and the remote key isn't,
// unless force. Touch ID is refused: a remote key signs with nobody at
// the Mac, which is what it's for.
func remoteLogin(devs map[string]*deviceConfig, srv string, force, touchID bool) error {
	if touchID {
		return errors.New("--touchid doesn't go with --remote: a remote key signs with nobody at this Mac")
	}
	d := devs[srv]
	if d == nil {
		return fmt.Errorf("enroll this Mac first (`%s`), then its remote key", cmdLine("login", srv))
	}
	if d.Remote != nil && !force {
		return errAlreadyRemote
	}
	return nil
}

var errAlreadyRemote = errors.New("this Mac's remote key is enrolled already")

// forgetRemote removes srv's remote key here (prfect logout --remote).
func forgetRemote(srv string) (*deviceConfig, error) {
	devs := loadDevices()
	d := devs[srv]
	if d == nil || d.Remote == nil {
		return nil, fmt.Errorf("no remote key for %s", srv)
	}
	r := d.Remote
	os.Remove(r.KeyFile)
	d.Remote = nil
	return r, saveDevices(devs)
}
