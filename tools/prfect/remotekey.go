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
// key. Saving the device keeps its remote key.
func saveDevice(srv string, d *deviceConfig) error {
	devs := loadDevices()
	cur := devs[srv]
	if d.isRemote {
		if cur == nil {
			return fmt.Errorf("this machine isn't a trusted device of %s any more", srv)
		}
		cur.Remote = d
	} else {
		if cur != nil && d.Remote == nil {
			d.Remote = cur.Remote
		}
		devs[srv] = d
	}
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
// unless force.
func remoteLogin(devs map[string]*deviceConfig, srv string, force bool) error {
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
