package main

// Remote prfectds, seen from the Mac you're at.
//
// `prfect rex approve --host H` already keeps a Rex forward open to H, so
// H's prfectd can ask this Mac's Touch ID. The same forward also brings H's
// prfectd control socket back here (-L), at remoteDaemonSock(H), so the app
// on this Mac can show H's sessions and answer their requests:
//
//   prfect daemon events --host H     H's snapshots, for the app
//   prfect daemon answer --host H …   an approval, signed by H's prfectd
//                                     with its approver: Touch ID here
//
// Nothing new is trusted. H's prfectd checks the caller's uid, and the
// forward arrives from H's Rex server, running as you. An approval still
// needs a signature that only your finger gives, and a request held for
// H's own vault app still refuses a secret from anything but that app
// (vault.go), so this socket can't supply one.

import (
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
)

// daemonHost is --host on the daemon commands: talk to that Rex host's
// prfectd through the forward prfect rex approve keeps, not to this one's.
var daemonHost string

// remoteDaemonSock is where H's prfectd socket appears on this machine.
func remoteDaemonSock(host string) string {
	return filepath.Join(configDir(), "remote", safeHostName(host), "prfectd.sock")
}

func safeHostName(h string) string {
	h = strings.Map(func(r rune) rune {
		switch {
		case r >= 'a' && r <= 'z', r >= 'A' && r <= 'Z', r >= '0' && r <= '9', r == '-', r == '.', r == '_':
			return r
		}
		return '_'
	}, h)
	if h == "" || h == "." || h == ".." {
		return "default"
	}
	return h
}

// remotePrfectdPath is prfectd's socket on the Rex host, as rex forward
// takes it (~ is the server's home). prfectd lives in os.UserConfigDir()
// there: Application Support on a Mac, ~/.config elsewhere. Rex's own
// server socket says which.
func remotePrfectdPath(host string) string {
	if p := os.Getenv("PRFECT_REMOTE_DAEMON_SOCK"); p != "" {
		return p
	}
	args := []string{"api", "call", "server.status"}
	if host != "" {
		args = append([]string{"-S", host}, args...)
	}
	mac := true
	if out, err := exec.Command("rex", args...).Output(); err == nil {
		var st struct {
			Listeners []struct {
				Addresses []string `json:"addresses"`
			} `json:"listeners"`
		}
		if json.Unmarshal(out, &st) == nil && len(st.Listeners) > 0 {
			mac = false
			for _, l := range st.Listeners {
				for _, a := range l.Addresses {
					if strings.Contains(a, "/Library/Application Support/") {
						mac = true
					}
				}
			}
		}
	}
	if mac {
		return "~/Library/Application Support/prfect/prfectd.sock"
	}
	return "~/.config/prfect/prfectd.sock"
}

// remoteInControl says whether a forwarded approver, which your tab
// allowed, is here: you're at that other Mac, so requests go there (its
// Touch ID, the secret from your tab), and this machine's own vault app,
// whose prompt would appear on a screen you aren't looking at, steps aside
// until the forward goes. Call with d.mu held.
func (d *daemon) remoteInControl() bool {
	return d.forwarded && d.approverID.Pub != "" && d.allowed[d.approverID.Pub]
}

// stepAside is what the log adds when a forwarded approver takes over.
func stepAside(forwarded bool) string {
	if !forwarded {
		return ""
	}
	return " (forwarded from there: requests go to that Mac, and this Mac's vault steps aside while it's connected)"
}
