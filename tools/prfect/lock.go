package main

// A locked Mac can't do anything for your tab. Its device key is
// kSecAttrAccessibleWhenUnlockedThisDeviceOnly (se.swift), so every
// signature with it fails while the screen is locked (errSecInteraction-
// NotAllowed, -25308), and every question to the tab starts with one
// (startPairingWith). A Mac mini nobody is sitting at is locked most of
// the time: prfectd says so in its snapshot, so the Mac you're at can tell
// you to go unlock it, and a question waits for the unlock instead of
// failing.

import (
	"errors"
	"os"
	"os/exec"
	"regexp"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"time"
)

// errLocked: still locked when the wait ran out.
var errLocked = errors.New("this Mac's screen is locked, and its device key can't sign until someone unlocks it")

// screenLocked says whether this user's screen is locked. Only macOS has
// the answer; elsewhere it's never locked. A test replaces it.
var screenLocked = func() bool {
	if runtime.GOOS != "darwin" {
		return false
	}
	out, err := exec.Command("/usr/sbin/ioreg", "-n", "Root", "-d1").Output()
	if err != nil {
		return false
	}
	return consoleLocked(string(out), os.Getuid())
}

// consoleLocked reads ioreg's IOConsoleUsers: uid's session is locked when
// it carries "CGSSessionScreenIsLocked"=Yes. (The key is absent when it
// isn't locked.)
func consoleLocked(ioreg string, uid int) bool {
	_, users, ok := strings.Cut(ioreg, `"IOConsoleUsers" = (`)
	if !ok {
		return false
	}
	me := regexp.MustCompile(`"kCGSSessionUserIDKey"=` + strconv.Itoa(uid) + `\b`)
	for _, u := range strings.Split(users, "},{") {
		if me.MatchString(u) && strings.Contains(u, `"CGSSessionScreenIsLocked"=Yes`) {
			return true
		}
	}
	return false
}

// lockPoll is how often a wait or a watch looks again.
var lockPoll = 2 * time.Second

// waitUnlocked returns once the screen is unlocked, or errLocked after
// wait (0: don't wait). waiting, if set, is told once that it's waiting.
func waitUnlocked(wait time.Duration, waiting func()) error {
	if !screenLocked() {
		return nil
	}
	if waiting != nil {
		waiting()
	}
	for deadline := time.Now().Add(wait); time.Now().Before(deadline); {
		time.Sleep(lockPoll)
		if !screenLocked() {
			return nil
		}
	}
	return errLocked
}

// lockWatch follows the lock for prfectd: changed runs on each change.
type lockWatch struct {
	mu     sync.Mutex
	locked bool
	since  time.Time
}

func (w *lockWatch) state() (bool, time.Time) {
	w.mu.Lock()
	defer w.mu.Unlock()
	return w.locked, w.since
}

func (w *lockWatch) run(changed func(locked bool)) {
	for {
		l := screenLocked()
		w.mu.Lock()
		was := w.locked
		if l != was {
			w.locked, w.since = l, time.Now()
		}
		w.mu.Unlock()
		if l != was {
			changed(l)
		}
		time.Sleep(lockPoll)
	}
}
