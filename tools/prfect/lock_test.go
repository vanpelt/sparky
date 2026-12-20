package main

import (
	"testing"
	"time"
)

func TestConsoleLocked(t *testing.T) {
	const unlocked = `  |   "IOConsoleUsers" = ({"kCGSSessionOnConsoleKey"=Yes,"kCGSSessionUserNameKey"="v","kCGSSessionUserIDKey"=502})
  |   "IOKitBuildVersion" = "x"`
	const locked = `  |   "IOConsoleUsers" = ({"kCGSSessionOnConsoleKey"=Yes,"CGSSessionScreenIsLocked"=Yes,"kCGSSessionUserIDKey"=502})`
	// Fast user switching: someone else's locked screen isn't ours, and
	// uid 50 isn't uid 502.
	const other = `  |   "IOConsoleUsers" = ({"CGSSessionScreenIsLocked"=Yes,"kCGSSessionUserIDKey"=5020},{"kCGSSessionUserIDKey"=502,"kCGSSessionOnConsoleKey"=No})`
	for _, c := range []struct {
		in   string
		uid  int
		want bool
	}{{unlocked, 502, false}, {locked, 502, true}, {locked, 50, false}, {other, 502, false}, {"", 502, false}} {
		if got := consoleLocked(c.in, c.uid); got != c.want {
			t.Errorf("consoleLocked(%q, %d) = %v, want %v", c.in, c.uid, got, c.want)
		}
	}
}

// prfectd's snapshot says when its screen locked, so the Mac you're at can
// tell you to go unlock it; unlocked, it says nothing.
func TestDaemonSnapshotLocked(t *testing.T) {
	d := newDaemon("http://prfect.test", nil, "")
	if d.snapshot("", 0).LockedSince != nil {
		t.Fatal("unlocked: no locked_since")
	}
	d.lock.locked, d.lock.since = true, time.Unix(1700000000, 0)
	if got := d.snapshot("", 0).LockedSince; got == nil || !got.Equal(d.lock.since) {
		t.Fatalf("locked: got %v", got)
	}
}
