package main

import (
	"crypto/elliptic"
	"errors"
	"testing"
	"time"
)

// withRemoteKey makes a scratch config dir with srv's device and, if
// remote, its remote key; and fakes the lock and the forwarded approver.
func withRemoteKey(t *testing.T, srv string, remote bool, locked, control *bool) {
	t.Helper()
	t.Setenv("HOME", t.TempDir())
	d := &deviceConfig{ID: "dev", Label: "mini", Storage: "secure-enclave", KeyFile: "/dev/null"}
	if remote {
		d.Remote = &deviceConfig{ID: "rem", Label: "mini (remote key)", Storage: storageRemote, KeyFile: "/dev/null"}
	}
	must(t, saveDevices(map[string]*deviceConfig{srv: d}))
	oldLocked, oldControl, oldPoll := screenLocked, remoteInControl, lockPoll
	t.Cleanup(func() { screenLocked, remoteInControl, lockPoll = oldLocked, oldControl, oldPoll })
	screenLocked = func() bool { return *locked }
	remoteInControl = func() bool { return *control }
	lockPoll = time.Millisecond
}

// The remote key signs only while the screen is locked and another Mac is
// in control; any other time it's the device key, and a Mac without a
// remote key is unchanged.
func TestPickDeviceRemoteKeyOnlyWhenLockedAndControlled(t *testing.T) {
	const srv = "https://prfect.test"
	for _, c := range []struct {
		remote, locked, control bool
		want                    string
	}{
		{true, true, true, "rem"},
		{true, true, false, "dev"},
		{true, false, true, "dev"},
		{true, false, false, "dev"},
		{false, true, true, "dev"},
	} {
		locked, control := c.locked, c.control
		withRemoteKey(t, srv, c.remote, &locked, &control)
		d := pickDevice(srv)
		if d == nil || d.ID != c.want || d.isRemote != (c.want == "rem") {
			t.Errorf("remote %v locked %v control %v: got %+v, want %s", c.remote, c.locked, c.control, d, c.want)
		}
	}
}

// What's learned while signed in as the remote key (a re-pin, a hand-off
// key) goes back to the remote key, and saving the device keeps it.
func TestSaveDeviceKeepsTheRemoteKey(t *testing.T) {
	const srv = "https://prfect.test"
	locked, control := true, true
	withRemoteKey(t, srv, true, &locked, &control)

	r := pickDevice(srv)
	r.Follow = "remote-follow"
	must(t, saveDevice(srv, r))
	d := loadDevices()[srv]
	if d.ID != "dev" || d.Follow != "" || d.Remote == nil || d.Remote.Follow != "remote-follow" {
		t.Fatalf("saving the remote key: got device %+v, remote %+v", d, d.Remote)
	}

	locked = false
	p := pickDevice(srv)
	p.Remote = nil // as a caller that never looked at it would have it
	p.Follow = "device-follow"
	must(t, saveDevice(srv, p))
	d = loadDevices()[srv]
	if d.Follow != "device-follow" || d.Remote == nil || d.Remote.ID != "rem" {
		t.Fatalf("saving the device dropped its remote key: %+v", d)
	}
}

// A question that waits on a locked Mac goes ahead with the remote key as
// soon as another Mac takes control, without an unlock; with no remote key
// it still waits, and gives up with errLocked.
func TestWaitSignerTakesTheRemoteKeyWhenControlArrives(t *testing.T) {
	const srv = "https://prfect.test"
	locked, control := true, false
	withRemoteKey(t, srv, true, &locked, &control)
	n := 0
	remoteInControl = func() bool { n++; return n > 3 }
	told := 0
	d, err := waitSigner(srv, time.Second, func() { told++ })
	if err != nil || d == nil || !d.isRemote || told != 1 {
		t.Fatalf("got %+v, %v (told %d times), want the remote key", d, err, told)
	}

	withRemoteKey(t, srv, false, &locked, &control)
	control = true
	if _, err := waitSigner(srv, 5*time.Millisecond, nil); !errors.Is(err, errLocked) {
		t.Fatalf("no remote key: got %v, want errLocked", err)
	}
	if refusedApprover(errLocked) {
		t.Fatal("a locked Mac must not refuse an approver: it's asked again")
	}

	locked = false
	if d, err := waitSigner(srv, 0, nil); err != nil || d.ID != "dev" {
		t.Fatalf("unlocked: got %+v, %v", d, err)
	}
}

// prfectd stops asking you to unlock it while its remote key signs for the
// Mac in control, and says why; without one, it asks as before.
func TestDaemonSnapshotRemoteKeyCoversTheLock(t *testing.T) {
	const srv = "http://prfect.test"
	locked, control := true, true
	withRemoteKey(t, srv, true, &locked, &control)
	d := newDaemon(srv, nil, "")
	d.lock.locked, d.lock.since = true, time.Unix(1700000000, 0)

	if st := d.snapshot("", 0); st.LockedSince == nil || st.RemoteKey {
		t.Fatalf("no approver forwarded: want locked_since, got %+v / %v", st.LockedSince, st.RemoteKey)
	}
	d.forwarded, d.approverID = true, approverIdentity{Pub: "laptop", Label: "laptop"}
	if st := d.snapshot("", 0); st.LockedSince != nil || !st.RemoteKey {
		t.Fatalf("forwarded approver and a remote key: want remote_key, got %+v / %v", st.LockedSince, st.RemoteKey)
	}

	withRemoteKey(t, srv, false, &locked, &control)
	if st := d.snapshot("", 0); st.LockedSince == nil || st.RemoteKey {
		t.Fatalf("no remote key: want locked_since, got %+v / %v", st.LockedSince, st.RemoteKey)
	}
}

// The server takes a remote key's enrollment, P-256 only, like any
// Secure Enclave key.
func TestEnrollRemoteKey(t *testing.T) {
	s := newTestServer(t)
	if code := s.do("POST", "/api/enroll", "", map[string]any{"pub": b64u(newCurveKey(t, elliptic.P256()).Public()), "storage": storageRemote}, nil); code != 200 {
		t.Fatalf("enroll a remote key: %d", code)
	}
	if code := s.do("POST", "/api/enroll", "", map[string]any{"pub": b64u(newFileKey(t).Public()), "storage": storageRemote}, nil); code != 400 {
		t.Fatalf("a P-384 key enrolled as a remote key: %d", code)
	}
	if code := s.do("POST", "/api/enroll", "", map[string]any{"pub": b64u(newFileKey(t).Public()), "storage": "elsewhere"}, nil); code != 400 {
		t.Fatalf("an unknown storage enrolled: %d", code)
	}
}
