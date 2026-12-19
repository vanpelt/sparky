package main

import (
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

// Every test's CA folders go in a scratch root, not the real cache folder.
func TestMain(m *testing.M) {
	root, err := os.MkdirTemp("", "prfect-ca-test-")
	if err != nil {
		panic(err)
	}
	caRoot = func() (string, error) { return root, nil }
	code := m.Run()
	os.RemoveAll(root)
	os.Exit(code)
}

func TestNewCADirIsOutsideTMPDIRAndPerProcess(t *testing.T) {
	old := caRoot
	t.Cleanup(func() { caRoot = old })
	// The real root, under a scratch home: the user cache folder, which macOS doesn't age out.
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("XDG_CACHE_HOME", "")
	caRoot = userCARoot
	dir, err := newCADir("rex")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(dir, filepath.Join(home, ".cache")) && !strings.HasPrefix(dir, filepath.Join(home, "Library", "Caches")) {
		t.Errorf("%s isn't in the user cache folder", dir)
	}
	if want := fmt.Sprintf("rex-%d-", os.Getpid()); !strings.HasPrefix(filepath.Base(dir), want) {
		t.Errorf("folder %s doesn't start with %s", filepath.Base(dir), want)
	}
	if fi, err := os.Stat(dir); err != nil || fi.Mode().Perm() != 0o700 {
		t.Errorf("folder isn't private: %v %v", fi.Mode(), err)
	}
}

func TestSweepCADirsKeepsLiveProcesses(t *testing.T) {
	root := t.TempDir()
	// A process that has exited: its pid is free (or reused, which only keeps the folder).
	cmd := exec.Command("true")
	if err := cmd.Run(); err != nil {
		t.Fatal(err)
	}
	dead := cmd.Process.Pid
	mk := func(name string) string {
		p := filepath.Join(root, name)
		if err := os.MkdirAll(p, 0o700); err != nil {
			t.Fatal(err)
		}
		os.WriteFile(filepath.Join(p, "bundle.pem"), []byte("x"), 0o644)
		return p
	}
	gone := mk(fmt.Sprintf("prfectd-%d-111", dead))
	mine := mk(fmt.Sprintf("rex-%d-222", os.Getpid()))
	parent := mk(fmt.Sprintf("run-%d-333", os.Getppid()))
	other := mk("not-ours")
	sweepCADirs(root)
	if alive(dead) {
		t.Skipf("pid %d was reused", dead)
	}
	if _, err := os.Stat(gone); !os.IsNotExist(err) {
		t.Errorf("a gone process's folder is still there: %v", err)
	}
	for _, p := range []string{mine, parent, other} {
		if _, err := os.Stat(p); err != nil {
			t.Errorf("%s was removed: %v", filepath.Base(p), err)
		}
	}
}

func TestKeepCAFilesRewritesWhatACleanerRemoved(t *testing.T) {
	dir := t.TempDir()
	ca, bundle := filepath.Join(dir, "ca.pem"), filepath.Join(dir, "bundle.pem")
	writes := make(chan struct{}, 10)
	write := func() {
		os.MkdirAll(dir, 0o700)
		os.WriteFile(ca, []byte("ca"), 0o644)
		os.WriteFile(bundle, []byte("roots+ca"), 0o644)
		writes <- struct{}{}
	}
	write()
	<-writes
	stop := make(chan struct{})
	done := make(chan struct{})
	go func() { keepCAFiles(stop, 5*time.Millisecond, write, ca, bundle); close(done) }()

	// What macOS did: bundle.pem gone, ca.pem left.
	os.Remove(bundle)
	select {
	case <-writes:
	case <-time.After(2 * time.Second):
		t.Fatal("bundle.pem wasn't written again")
	}
	if b, err := os.ReadFile(bundle); err != nil || string(b) != "roots+ca" {
		t.Fatalf("bundle.pem = %q, %v", b, err)
	}
	// The whole folder gone: made again.
	os.RemoveAll(dir)
	select {
	case <-writes:
	case <-time.After(2 * time.Second):
		t.Fatal("the folder wasn't made again")
	}
	close(stop)
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("keepCAFiles didn't stop")
	}
}

// A catalog refresh and the repair loop both write prfectd's CA files. A
// repair that took its snapshot before the refresh added a CA mustn't write
// that older snapshot over the refresh's.
func TestDaemonCAWritesKeepTheNewestCAs(t *testing.T) {
	r := newDaemonRig(t)
	snapshotted := make(chan struct{})
	var held atomic.Bool // not sync.Once: its Do would hold the refresh's write too
	before := len(r.d.proxy.caPEMs())
	afterCASnapshot = func() {
		if !held.CompareAndSwap(false, true) {
			return
		}
		close(snapshotted)
		// Hold this write until the refresh has added its CA, then a moment
		// more: time for its own write, if nothing stops it.
		for end := time.Now().Add(5 * time.Second); len(r.d.proxy.caPEMs()) == before && time.Now().Before(end); {
			time.Sleep(time.Millisecond)
		}
		time.Sleep(50 * time.Millisecond)
	}
	t.Cleanup(func() { afterCASnapshot = func() {} })

	repaired := make(chan struct{})
	go func() { r.d.writeCAs(); close(repaired) }() // keepCAFiles's write, snapshot taken
	<-snapshotted
	cat := append(githubCatalog(r.port), catalogEntry{ID: 11, Name: "OpenAI",
		Hosts: []string{"api.openai.test:" + r.port}, Env: "OPENAI_API_KEY"})
	if err := r.d.setCatalog(cat); err != nil { // adds a CA, writes the files
		t.Fatal(err)
	}
	<-repaired

	want := r.d.proxy.caPEMs()
	if got, err := os.ReadFile(r.d.caFile); err != nil || string(got) != string(want) {
		t.Fatalf("ca.pem is an older snapshot (%d bytes, want %d): %v", len(got), len(want), err)
	}
	if got, _ := os.ReadFile(r.d.bundle); !strings.HasSuffix(string(got), string(want)) {
		t.Fatal("bundle.pem is an older snapshot")
	}
}

// A repair that was already under way when prfectd or a broker closed
// mustn't make their folder again.
func TestClosedOwnersDontWriteCAFilesAgain(t *testing.T) {
	r := newDaemonRig(t)
	r.d.close()
	repairCAFiles(r.d.writeCAs, r.d.caFile, r.d.bundle) // the check keepCAFiles was in the middle of
	if _, err := os.Stat(r.d.dir); !os.IsNotExist(err) {
		t.Fatalf("prfectd's CA folder is back after close: %v", err)
	}

	b := newBrokerRig(t, githubCatalog).b
	if b.dir, _ = newCADir("rex"); b.dir == "" {
		t.Fatal("no CA folder")
	}
	b.caFile, b.bundle = filepath.Join(b.dir, "ca.pem"), filepath.Join(b.dir, "bundle.pem")
	b.writeCAs()
	if caFilesMissing(b.caFile, b.bundle) {
		t.Fatal("the broker didn't write its CA files")
	}
	b.close()
	repairCAFiles(b.writeCAs, b.caFile, b.bundle)
	if _, err := os.Stat(b.dir); !os.IsNotExist(err) {
		t.Fatalf("the broker's CA folder is back after close: %v", err)
	}
}
