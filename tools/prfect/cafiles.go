package main

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"time"
)

// Where the proxy's CA files (ca.pem, and bundle.pem: the system roots plus
// the CA, for SSL_CERT_FILE and friends) live while prfectd, a Rex session's
// broker or `prfect run` is up.
//
// Not under $TMPDIR: macOS deletes files there that nobody has read for three
// days, and systemd-tmpfiles ages out /tmp. A session that ran for a week lost
// bundle.pem (ca.pem survived: Node reads it), and every tool that reads
// SSL_CERT_FILE then failed with "certificate signed by unknown authority".
// So they go in the user cache folder, one folder per process,
// <kind>-<pid>-<random>, and a new one clears the folders of processes that
// are gone (a crash skips their cleanup).

// caRoot can be overridden in tests.
var caRoot = userCARoot

func userCARoot() (string, error) {
	base, err := os.UserCacheDir()
	if err != nil {
		return "", err
	}
	dir := filepath.Join(base, "prfect", "ca")
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return "", err
	}
	return dir, os.Chmod(dir, 0o700)
}

// newCADir makes this process's folder for its CA files.
func newCADir(kind string) (string, error) {
	root, err := caRoot()
	if err != nil {
		return "", err
	}
	sweepCADirs(root)
	return os.MkdirTemp(root, fmt.Sprintf("%s-%d-", kind, os.Getpid()))
}

// sweepCADirs removes the folders of processes that no longer run.
func sweepCADirs(root string) {
	entries, _ := os.ReadDir(root)
	for _, e := range entries {
		parts := strings.Split(e.Name(), "-")
		if !e.IsDir() || len(parts) != 3 {
			continue
		}
		pid, err := strconv.Atoi(parts[1])
		if err != nil || pid <= 0 || pid == os.Getpid() || alive(pid) {
			continue
		}
		os.RemoveAll(filepath.Join(root, e.Name()))
	}
}

func alive(pid int) bool {
	err := syscall.Kill(pid, 0)
	return err == nil || errors.Is(err, syscall.EPERM) // EPERM: someone else's
}

// keepCAFiles writes the CA files again if they go missing anyway (a cleaner,
// an rm), checking every so often until stop closes. write makes the folder
// again if it has to, and does nothing once its owner has closed, so a check
// that's already under way when stop closes can't bring the folder back.
func keepCAFiles(stop <-chan struct{}, every time.Duration, write func(), paths ...string) {
	t := time.NewTicker(every)
	defer t.Stop()
	for {
		select {
		case <-stop:
			return
		case <-t.C:
			repairCAFiles(write, paths...)
		}
	}
}

// repairCAFiles is one check: write them again if any is gone.
func repairCAFiles(write func(), paths ...string) {
	if caFilesMissing(paths...) {
		write()
	}
}

func caFilesMissing(paths ...string) bool {
	for _, p := range paths {
		if _, err := os.Stat(p); err != nil {
			return true
		}
	}
	return false
}
