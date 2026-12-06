package main

// The menu bar app updates itself with the same checks as prfect upgrade:
// the app calls its bundled prfect with --app <its bundle>, and quits and
// reopens once that succeeds (macos/Sources/PrfectApp/Updater.swift).
//
//   - The archive (prfect-<v>-macos-app.zip) must match SHA256SUMS and,
//     when gh is there and signed in, its build provenance attestation.
//   - The unpacked bundle must have a valid, strict, deep signature from
//     our team, be sh.cvp.prfect.app, pass Gatekeeper (notarized), and say
//     it's version <v>.
//   - Only then is the bundle swapped, next to the old one (same
//     filesystem), so nothing changes if any check fails.
//
// prfectd runs from inside the bundle. It notices its file was replaced and
// restarts on the new one once nothing is lent (watchExecutable).

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
)

const appBundleID = "sh.cvp.prfect.app"

// Overridable in tests: the fake bundles aren't signed.
var verifyApp = verifyMacApp

func appAsset(v string) string { return "prfect-" + v + "-macos-app.zip" }

// appVersion reads a bundle's CFBundleShortVersionString.
func appVersion(app string) (string, error) {
	out, err := exec.Command("plutil", "-extract", "CFBundleShortVersionString", "raw", "-o", "-",
		filepath.Join(app, "Contents", "Info.plist")).Output()
	if err != nil {
		return "", fmt.Errorf("%s: no version in its Info.plist", app)
	}
	return strings.TrimSpace(string(out)), nil
}

// checkAppPath says whether app looks like the prfect app bundle to replace.
func checkAppPath(app string) (string, error) {
	app, err := filepath.Abs(strings.TrimRight(app, "/"))
	if err != nil {
		return "", err
	}
	if resolved, err := filepath.EvalSymlinks(app); err == nil {
		app = resolved
	}
	if !strings.HasSuffix(app, ".app") {
		return "", fmt.Errorf("%s isn't an app bundle", app)
	}
	if st, err := os.Stat(filepath.Join(app, "Contents", "Info.plist")); err != nil || st.IsDir() {
		return "", fmt.Errorf("%s isn't an app bundle", app)
	}
	return app, nil
}

// upgradeApp downloads and checks the app for release v, then puts it at
// app, in place of what's there.
func upgradeApp(ctx context.Context, v, app string) error {
	if runtime.GOOS != "darwin" {
		return errors.New("the prfect app is for macOS")
	}
	asset := appAsset(v)
	base := releaseDownload + "/prfect-v" + v + "/"
	sums, err := fetch(ctx, base+"SHA256SUMS", 1<<20)
	if err != nil {
		return fmt.Errorf("SHA256SUMS: %w", err)
	}
	want, err := sumFor(sums, asset)
	if err != nil {
		return err
	}
	archive, err := fetch(ctx, base+asset, maxArchive)
	if err != nil {
		return fmt.Errorf("%s: %w", asset, err)
	}
	if got := sha256.Sum256(archive); hex.EncodeToString(got[:]) != want {
		return fmt.Errorf("%s: checksum mismatch (got %x, want %s)", asset, got, want)
	}

	// Stage next to the app, so the swap is two renames on one filesystem.
	stage, err := os.MkdirTemp(filepath.Dir(app), ".prfect-app-upgrade-")
	if err != nil {
		if errors.Is(err, os.ErrPermission) {
			return fmt.Errorf("can't write to %s: move prfect.app somewhere you can (like /Applications), or update it by hand", filepath.Dir(app))
		}
		return err
	}
	defer os.RemoveAll(stage)
	archivePath := filepath.Join(stage, asset)
	if err := os.WriteFile(archivePath, archive, 0o600); err != nil {
		return err
	}
	if err := verifyArchive(archivePath, v); err != nil {
		return err
	}
	// ditto keeps what a bundle needs: modes, symlinks, extended attributes.
	unpacked := filepath.Join(stage, "new")
	if out, err := exec.Command("ditto", "-x", "-k", archivePath, unpacked).CombinedOutput(); err != nil {
		return fmt.Errorf("unpacking %s: %v %s", asset, err, bytes.TrimSpace(out))
	}
	fresh := filepath.Join(unpacked, "prfect.app")
	if _, err := os.Stat(filepath.Join(fresh, "Contents", "Info.plist")); err != nil {
		return fmt.Errorf("%s has no prfect.app", asset)
	}
	if got, err := appVersion(fresh); err != nil || got != v {
		return fmt.Errorf("%s holds version %q, not %s", asset, got, v)
	}
	if err := verifyApp(fresh); err != nil {
		return fmt.Errorf("prfect.app: %w", err)
	}

	old := filepath.Join(stage, "old.app")
	if err := os.Rename(app, old); err != nil {
		return err
	}
	if err := os.Rename(fresh, app); err != nil {
		if rerr := os.Rename(old, app); rerr != nil {
			return fmt.Errorf("%v; and putting the old app back failed too: %v (it's at %s)", err, rerr, old)
		}
		return err
	}
	return nil
}

// verifyMacApp checks a bundle as Gatekeeper would, and that it's ours.
func verifyMacApp(app string) error {
	if out, err := exec.Command("codesign", "--verify", "--deep", "--strict", app).CombinedOutput(); err != nil {
		return fmt.Errorf("invalid code signature: %s", bytes.TrimSpace(out))
	}
	out, _ := exec.Command("codesign", "-dv", app).CombinedOutput()
	if !bytes.Contains(out, []byte("\nTeamIdentifier="+releaseTeam+"\n")) {
		return fmt.Errorf("not signed by team %s", releaseTeam)
	}
	if !bytes.Contains(out, []byte("\nIdentifier="+appBundleID+"\n")) {
		return fmt.Errorf("not %s", appBundleID)
	}
	if out, err := exec.Command("spctl", "--assess", "--type", "execute", app).CombinedOutput(); err != nil {
		if st, _ := exec.Command("spctl", "--status").Output(); bytes.Contains(st, []byte("disabled")) {
			warnf("Gatekeeper is disabled, so notarization wasn't checked")
			return nil
		}
		return fmt.Errorf("Gatekeeper rejected it: %s", bytes.TrimSpace(out))
	}
	return nil
}
