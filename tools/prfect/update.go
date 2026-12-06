// Release checks and self-upgrade.
//
// Interactive commands look at a cached "latest release" (refreshed at most
// once a day, in the background, with a short timeout) and suggest
// `prfect upgrade` when there's a newer one. Every failure is silent: being
// offline, rate-limited, or behind a proxy never gets in the way of a command.
// Turn it off with PRFECT_NO_UPDATE_CHECK=1.
//
// `prfect upgrade` downloads the release archive for this platform, checks it
// against SHA256SUMS and, on macOS, checks the Developer ID signature (team
// QCUUU7QVF7), then swaps the files in next to the running binary. install.sh
// does the same for a first install.
package main

import (
	"archive/tar"
	"archive/zip"
	"bytes"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"time"

	"github.com/spf13/cobra"
)

const (
	releaseRepo  = "vanpelt/sparky"
	releaseTeam  = "QCUUU7QVF7" // Apple team that signs the macOS build
	installURL   = productionServer + "/install"
	checkEvery   = 24 * time.Hour
	retryAfter   = time.Hour // after a failed check
	maxArchive   = 200 << 20
	updateEnvOff = "PRFECT_NO_UPDATE_CHECK"
)

// Overridable in tests.
var (
	releasesAPI     = "https://api.github.com/repos/" + releaseRepo + "/releases?per_page=50"
	releaseDownload = "https://github.com/" + releaseRepo + "/releases/download"
	verifyBinary    = verifyMacSignature
	verifyArchive   = verifyProvenance
)

// firstAttested is the first release with build provenance attestations.
const firstAttested = "0.2.0"

// --- versions ---

// parseVersion reads "1.2.3" (or "v1.2.3"). Pre-releases ("1.2.3-rc1") don't
// parse, so they're never offered as upgrades.
func parseVersion(s string) ([3]int, bool) {
	var v [3]int
	parts := strings.Split(strings.TrimPrefix(s, "v"), ".")
	if len(parts) != 3 {
		return v, false
	}
	for i, p := range parts {
		n, err := strconv.Atoi(p)
		if err != nil || n < 0 {
			return v, false
		}
		v[i] = n
	}
	return v, true
}

// newer reports whether release a is newer than b.
func newer(a, b string) bool {
	va, ok1 := parseVersion(a)
	vb, ok2 := parseVersion(b)
	if !ok1 || !ok2 {
		return false
	}
	for i := range va {
		if va[i] != vb[i] {
			return va[i] > vb[i]
		}
	}
	return false
}

// latestRelease asks GitHub for the newest prfect-vX.Y.Z release. The
// repository holds other tools too, so it filters by tag.
func latestRelease(ctx context.Context) (string, error) {
	req, _ := http.NewRequestWithContext(ctx, "GET", releasesAPI, nil)
	req.Header.Set("Accept", "application/vnd.github+json")
	req.Header.Set("User-Agent", "prfect/"+version)
	resp, err := releaseClient.Do(req)
	if err != nil {
		return "", err
	}
	defer resp.Body.Close()
	if resp.StatusCode != 200 {
		return "", fmt.Errorf("GitHub releases: %s", resp.Status)
	}
	var rels []struct {
		Tag        string `json:"tag_name"`
		Draft      bool   `json:"draft"`
		Prerelease bool   `json:"prerelease"`
	}
	if err := json.NewDecoder(io.LimitReader(resp.Body, 4<<20)).Decode(&rels); err != nil {
		return "", err
	}
	best := ""
	for _, r := range rels {
		v, ok := strings.CutPrefix(r.Tag, "prfect-v")
		if !ok || r.Draft || r.Prerelease {
			continue
		}
		if _, ok := parseVersion(v); ok && (best == "" || newer(v, best)) {
			best = v
		}
	}
	if best == "" {
		return "", errors.New("no prfect release found")
	}
	return best, nil
}

// --- the cached check ---

type updateState struct {
	Checked time.Time `json:"checked"`
	Next    time.Time `json:"next"`
	Latest  string    `json:"latest,omitempty"`
}

func updateStatePath() string {
	dir, err := os.UserCacheDir()
	if err != nil {
		dir = configDir()
	}
	return filepath.Join(dir, "prfect", "update.json")
}

func readUpdateState() updateState {
	var s updateState
	if b, err := os.ReadFile(updateStatePath()); err == nil {
		json.Unmarshal(b, &s)
	}
	return s
}

func writeUpdateState(s updateState) {
	p := updateStatePath()
	os.MkdirAll(filepath.Dir(p), 0o700)
	b, _ := json.Marshal(s)
	tmp := p + ".tmp"
	if os.WriteFile(tmp, b, 0o600) == nil {
		os.Rename(tmp, p)
	}
}

// refreshUpdateState checks GitHub and records the answer. A failure is
// recorded too, so an offline machine retries hourly instead of every run.
func refreshUpdateState(ctx context.Context) updateState {
	s := readUpdateState()
	now := time.Now()
	latest, err := latestRelease(ctx)
	if err != nil {
		s.Next = now.Add(retryAfter)
	} else {
		s.Checked, s.Next, s.Latest = now, now.Add(checkEvery), latest
	}
	writeUpdateState(s)
	return s
}

// startUpdateCheck prints a note if the cached latest release is newer than
// this one, and refreshes the cache in the background when it's due. Call the
// returned func when the command finishes: it waits briefly for the refresh,
// so short commands still get to save it.
func startUpdateCheck() (finish func()) {
	noop := func() {}
	if !parseable(version) || os.Getenv(updateEnvOff) != "" || !isTerminal(os.Stderr) {
		return noop
	}
	s := readUpdateState()
	if newer(s.Latest, version) {
		warnf("prfect %s is out (you have %s). Run %s\n", s.Latest, version, cmdStyle.Render("prfect upgrade"))
	}
	if time.Now().Before(s.Next) {
		return noop
	}
	done := make(chan struct{})
	go func() {
		defer close(done)
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		refreshUpdateState(ctx)
	}()
	return func() {
		select {
		case <-done:
		case <-time.After(time.Second):
		}
	}
}

func parseable(v string) bool { _, ok := parseVersion(v); return ok }

func isTerminal(f *os.File) bool {
	fi, err := f.Stat()
	return err == nil && fi.Mode()&os.ModeCharDevice != 0
}

// versionCmd prints this version and, when it can find out quickly, the
// latest one.
func versionCmd() {
	fmt.Println("prfect", version)
	if os.Getenv(updateEnvOff) != "" {
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	s := refreshUpdateState(ctx)
	switch {
	case s.Latest == "":
	case newer(s.Latest, version):
		warnf("prfect %s is out. Run %s", s.Latest, cmdStyle.Render("prfect upgrade"))
	case parseable(version):
		okf("up to date")
	default:
		fmt.Printf("latest release: %s\n", s.Latest)
	}
}

// --- prfect upgrade ---

func upgradeCommand() *cobra.Command {
	c := &cobra.Command{
		Use:   "upgrade",
		Short: "Update prfect to the latest release",
		Long: `Download the latest release, check its SHA-256 and, on macOS, its
Developer ID signature and notarization, then replace this binary.`,
		Example: `prfect upgrade
prfect upgrade --check
prfect upgrade --version 0.1.0
prfect upgrade --app /Applications/prfect.app`,
		GroupID: "maint",
		Args:    cobra.NoArgs,
	}
	f := c.Flags()
	want := f.String("version", "", "install this version instead of the latest")
	checkOnly := f.Bool("check", false, "only report whether a newer release exists")
	force := f.Bool("force", false, "reinstall even if up to date, or replace a development build")
	appFlag := f.String("app", "", "update this prfect.app bundle (the menu bar app) instead of this binary")
	asJSON := f.Bool("json", false, "with --check: print {current, latest, newer} as JSON (for the app)")
	c.Run = func(*cobra.Command, []string) {
		// What's being updated, and its version: this binary, or the app.
		current, what := version, "prfect"
		app := ""
		if *appFlag != "" {
			var err error
			if app, err = checkAppPath(*appFlag); err != nil {
				fatalf("%v", err)
			}
			if current, err = appVersion(app); err != nil {
				fatalf("%v", err)
			}
			what = "prfect.app"
		}

		exe, err := os.Executable()
		check(err)
		if exe, err = filepath.EvalSymlinks(exe); err != nil {
			check(err)
		}
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
		defer cancel()

		target := strings.TrimPrefix(*want, "v")
		if target == "" {
			s := refreshUpdateState(ctx)
			if s.Latest == "" {
				fatalf("couldn't reach GitHub to find the latest release; try again later, or: prfect upgrade --version X.Y.Z")
			}
			target = s.Latest
		} else if !parseable(target) {
			fatalf("--version wants X.Y.Z, not %q", *want)
		}

		switch {
		case *checkOnly && *asJSON:
			json.NewEncoder(os.Stdout).Encode(map[string]any{
				"current": current, "latest": target,
				"newer": parseable(current) && newer(target, current), "development": !parseable(current),
			})
			return
		case *checkOnly:
			if newer(target, current) {
				warnf("%s %s is out (you have %s). Run %s", what, target, current, cmdStyle.Render("prfect upgrade"))
			} else {
				okf("%s %s is up to date", what, current)
			}
			return
		case !parseable(current) && !*force:
			where := exe
			if app != "" {
				where = app
			}
			fatalf("this is a development build (%s), at %s.\n"+
				"Install a release with: curl -fsSL %s | sh\n"+
				"or replace it anyway: prfect upgrade --force", current, where, installURL)
		case target == current && !*force:
			okf("%s %s is up to date", what, current)
			return
		case *want == "" && !newer(target, current) && !*force:
			okf("%s %s is newer than the latest release (%s); nothing to do", what, current, target)
			return
		}

		if app != "" {
			notef("upgrading %s: %s → %s", app, current, target)
			if err := upgradeApp(ctx, target, app); err != nil {
				fatalf("upgrade failed, nothing was changed: %v", err)
			}
			okf("prfect.app %s installed", target)
			return
		}
		notef("upgrading %s: %s → %s", exe, version, target)
		if err := upgradeTo(ctx, target, filepath.Dir(exe), filepath.Base(exe)); err != nil {
			fatalf("upgrade failed, nothing was changed: %v", err)
		}
		s := readUpdateState()
		if newer(target, s.Latest) || s.Latest == "" {
			s.Latest = target
			writeUpdateState(s)
		}
		okf("prfect %s installed", target)
	}
	return c
}

// releaseAsset names this platform's archive and the files in it.
func releaseAsset(v string) (asset string, files []string, err error) {
	switch {
	case runtime.GOOS == "darwin":
		return "prfect-" + v + "-macos-universal.zip", []string{"prfect", "prfect-se"}, nil
	case runtime.GOOS == "linux" && (runtime.GOARCH == "amd64" || runtime.GOARCH == "arm64"):
		return "prfect-" + v + "-linux-" + runtime.GOARCH + ".tar.gz", []string{"prfect"}, nil
	}
	return "", nil, fmt.Errorf("no release build for %s/%s", runtime.GOOS, runtime.GOARCH)
}

// upgradeTo downloads and checks release v, then puts its files in dir. The
// main binary is written as exeName (normally "prfect"). Nothing in dir
// changes until every file has been downloaded and verified.
func upgradeTo(ctx context.Context, v, dir, exeName string) error {
	asset, files, err := releaseAsset(v)
	if err != nil {
		return err
	}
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

	// Stage in dir itself, so the final renames stay on one filesystem.
	stage, err := os.MkdirTemp(dir, ".prfect-upgrade-")
	if err != nil {
		if errors.Is(err, os.ErrPermission) {
			return fmt.Errorf("can't write to %s; run it with sudo, or reinstall with: curl -fsSL %s | sh", dir, installURL)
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
	os.Remove(archivePath)
	if err := extract(archive, asset, stage, files); err != nil {
		return err
	}
	for _, f := range files {
		if err := verifyBinary(filepath.Join(stage, f)); err != nil {
			return fmt.Errorf("%s: %w", f, err)
		}
	}
	for _, f := range files {
		dst := f
		if f == "prfect" {
			dst = exeName
		}
		if err := os.Rename(filepath.Join(stage, f), filepath.Join(dir, dst)); err != nil {
			return err
		}
	}
	return nil
}

func fetch(ctx context.Context, url string, limit int64) ([]byte, error) {
	req, _ := http.NewRequestWithContext(ctx, "GET", url, nil)
	req.Header.Set("User-Agent", "prfect/"+version)
	resp, err := releaseClient.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != 200 {
		return nil, errors.New(resp.Status)
	}
	b, err := io.ReadAll(io.LimitReader(resp.Body, limit+1))
	if err == nil && int64(len(b)) > limit {
		err = errors.New("too large")
	}
	return b, err
}

// sumFor finds asset's hash in a shasum-style listing ("<hex>  <name>").
func sumFor(sums []byte, asset string) (string, error) {
	for _, line := range strings.Split(string(sums), "\n") {
		f := strings.Fields(line)
		if len(f) == 2 && strings.TrimPrefix(f[1], "*") == asset && len(f[0]) == 64 {
			return strings.ToLower(f[0]), nil
		}
	}
	return "", fmt.Errorf("%s isn't listed in SHA256SUMS", asset)
}

// extract writes the named top-level files from a .zip or .tar.gz into dir,
// mode 0755, and fails if any is missing. Everything else is ignored.
func extract(archive []byte, name, dir string, files []string) error {
	wanted := map[string]bool{}
	for _, f := range files {
		wanted[f] = true
	}
	found := map[string]bool{}
	write := func(n string, r io.Reader) error {
		n = strings.TrimPrefix(n, "./")
		if !wanted[n] || found[n] {
			return nil
		}
		found[n] = true
		out, err := os.OpenFile(filepath.Join(dir, n), os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o755)
		if err != nil {
			return err
		}
		if _, err := io.Copy(out, io.LimitReader(r, maxArchive)); err != nil {
			out.Close()
			return err
		}
		return out.Close()
	}
	if strings.HasSuffix(name, ".zip") {
		zr, err := zip.NewReader(bytes.NewReader(archive), int64(len(archive)))
		if err != nil {
			return err
		}
		for _, f := range zr.File {
			if !f.Mode().IsRegular() {
				continue
			}
			rc, err := f.Open()
			if err != nil {
				return err
			}
			err = write(f.Name, rc)
			rc.Close()
			if err != nil {
				return err
			}
		}
	} else {
		gz, err := gzip.NewReader(bytes.NewReader(archive))
		if err != nil {
			return err
		}
		tr := tar.NewReader(gz)
		for {
			h, err := tr.Next()
			if err == io.EOF {
				break
			}
			if err != nil {
				return err
			}
			if h.Typeflag == tar.TypeReg {
				if err := write(h.Name, tr); err != nil {
					return err
				}
			}
		}
	}
	for _, f := range files {
		if !found[f] {
			return fmt.Errorf("%s has no %s", name, f)
		}
	}
	return nil
}

// verifyMacSignature checks, on macOS, that a binary has a valid Developer ID
// signature from our team and that Gatekeeper accepts it (it's notarized). The
// checksum only shows the download is intact; this shows it's ours.
func verifyMacSignature(path string) error {
	if runtime.GOOS != "darwin" {
		return nil
	}
	if out, err := exec.Command("codesign", "--verify", "--strict", path).CombinedOutput(); err != nil {
		return fmt.Errorf("invalid code signature: %s", bytes.TrimSpace(out))
	}
	out, _ := exec.Command("codesign", "-dv", path).CombinedOutput()
	if !bytes.Contains(out, []byte("\nTeamIdentifier="+releaseTeam+"\n")) {
		return fmt.Errorf("not signed by team %s", releaseTeam)
	}
	if out, err := exec.Command("spctl", "--assess", "--type", "install", path).CombinedOutput(); err != nil {
		if st, _ := exec.Command("spctl", "--status").Output(); bytes.Contains(st, []byte("disabled")) {
			warnf("Gatekeeper is disabled, so notarization wasn't checked")
			return nil
		}
		return fmt.Errorf("Gatekeeper rejected it: %s", bytes.TrimSpace(out))
	}
	return nil
}

// verifyProvenance checks the archive's build attestation with the GitHub CLI:
// a Sigstore-signed statement that prfect-release.yml built these bytes from
// tag prfect-v<v>. Without gh (or signed out) it says so and carries on; the
// checksum and, on macOS, the signature checks still apply.
func verifyProvenance(path, v string) error {
	if newer(firstAttested, v) {
		return nil // released before attestations
	}
	workflow := releaseRepo + "/.github/workflows/prfect-release.yml"
	gh, err := exec.LookPath("gh")
	if err != nil || exec.Command(gh, "auth", "status").Run() != nil {
		warnf("provenance not checked (needs the GitHub CLI, signed in)")
		return nil
	}
	out, err := exec.Command(gh, "attestation", "verify", path, "--repo", releaseRepo,
		"--signer-workflow", workflow, "--source-ref", "refs/tags/prfect-v"+v,
		"--deny-self-hosted-runners").CombinedOutput()
	if err != nil {
		return fmt.Errorf("build provenance check failed: not built by %s at prfect-v%s\n%s", workflow, v, bytes.TrimSpace(out))
	}
	notef("provenance ok: built by prfect-release.yml at prfect-v%s", v)
	return nil
}

func fatalf(format string, a ...any) {
	fmt.Fprintln(stderr, errStyle.Render("error:")+" "+fmt.Sprintf(format, a...))
	os.Exit(1)
}

// releaseClient fetches public releases. Inside a prfect pane (or Claude
// session) the proxy variables point at prfect's own broker, which would
// ask you to lend a GitHub credential for a check that needs none: go
// direct there. Any other proxy (a company's) is still used.
var releaseClient = &http.Client{Transport: func() http.RoundTripper {
	t := http.DefaultTransport.(*http.Transport).Clone()
	t.Proxy = func(r *http.Request) (*url.URL, error) {
		if os.Getenv("PRFECT_BROKER") != "" || os.Getenv("PRFECT_SESSION") != "" {
			return nil, nil
		}
		return http.ProxyFromEnvironment(r)
	}
	return t
}()}
