package main

import (
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

func TestLaunchAgentPlistIsValid(t *testing.T) {
	t.Setenv("PATH", "/usr/bin:/a & <b>")
	p := launchAgentPlist("/Applications/prfect & co/prfect", []string{"daemon", "--server", "https://vault.example"})
	if !strings.Contains(p, "<string>/Applications/prfect &amp; co/prfect</string>") || !strings.Contains(p, "&lt;b&gt;") {
		t.Fatalf("not escaped:\n%s", p)
	}
	if !strings.Contains(p, "<key>SuccessfulExit</key>") {
		t.Fatal("KeepAlive must let a clean exit (another prfectd running) stay down")
	}
	if runtime.GOOS != "darwin" {
		return
	}
	f := filepath.Join(t.TempDir(), "a.plist")
	os.WriteFile(f, []byte(p), 0o644)
	if out, err := exec.Command("plutil", "-lint", f).CombinedOutput(); err != nil {
		t.Fatalf("plutil: %v %s", err, out)
	}
}

func TestSystemdUnitQuotes(t *testing.T) {
	u := systemdUnit("/opt/my tools/prfect", []string{"daemon", "--server", "https://v.example"})
	if !strings.Contains(u, "ExecStart='/opt/my tools/prfect' 'daemon' '--server' 'https://v.example'") && !strings.Contains(u, "ExecStart='/opt/my tools/prfect' daemon --server https://v.example") {
		t.Fatalf("ExecStart:\n%s", u)
	}
}
