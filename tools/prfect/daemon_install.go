package main

// prfect daemon install: run prfectd at login. On macOS a LaunchAgent (the
// prfect app registers its own, with SMAppService, instead); on Linux a
// systemd user unit.

import (
	"cmp"
	"fmt"
	"html"
	"log"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"

	"github.com/spf13/cobra"
)

const daemonLabel = "sh.cvp.prfect.daemon"

func launchAgentPath() string {
	home, _ := os.UserHomeDir()
	return filepath.Join(home, "Library", "LaunchAgents", daemonLabel+".plist")
}

func systemdUnitPath() string {
	dir, _ := os.UserConfigDir()
	if runtime.GOOS == "linux" {
		home, _ := os.UserHomeDir()
		dir = cmp.Or(os.Getenv("XDG_CONFIG_HOME"), filepath.Join(home, ".config"))
	}
	return filepath.Join(dir, "systemd", "user", "prfectd.service")
}

// launchAgentPlist runs prfectd at login and keeps it running. PATH is
// this shell's, so prfectd finds rex.
func launchAgentPlist(exe string, args []string) string {
	home, _ := os.UserHomeDir()
	logFile := filepath.Join(home, "Library", "Logs", "prfectd.log")
	var a strings.Builder
	for _, s := range append([]string{exe}, args...) {
		a.WriteString("\t\t<string>" + html.EscapeString(s) + "</string>\n")
	}
	return `<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
	<key>Label</key>
	<string>` + daemonLabel + `</string>
	<key>ProgramArguments</key>
	<array>
` + a.String() + `	</array>
	<key>RunAtLoad</key>
	<true/>
	<key>KeepAlive</key>
	<dict>
		<key>SuccessfulExit</key>
		<false/>
	</dict>
	<key>ProcessType</key>
	<string>Interactive</string>
	<key>EnvironmentVariables</key>
	<dict>
		<key>PATH</key>
		<string>` + html.EscapeString(os.Getenv("PATH")) + `</string>
	</dict>
	<key>StandardOutPath</key>
	<string>` + html.EscapeString(logFile) + `</string>
	<key>StandardErrorPath</key>
	<string>` + html.EscapeString(logFile) + `</string>
</dict>
</plist>
`
}

func systemdUnit(exe string, args []string) string {
	q := []string{shellQuote(exe)}
	for _, a := range args {
		q = append(q, shellQuote(a))
	}
	return `[Unit]
Description=prfectd: lends credentials to this machine's sessions, one approval at a time

[Service]
ExecStart=` + strings.Join(q, " ") + `
Restart=on-failure
Environment=PATH=` + os.Getenv("PATH") + `

[Install]
WantedBy=default.target
`
}

func daemonInstallCommand() *cobra.Command {
	c := &cobra.Command{
		Use:   "install",
		Short: "Run prfectd at login (a LaunchAgent on macOS, a systemd user unit on Linux)",
		Args:  cobra.NoArgs,
	}
	server := serverFlag(c)
	c.Run = func(cmd *cobra.Command, _ []string) {
		exe, err := os.Executable()
		if err != nil {
			log.Fatal(err)
		}
		exe, _ = filepath.EvalSymlinks(exe)
		args := []string{"daemon"}
		if cmd.Flags().Changed("server") || os.Getenv("PRFECT_SERVER") != "" {
			args = append(args, "--server", strings.TrimRight(*server, "/"))
		}
		switch runtime.GOOS {
		case "darwin":
			path := launchAgentPath()
			os.MkdirAll(filepath.Dir(path), 0o755)
			if err := os.WriteFile(path, []byte(launchAgentPlist(exe, args)), 0o644); err != nil {
				log.Fatal(err)
			}
			domain := "gui/" + strconv.Itoa(os.Getuid())
			exec.Command("launchctl", "bootout", domain+"/"+daemonLabel).Run()
			if out, err := exec.Command("launchctl", "bootstrap", domain, path).CombinedOutput(); err != nil {
				log.Fatalf("launchctl bootstrap: %v %s", err, out)
			}
			okf("prfectd runs at login now (%s); its log is ~/Library/Logs/prfectd.log", path)
		case "linux":
			path := systemdUnitPath()
			os.MkdirAll(filepath.Dir(path), 0o755)
			if err := os.WriteFile(path, []byte(systemdUnit(exe, args)), 0o644); err != nil {
				log.Fatal(err)
			}
			exec.Command("systemctl", "--user", "daemon-reload").Run()
			if out, err := exec.Command("systemctl", "--user", "enable", "--now", "prfectd.service").CombinedOutput(); err != nil {
				log.Fatalf("systemctl: %v %s", err, out)
			}
			okf("prfectd runs as a systemd user service now (%s): journalctl --user -u prfectd", path)
		default:
			log.Fatalf("no service manager for %s: run `prfect daemon` yourself", runtime.GOOS)
		}
		fmt.Fprintln(stderr)
		notef("  Next: approve sharing your credential list in your prfect tab (%s),", cmdStyle.Render("prfect daemon connect"))
		notef("  and give shells and Claude Code the hooks: %s", cmdStyle.Render("prfect rex hook --help"))
	}
	return c
}

func daemonUninstallCommand() *cobra.Command {
	return &cobra.Command{
		Use:   "uninstall",
		Short: "Stop running prfectd at login, and stop it now",
		Args:  cobra.NoArgs,
		Run: func(*cobra.Command, []string) {
			switch runtime.GOOS {
			case "darwin":
				exec.Command("launchctl", "bootout", "gui/"+strconv.Itoa(os.Getuid())+"/"+daemonLabel).Run()
				os.Remove(launchAgentPath())
			case "linux":
				exec.Command("systemctl", "--user", "disable", "--now", "prfectd.service").Run()
				os.Remove(systemdUnitPath())
			}
			okf("prfectd no longer runs at login")
		},
	}
}
