package main

import (
	"fmt"
	"os"

	"charm.land/lipgloss/v2"
	"github.com/charmbracelet/colorprofile"
)

// Terminal output. These writers drop colors when the output isn't a
// terminal, when NO_COLOR is set, or when TERM=dumb, and reduce them to what
// the terminal supports otherwise. The basic ANSI colors follow the user's
// terminal theme.
var (
	stdout = colorprofile.NewWriter(os.Stdout, os.Environ())
	stderr = colorprofile.NewWriter(os.Stderr, os.Environ())

	okStyle   = lipgloss.NewStyle().Foreground(lipgloss.Green)
	warnStyle = lipgloss.NewStyle().Foreground(lipgloss.Yellow)
	errStyle  = lipgloss.NewStyle().Foreground(lipgloss.Red).Bold(true)
	dimStyle  = lipgloss.NewStyle().Faint(true)
	boldStyle = lipgloss.NewStyle().Bold(true)
	cmdStyle  = lipgloss.NewStyle().Foreground(lipgloss.Cyan)
)

// okf prints a success line to stdout: "✓ message".
func okf(format string, a ...any) {
	fmt.Fprintln(stdout, okStyle.Render("✓")+" "+fmt.Sprintf(format, a...))
}

// notef prints a status line to stderr, so stdout stays clean for scripts.
func notef(format string, a ...any) {
	fmt.Fprintln(stderr, fmt.Sprintf(format, a...))
}

// warnf prints a warning to stderr.
func warnf(format string, a ...any) {
	fmt.Fprintln(stderr, warnStyle.Render("!")+" "+fmt.Sprintf(format, a...))
}

// cmdLine spells out a prfect command for a hint, adding --server only when
// srv isn't the one the CLI would use anyway.
func cmdLine(sub, srv string) string {
	if srv == defaultServer() {
		return "prfect " + sub
	}
	return "prfect " + sub + " --server " + srv
}

// humanBytes formats a size: 512 B, 3.4 KB, 12 MB.
func humanBytes(n int) string {
	switch {
	case n < 1000:
		return fmt.Sprintf("%d B", n)
	case n < 1000*1000:
		return fmt.Sprintf("%.1f KB", float64(n)/1000)
	default:
		return fmt.Sprintf("%.1f MB", float64(n)/1e6)
	}
}
