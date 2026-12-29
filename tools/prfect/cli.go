package main

import (
	"context"
	"fmt"
	"log"
	"os"
	"strings"

	"charm.land/fang/v2"
	"github.com/spf13/cobra"
)

func main() {
	cobra.EnableCommandSorting = false // list commands in the order they're added
	os.Args = append(os.Args[:1], normalizeFlags(os.Args[1:])...)
	if err := fang.Execute(context.Background(), rootCommand(), fang.WithVersion(version)); err != nil {
		os.Exit(1)
	}
}

func rootCommand() *cobra.Command {
	root := &cobra.Command{
		Use:   "prfect",
		Short: "An end-to-end encrypted vault where your passkey is the key",
		Long: `An end-to-end encrypted vault where your passkey is the key.

Encrypt files into your vault from here; decrypt them through your browser,
where the passkey lives. The server only ever stores sealed boxes.

Uses https://prfect.cvp.sh, or $PRFECT_SERVER, or --server.

Experimental, and not reviewed by an independent third party: use at your own risk.
Source: https://github.com/vanpelt/sparky/tree/main/tools/prfect`,
		Example: `prfect login
prfect upload ~/Documents/passport.pdf
prfect download 42`,
	}
	root.AddGroup(
		&cobra.Group{ID: "vault", Title: "Vault"},
		&cobra.Group{ID: "maint", Title: "Maintenance"},
		&cobra.Group{ID: "host", Title: "Hosting"},
	)
	root.AddCommand(
		loginCommand(), uploadCommand(), downloadCommand(), runCommand(), runsCommand(), connectCommand(), rexCommand(), daemonCommand(), wantTop(), githubAppCommand(), addCommand(), addSourcesCommand(), classifyCommand(), reloginCommand(), oauthResealCommand(), restoreCommand(), auditCommand(), sshCommand(), logoutCommand(),
		upgradeCommand(), versionCommand(),
		serveCommand(), brokerCommand(), selftestCommand(),
	)
	root.SetHelpCommandGroupID("maint")
	root.SetCompletionCommandGroupID("maint")

	// Vault commands mention a newer release (update.go). Client errors read
	// "error: …"; the server keeps log timestamps.
	var finish func()
	root.PersistentPreRun = func(c *cobra.Command, _ []string) {
		if c.GroupID == "vault" {
			finish = startUpdateCheck()
		}
		if c.Name() != "serve" {
			log.SetFlags(0)
			log.SetOutput(stderr)
			log.SetPrefix(errStyle.Render("error:") + " ")
		}
	}
	root.PersistentPostRun = func(*cobra.Command, []string) {
		if finish != nil {
			finish()
		}
	}
	return root
}

// serverFlag adds --server to a vault command.
func serverFlag(c *cobra.Command) *string {
	return c.Flags().String("server", defaultServer(), "server URL (or $PRFECT_SERVER)")
}

func versionCommand() *cobra.Command {
	return &cobra.Command{
		Use:     "version",
		Short:   "Print the version and check for a newer one",
		GroupID: "maint",
		Args:    cobra.NoArgs,
		Run:     func(*cobra.Command, []string) { versionCmd() },
	}
}

func selftestCommand() *cobra.Command {
	return &cobra.Command{
		Use:    "selftest",
		Short:  "Check sealing, opening and the store",
		Hidden: true,
		Args:   cobra.NoArgs,
		Run:    func(*cobra.Command, []string) { selftest() },
	}
}

// normalizeFlags accepts Go-style single-dash long flags (-server URL,
// -browser=false), which older docs, scripts and the container entrypoint
// use, by rewriting them to --server. Single letters (-h) are left alone, and
// so is everything after "--".
func normalizeFlags(args []string) []string {
	if len(args) > 0 && (args[0] == "run" || args[0] == "connect") {
		return args // new, so no legacy flags; and the command it runs has flags of its own
	}
	out := make([]string, 0, len(args))
	for i, a := range args {
		if a == "--" {
			return append(out, args[i:]...)
		}
		if len(a) > 2 && a[0] == '-' && a[1] != '-' && isLower(a[1]) {
			if name, _, _ := strings.Cut(a[1:], "="); len(name) > 1 {
				a = "-" + a
			}
		}
		out = append(out, a)
	}
	return out
}

func isLower(b byte) bool { return b >= 'a' && b <= 'z' }

// needArgs requires at least one positional argument, with a plain message.
func needArgs(what string) cobra.PositionalArgs {
	return func(c *cobra.Command, args []string) error {
		if len(args) == 0 {
			return fmt.Errorf("give at least one %s, e.g. `%s`", what, strings.SplitN(c.Example, "\n", 2)[0])
		}
		return nil
	}
}
