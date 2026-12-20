package main

import (
	"encoding/json"
	"fmt"
	"log"
	"maps"
	"os"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/spf13/cobra"
)

// classifyCommand shows what the classifiers make of a process: the one
// that started this command by default (your shell, or an agent's).
func classifyCommand() *cobra.Command {
	var asJSON, showMemory bool
	var repo, source, forget string
	c := &cobra.Command{
		Use:     "classify [pid]",
		GroupID: "vault",
		Short:   "Show what prfect's classifier makes of a process (default: the one that ran this)",
		Long: "Show who prfect thinks is asking when a process asks for a credential: the program, the agent it runs\n" +
			"under and in what mode, and whether prfect would ask you first. Nothing is lent or remembered.",
		Args: cobra.MaximumNArgs(1),
		Run: func(_ *cobra.Command, args []string) {
			if showMemory || forget != "" {
				classifyMemory(forget, asJSON)
				return
			}
			pid := os.Getppid()
			if len(args) == 1 {
				n, err := strconv.Atoi(args[0])
				if err != nil {
					log.Fatalf("classify: %q isn't a process id", args[0])
				}
				pid = n
			}
			chain, err := readChain(pid)
			if err != nil {
				log.Fatalf("classify: %v", err)
			}
			s := &subject{Kind: "request", Chain: chain, Repo: repo, Source: source, mem: loadMemory(memoryPath()), now: time.Now()}
			if s.Source == "" {
				s.Source = sourceRepo(chain, agentOf(chain), nil)
			}
			if repo != "" {
				s.Cred = &known{catalogEntry: catalogEntry{ID: -1, Name: "GitHub", Hosts: []string{"api.github.com"}}}
			}
			v := classify(s, requestClassifiers)
			if asJSON {
				json.NewEncoder(os.Stdout).Encode(map[string]any{"verdict": v, "chain": chain, "source": s.Source})
				return
			}
			fmt.Fprintln(stdout, boldStyle.Render(v.Summary))
			for _, p := range chain {
				fmt.Fprintf(stdout, "  %s %s\n", dimStyle.Render(fmt.Sprintf("%6d", p.PID)), describeProc(p))
			}
			if s.Source != "" {
				fmt.Fprintf(stdout, "  %s %s\n", dimStyle.Render("source"), s.Source)
			}
			for _, sg := range v.Signals {
				mark := dimStyle.Render("·")
				switch sg.Level {
				case lvCaution:
					mark = warnStyle.Render("!")
				case lvAsk:
					mark = errStyle.Render("✗")
				}
				fmt.Fprintf(stdout, "%s %s\n", mark, sg.Text)
			}
			if v.Ask {
				fmt.Fprintln(stdout, warnStyle.Render("prfect would ask you first: ")+v.Why)
			} else {
				fmt.Fprintln(stdout, okStyle.Render("prfect would lend without asking"))
			}
		},
	}
	c.Flags().BoolVar(&asJSON, "json", false, "print JSON")
	c.Flags().StringVar(&repo, "repo", "", "classify a GitHub request for this repository (owner/name)")
	c.Flags().StringVar(&source, "source", "", "the repository the session started in (default: the agent's folder)")
	c.Flags().BoolVar(&showMemory, "memory", false, "show what prfectd remembers: repositories you allowed, credentials that need you, recent sessions")
	c.Flags().StringVar(&forget, "forget", "", `forget repositories you allowed: "owner/source owner/other", or "owner/source" for all from there`)
	return c
}

func describeProc(p *procInfo) string {
	s := displayName(p)
	if p.Signer != nil && p.Signer.Kind != "" {
		s += dimStyle.Render(" · " + p.Signer.String())
	}
	if pm := packaged(p.Exe); pm != "" && !p.Signer.trusted() {
		s += dimStyle.Render(" · " + pm)
	}
	if k := isAgent(p); k != nil {
		s += " " + okStyle.Render("["+k.name+"]")
	}
	return s
}

func classifyMemory(forget string, asJSON bool) {
	if forget != "" {
		src, other, _ := strings.Cut(strings.TrimSpace(forget), " ")
		if _, err := daemonCall("POST", "/v1/memory/forget", map[string]string{"source": src, "other": strings.TrimSpace(other)}); err != nil {
			log.Fatal(err)
		}
		okf("forgot it: sessions from %s ask before reaching %s", src, cmpStr(strings.TrimSpace(other), "another repository"))
		return
	}
	out, err := daemonCall("GET", "/v1/memory", nil)
	if err != nil {
		log.Fatal(err)
	}
	if asJSON {
		os.Stdout.Write(out)
		return
	}
	var v memoryView
	json.Unmarshal(out, &v)
	fmt.Fprintln(stdout, boldStyle.Render("Repositories you allowed"))
	if len(v.Links) == 0 {
		fmt.Fprintln(stdout, dimStyle.Render("  none yet: the first time a session reaches past the repository it started in, prfect asks"))
	}
	for _, src := range slices.Sorted(maps.Keys(v.Links)) {
		for _, other := range slices.Sorted(maps.Keys(v.Links[src])) {
			fmt.Fprintf(stdout, "  %s → %s %s\n", src, other, dimStyle.Render(v.Links[src][other].Format("Jan 2")))
		}
	}
	if len(v.Health) > 0 {
		fmt.Fprintln(stdout, boldStyle.Render("Credentials that need you"))
		for _, h := range v.Health {
			fix := ""
			if h.Fix == "relogin" {
				fix = dimStyle.Render(fmt.Sprintf(" (prfect relogin '#%d')", h.ID))
			}
			fmt.Fprintf(stdout, "  %s: %s%s\n", h.Name, h.Hint, fix)
		}
	}
	if len(v.Sessions) > 0 {
		fmt.Fprintln(stdout, boldStyle.Render("Recent sessions"))
		for _, s := range v.Sessions {
			fmt.Fprintf(stdout, "  %s %s %s\n", s.Started.Format("Jan 2 15:04"), cmpStr(s.Source, "(no repository)"), dimStyle.Render(fmt.Sprintf("%d credential%s", len(s.Creds), pluralS(len(s.Creds)))))
		}
	}
}
