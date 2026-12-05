package main

// The pane's guide: what's set up, what isn't, and the exact command for
// the next step, worked out from what the broker and Rex can see. It shows
// while something's left to do, and g toggles it.

import (
	"cmp"
	"encoding/json"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"time"
	"unicode"
)

type guideItem struct {
	done bool
	wait bool   // in progress: neither done nor yours to do
	opt  bool   // a suggestion: it doesn't keep the guide open
	text string // what's true now
	do   string // the command or step that would finish it
	note string // where to run it, or why
	tag  string // a few words for the one-line summary of what's done
}

// rexClient is a Rex app attached to this session, as `rex client ls` says.
type rexClient struct {
	Label string
	Local bool // the Rex app on this machine
}

// guideFacts is what the guide reads from outside the broker, refreshed
// now and then (it runs rex and reads files).
type guideFacts struct {
	at        time.Time
	clients   []rexClient
	claude    bool // the Claude Code hook (prfect rex hook claude --install)
	starts    bool // ...and it opens the prfect pane by itself (--start)
	shell     bool // a shell hook in ~/.zshrc or ~/.bashrc
	skill     bool // the agent skill in ~/.claude/skills/prfect
	shellName string
}

func readGuideFacts(session string) guideFacts {
	f := guideFacts{at: time.Now(), claude: claudeHookInstalled(), starts: claudeHookStarts(), shellName: filepath.Base(os.Getenv("SHELL"))}
	home, _ := os.UserHomeDir()
	for _, rc := range []string{".zshrc", ".bashrc", ".bash_profile", ".zprofile"} {
		if b, err := os.ReadFile(filepath.Join(home, rc)); err == nil && strings.Contains(string(b), "prfect rex hook") {
			f.shell = true
		}
	}
	_, err := os.Stat(filepath.Join(home, ".claude", "skills", "prfect", "SKILL.md"))
	f.skill = err == nil
	f.clients = attachedClients(session)
	return f
}

// attachedClients lists the Rex apps attached to the session, and which is
// this machine's own (its label is the computer's name).
func attachedClients(session string) []rexClient {
	if session == "" {
		return nil
	}
	out, err := rexCLI("client", "ls", "--json")
	if err != nil {
		return nil
	}
	var r struct {
		Clients []struct {
			Info *struct {
				Kind  string `json:"kind"`
				Label string `json:"label"`
				Name  string `json:"name"`
			} `json:"info"`
			State    string   `json:"connection_state"`
			Sessions []string `json:"session_ids"`
		} `json:"clients"`
	}
	if json.Unmarshal(out, &r) != nil {
		return nil
	}
	host, _ := os.Hostname()
	me := squash(strings.TrimSuffix(host, ".local"))
	var cs []rexClient
	for _, c := range r.Clients {
		if c.Info == nil || c.Info.Kind != "app" || c.State != "connected" || !slices.Contains(c.Sessions, session) {
			continue
		}
		label := cmp.Or(c.Info.Label, c.Info.Name)
		cs = append(cs, rexClient{Label: label, Local: squash(label) == me})
	}
	return cs
}

func squash(s string) string {
	return strings.Map(func(r rune) rune {
		if unicode.IsLetter(r) || unicode.IsDigit(r) {
			return unicode.ToLower(r)
		}
		return -1
	}, s)
}

// guide works out the checklist from the broker's state and the facts.
func (b *broker) guide(f guideFacts) []guideItem {
	b.mu.Lock()
	approver, label := b.session.Approver, b.session.ApproverLabel
	host := b.session.Host
	asking := false
	for _, e := range b.events {
		if strings.HasPrefix(e.text, "asking your tab whether Touch ID") {
			asking = true
		}
	}
	lent := len(b.leases)
	strict := b.strict
	var refusedForeign bool
	for _, e := range b.events {
		if strings.HasPrefix(e.text, "refused a request") {
			refusedForeign = true
		}
	}
	b.mu.Unlock()

	var items []guideItem
	n := len(b.catalog())
	items = append(items, guideItem{done: true, tag: strconv.Itoa(n) + " shared", text: "your tab shared " + strconv.Itoa(n) + " credential" + pluralS(n) + " (names and hosts only)"})

	// Touch ID: where your finger is.
	var remote []string
	for _, c := range f.clients {
		if !c.Local {
			remote = append(remote, c.Label)
		}
	}
	switch {
	case approver != "":
		items = append(items, guideItem{done: true, tag: "Touch ID on " + label, text: "Touch ID on " + label + " approves from this pane"})
	case asking:
		items = append(items, guideItem{wait: true, text: "your tab is asking whether Touch ID on that Mac may approve", note: "answer it in your prfect tab"})
	default:
		it := guideItem{text: "no Touch ID here: approve in your prfect tab, or bring Touch ID over",
			do: "prfect rex approve --host " + cmp.Or(host, "<this Rex host>") + b.serverFlag()}
		if len(remote) > 0 {
			it.note = "on " + strings.Join(remote, " or ") + ", where you're attached from (it needs prfect login there first)"
		} else {
			it.note = "on the Mac you're at (it needs prfect login there first)"
		}
		items = append(items, it)
	}

	// Agents finding the broker.
	if !f.claude {
		items = append(items, guideItem{text: "Claude Code doesn't pick this up by itself", do: "prfect rex hook claude --install", note: "then restart Claude (claude --continue)"})
	} else {
		items = append(items, guideItem{done: true, tag: "Claude hook", text: "Claude Code's commands use this broker (Claude hook)"})
		if b.daemon {
			// prfectd serves every session: there's no pane to open.
		} else if f.starts {
			items = append(items, guideItem{done: true, tag: "opens by itself", text: "new Claude sessions open this pane by themselves"})
		} else {
			items = append(items, guideItem{opt: true, text: "optional: open this pane by itself in new Claude sessions (in a background window)",
				do: "prfect rex hook claude --install --start" + b.serverFlagLocal()})
		}
	}
	if !f.shell {
		sh := cmp.Or(f.shellName, "zsh")
		if sh != "bash" {
			sh = "zsh"
		}
		rc := "~/." + sh + "rc"
		items = append(items, guideItem{text: "shells need eval \"$(prfect rex env)\" by hand",
			do: "echo 'eval \"$(prfect rex hook " + sh + ")\"' >> " + rc, note: "panes then pick it up at their next prompt"})
	} else {
		items = append(items, guideItem{done: true, tag: "shell hook", text: "shells pick this up at their next prompt (shell hook)"})
	}
	if !f.skill {
		items = append(items, guideItem{text: "agents learn the rules from refusals", do: "prfect rex skill --install ~/.claude/skills", note: "teaches them prfect want, and not to retry"})
	} else {
		items = append(items, guideItem{done: true, tag: "skill", text: "agents know the rules (prfect skill)"})
	}
	if strict {
		t := "strict: tokens prfect didn't lend are refused"
		if refusedForeign {
			t += " (one was, just now)"
		}
		items = append(items, guideItem{done: true, tag: "strict", text: t})
	}
	if lent == 0 {
		items = append(items, guideItem{text: "nothing asked yet", do: "gh api user --jq .login", note: "in a pane with the hook, or ask your agent: you'll be asked here"})
	}
	return items
}

// guideOpen says whether the guide has something left for you to do.
func guideOpen(items []guideItem) bool {
	for _, it := range items {
		if !it.done && !it.wait && !it.opt {
			return true
		}
	}
	return false
}

// serverFlagLocal is --server for a command run on this machine, if the
// vault isn't the default one.
func (b *broker) serverFlagLocal() string {
	t, ok := b.ask.(tabAsker)
	if !ok || t.srv == "" || t.srv == strings.TrimRight(defaultServer(), "/") {
		return ""
	}
	return " --server " + t.srv
}

// serverFlag is --server for a command run on another machine, if this
// broker's vault isn't the default: localhost there means this machine.
func (b *broker) serverFlag() string {
	t, ok := b.ask.(tabAsker)
	if !ok || t.srv == "" || t.srv == strings.TrimRight(defaultServer(), "/") {
		return ""
	}
	u, err := url.Parse(t.srv)
	if err != nil {
		return ""
	}
	if h := u.Hostname(); h == "localhost" || h == "127.0.0.1" || h == "::1" {
		me, _ := os.Hostname()
		me = strings.ToLower(strings.TrimSuffix(me, ".local"))
		if p := u.Port(); p != "" {
			me += ":" + p
		}
		u.Host = me
	}
	return " --server " + u.String()
}
