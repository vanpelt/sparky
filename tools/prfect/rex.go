package main

// Rex (https://www.superlogical.com/rex) is a terminal multiplexer whose
// sessions outlive the app, and that agents drive with the `rex` CLI. The
// session broker (broker.go) uses three things it offers:
//
//   - Sessions and panes ("blocks") with stable IDs. $REX_BLOCK names the pane
//     a program runs in, so a request through the broker's proxy can say which
//     pane, and which agent, asked.
//   - Program status (OSC 7501): a program reports working, blocked or done,
//     and Rex shows it on the tab, animates a blocked one, and notifies you
//     when it's in the background. The broker writes a "blocked: auth" record
//     into the pane of whoever is waiting for a credential, beside the agent's
//     own status, so the pane that's stuck says why.
//   - `rex open`: opens a URL on the computer running the Rex app, which is
//     where you are, even when the session runs on another host.
//
// Everything here degrades to nothing outside Rex.

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"github.com/charmbracelet/x/ansi"
	"os"
	"os/exec"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"
)

// rexInfo is what the tab shows about who's asking (pair.go: pairMsg.Rex).
type rexInfo struct {
	Session   string `json:"session,omitempty"`   // the session's label
	SessionID string `json:"sessionId,omitempty"` //
	Pane      string `json:"pane,omitempty"`      // the pane's label
	App       string `json:"app,omitempty"`       // the program in it, as it reports itself: claude-code, codex…
	Doing     string `json:"doing,omitempty"`     // what that program last said it was doing (its status message)
	Host      string `json:"host,omitempty"`      // the Rex server's tailnet name, if it has one
	// Approver is the pane's Touch ID key (approve.go), base64url: the tab
	// accepts approvals signed by it if you allowed that for this device.
	Approver       string `json:"approver,omitempty"`
	ApproverDevice string `json:"approverDevice,omitempty"` // the enrolled device it's on (approver.go)
	ApproverLabel  string `json:"approverLabel,omitempty"`  // that machine's name
	ApproverCert   string `json:"approverCert,omitempty"`   // its device key's signature over the approver key
	// Sandbox says a remote sandbox is asking, through a sandbox broker
	// (sandbox_broker.go), and MaxLease the longest it may be lent
	// something, in seconds.
	Sandbox  bool  `json:"sandbox,omitempty"`
	MaxLease int64 `json:"maxLease,omitempty"`
}

func (r *rexInfo) setApprover(id approverIdentity) {
	r.Approver, r.ApproverDevice, r.ApproverLabel, r.ApproverCert = id.Pub, id.Device, id.Label, id.Cert
}

// rexCLI runs `rex` with a short timeout. Tests replace it.
var rexCLI = func(args ...string) ([]byte, error) {
	if _, err := exec.LookPath("rex"); err != nil {
		return nil, err
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	return exec.CommandContext(ctx, "rex", args...).Output()
}

func inRex() bool { return os.Getenv("REX_BLOCK") != "" }

// rexOpen opens url in the browser of the computer showing this pane.
func rexOpen(url string) error {
	if !inRex() {
		return errors.New("not in Rex")
	}
	_, err := rexCLI("open", url)
	return err
}

type rexWhoami struct {
	SessionID string `json:"session_id"`
	BlockID   string `json:"block_id"`
	Tailscale struct {
		State   string `json:"state"`
		DNSName string `json:"dns_name"`
	} `json:"tailscale"`
}

// rexWho says which session and pane this is.
func rexWho() (*rexWhoami, error) {
	if !inRex() {
		return nil, errors.New("not in a Rex pane ($REX_BLOCK isn't set)")
	}
	out, err := rexCLI("whoami", "--json")
	if err != nil {
		return nil, fmt.Errorf("rex whoami: %v", err)
	}
	var w rexWhoami
	if err := json.Unmarshal(out, &w); err != nil || w.SessionID == "" {
		return nil, fmt.Errorf("rex whoami: unexpected answer")
	}
	return &w, nil
}

// rexSessionLabel looks up a session's label ("" if it has none).
func rexSessionLabel(id string) string {
	out, err := rexCLI("ls", "--json")
	if err != nil {
		return ""
	}
	var ls struct {
		Sessions []struct {
			ID    string `json:"session_id"`
			Label string `json:"label"`
		} `json:"sessions"`
	}
	json.Unmarshal(out, &ls)
	for _, s := range ls.Sessions {
		if s.ID == id {
			return s.Label
		}
	}
	return ""
}

// blockFromUser turns the proxy user name a pane's env carries
// ("rex-<uuid>") back into its block ID.
func blockFromUser(user string) string {
	if id, ok := strings.CutPrefix(user, "rex-"); ok && id != "" {
		return "block:" + id
	}
	return ""
}

func userForBlock(block string) string {
	if id, ok := strings.CutPrefix(block, "block:"); ok {
		return "rex-" + id
	}
	return "prfect"
}

// paneInfo is what Rex knows about a pane: its label, the program in front
// and what it says it's doing, and the terminal device to write status to.
type paneInfo struct {
	Block, Label, App, Doing, TTY string
	Cwd                           string // the foreground program's folder (which repository, for a GitHub App)
}

var paneCache sync.Map // block -> *paneInfo (the label and tty don't change; the status is refreshed)

func rexPane(block string) *paneInfo {
	if block == "" {
		return nil
	}
	p := &paneInfo{Block: block}
	if v, ok := paneCache.Load(block); ok {
		c := *v.(*paneInfo)
		p = &c
	} else {
		if out, err := rexCLI("block", "ls", "-s", block, "--json"); err == nil {
			var ls struct {
				Blocks []struct {
					ID    string `json:"block_id"`
					Label string `json:"label"`
				} `json:"blocks"`
			}
			json.Unmarshal(out, &ls)
			for _, b := range ls.Blocks {
				if b.ID == block {
					p.Label = b.Label
				}
			}
		}
		paneCache.Store(block, p)
	}
	// The program in front, and its folder: these change.
	arg := fmt.Sprintf(`{"block_id":%q,"args":{}}`, block)
	if out, err := rexCLI("api", "call", "-s", block, "com.superlogical.terminal.process", arg); err == nil {
		var proc struct {
			Foreground struct {
				PID  int    `json:"pid"`
				Name string `json:"name"`
				Cwd  string `json:"cwd"`
			} `json:"foreground"`
		}
		json.Unmarshal(out, &proc)
		p.App, p.Cwd = proc.Foreground.Name, proc.Foreground.Cwd
		if proc.Foreground.PID > 0 && p.TTY == "" {
			p.TTY = ttyOf(proc.Foreground.PID)
			c := *p
			paneCache.Store(block, &c)
		}
	}
	// What the program says it's doing: its own status record (the root one).
	arg = fmt.Sprintf(`{"block_id":%q,"args":{}}`, block)
	if out, err := rexCLI("api", "call", "-s", block, "com.superlogical.terminal.program_status", arg); err == nil {
		var st struct {
			Records []struct {
				ID, App, Msg, State string
			} `json:"records"`
		}
		json.Unmarshal(out, &st)
		for _, r := range st.Records {
			if r.ID == "" && r.App != "" {
				p.App, p.Doing = r.App, r.Msg
			}
		}
	}
	return p
}

// ttyOf finds the terminal a process writes to, e.g. /dev/ttys003.
func ttyOf(pid int) string {
	out, err := exec.Command("ps", "-o", "tty=", "-p", strconv.Itoa(pid)).Output()
	t := strings.TrimSpace(string(out))
	if err != nil || t == "" || t == "?" || t == "??" {
		return ""
	}
	if !strings.HasPrefix(t, "tty") && !strings.HasPrefix(t, "pts") {
		t = "tty" + t
	}
	return "/dev/" + t
}

// ---- program status (OSC 7501) ----

// statusSeq builds a Program Status Protocol report (OSC 7501, revision
// 0.4: https://www.superlogical.com/rex/docs/build/program-status). state:
// idle, working, done, blocked, error or clear; kind (blocked only):
// permission, question or auth. id names the record: "" for the root, or
// a child such as "prfect", which sits beside the root record of the
// program that owns the terminal without replacing it. Charm's encoder
// keeps it to the spec: it validates ids, kinds and states, strips control
// characters, and cuts title and msg to the protocol's limits.
func statusSeq(id, state, kind, title, msg string) string {
	return ansi.SetProgramStatus(ansi.ProgramStatus{
		State: ansi.ProgramState(state), ID: id, App: "prfect",
		Kind: ansi.ProgramStatusKind(kind), Title: title, Message: msg,
	})
}

// statusRecord is a request's record id: prfect/<key>, in the protocol's
// id alphabet ([A-Za-z0-9_.+-], 32 to a segment).
func statusRecord(key string) string {
	seg := strings.Map(func(r rune) rune {
		if r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' || r == '_' || r == '.' || r == '+' || r == '-' {
			return r
		}
		return '.'
	}, key)
	if len(seg) > 32 {
		seg = seg[len(seg)-32:]
	}
	if seg == "" {
		return "prfect"
	}
	return "prfect/" + seg
}

// flagPane writes a "prfect" status record into another pane, beside the
// status of the program running there. Writing to a terminal device prints
// to its screen, which is where Rex reads status from.
//
// Each request gets its own record, prfect/<request>, a child of the pane's
// root, so a pane waiting on two credentials shows both, and the program's
// own status (claude-code: "working") stays its own. Rex drops a blocked
// record on its own if the program exits or the shell prompts again.
func flagPane(p *paneInfo, record, state, kind, title, msg string) {
	if p == nil || p.TTY == "" {
		return
	}
	f, err := os.OpenFile(p.TTY, os.O_WRONLY|syscall.O_NOCTTY, 0)
	if err != nil {
		return
	}
	defer f.Close()
	// One write, so the report can't interleave with the program's output.
	f.WriteString(statusSeq(statusRecord(record), state, kind, title, msg))
}
