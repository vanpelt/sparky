package main

// What Claude Code says about itself: its permission mode now, and the
// command it's about to run, from a PreToolUse hook (prfect rex hook
// claude --install adds it, for Bash).
//
// Its flags and settings say how it started; you can change the mode as it
// runs (shift-tab, /permissions), and only it knows. The hook runs before
// each command, so when that command asks for a credential, prfectd knows
// the mode it ran under, and what it was.
//
// Like anything on prfectd's socket, a process of yours could send one of
// its own: it's a clue, never proof.

import (
	"context"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"os"
	"regexp"
	"strings"
	"sync"
	"time"
)

type agentReport struct {
	PID     int       `json:"pid"`
	Start   int64     `json:"start"` // the agent's start, unix seconds: a pid can be reused
	Mode    string    `json:"mode"`  // permission_mode, as Claude Code names it
	Command string    `json:"command,omitempty"`
	Session string    `json:"session,omitempty"` // Claude Code's session id
	At      time.Time `json:"at"`
}

var agentReports = struct {
	sync.Mutex
	m map[int]agentReport
}{m: map[int]agentReport{}}

// agentReportTTL: a mode reported longer ago than this is too old to trust.
const agentReportTTL = 6 * time.Hour

func reportAgent(r agentReport) {
	agentReports.Lock()
	defer agentReports.Unlock()
	if len(agentReports.m) > 1000 {
		agentReports.m = map[int]agentReport{}
	}
	agentReports.m[r.PID] = r
}

// reportFor is the agent's last report, if it's recent and from it.
func reportFor(p *procInfo) (agentReport, bool) {
	agentReports.Lock()
	r, ok := agentReports.m[p.PID]
	agentReports.Unlock()
	if !ok || time.Since(r.At) > agentReportTTL || !p.Start.IsZero() && r.Start != p.Start.Unix() {
		return agentReport{}, false
	}
	return r, true
}

var secretish = regexp.MustCompile(`(?i)(sk-[a-z-]*|gh[pousr]_|github_pat_|xox[bp]-|AKIA|ASIA|glpat-|npm_)?[A-Za-z0-9_\-+/]{24,}={0,2}`)

// redactCommand keeps a command readable without the long, random-looking
// strings that may be keys.
func redactCommand(s string) string {
	s = strings.Join(strings.Fields(s), " ")
	s = secretish.ReplaceAllStringFunc(s, func(m string) string {
		if strings.ContainsAny(m, "/.") && !strings.ContainsAny(m, "+=") && strings.Count(m, "/") > 1 {
			return m // a path
		}
		return m[:4] + "…"
	})
	if len(s) > 160 {
		s = s[:160] + "…"
	}
	return s
}

// claudeReport is the hook: it reads Claude Code's PreToolUse input and
// tells prfectd, if it's running. It never blocks Claude Code, and prints
// nothing.
func claudeReport() {
	var in struct {
		SessionID string `json:"session_id"`
		Mode      string `json:"permission_mode"`
		Tool      string `json:"tool_name"`
		Input     struct {
			Command string `json:"command"`
		} `json:"tool_input"`
	}
	if isTerminal(os.Stdin) || json.NewDecoder(io.LimitReader(os.Stdin, 1<<20)).Decode(&in) != nil || in.Mode == "" {
		return
	}
	c, err := readChain(os.Getppid())
	if err != nil {
		return
	}
	a := agentOf(c)
	if a == nil || a.Name != "Claude Code" {
		return
	}
	var start int64
	for _, p := range c {
		if p.PID == a.PID {
			start = p.Start.Unix()
		}
	}
	r := agentReport{PID: a.PID, Start: start, Mode: in.Mode, Session: in.SessionID}
	if in.Tool == "Bash" {
		r.Command = redactCommand(in.Input.Command)
	}
	body, _ := json.Marshal(r)
	ctx, cancel := context.WithTimeout(context.Background(), 500*time.Millisecond)
	defer cancel()
	req, _ := http.NewRequestWithContext(ctx, "POST", "http://prfectd/v1/agent", strings.NewReader(string(body)))
	cl := &http.Client{Transport: &http.Transport{DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
		return (&net.Dialer{}).DialContext(ctx, "unix", daemonSock())
	}}}
	if resp, err := cl.Do(req); err == nil {
		resp.Body.Close()
	}
}

// agentRoute takes the reports on prfectd's socket.
func agentRoute(mux *http.ServeMux) {
	mux.HandleFunc("POST /v1/agent", func(w http.ResponseWriter, r *http.Request) {
		var rep agentReport
		if err := json.NewDecoder(io.LimitReader(r.Body, 1<<16)).Decode(&rep); err != nil || rep.PID <= 1 || rep.Mode == "" {
			http.Error(w, "a report: pid, start, mode", http.StatusBadRequest)
			return
		}
		rep.At = time.Now()
		rep.Command = redactCommand(rep.Command)
		reportAgent(rep)
		w.WriteHeader(http.StatusNoContent)
	})
}
