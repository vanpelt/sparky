package main

// The prfect pane as a client of prfectd (daemon.go): the same TUI as a
// session broker's own pane (tui.go), drawn from /v1/events and answering
// through /v1/answer. It holds nothing: closing it ends no lease.
//
// The TUI reads a *broker. Here that's a mirror, rebuilt from each
// snapshot, and its keys act through daemonActions instead.

import (
	"bufio"
	"encoding/json"
	"fmt"
	"log"
	"net/url"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	tea "charm.land/bubbletea/v2"
	"github.com/spf13/cobra"
)

// mirrorBroker rebuilds a session's state from prfectd's snapshot, for the
// TUI to draw. It's never asked to lend anything.
func mirrorBroker(st daemonSnapshot, key string) *broker {
	b := newSessionBroker(rexInfo{SessionID: key, Session: strings.TrimPrefix(key, "session:")}, nil, nil, "")
	b.daemon, b.strict = true, st.Strict
	ks, _ := validCatalog(st.Catalog)
	b.setCatalog(ks)
	byID := map[int64]*known{}
	for _, k := range ks {
		byID[k.ID] = k
	}
	knownOf := func(id int64, name, kind string, hosts []string) *known {
		if k := byID[id]; k != nil {
			return k
		}
		return &known{catalogEntry: catalogEntry{ID: id, Name: name, Kind: kind, Hosts: hosts}}
	}
	var ss *sessionSnap
	for i := range st.Sessions {
		if st.Sessions[i].Key == key {
			ss = &st.Sessions[i]
		}
	}
	if ss == nil {
		return b
	}
	if ss.Label != "" {
		b.session.Session = ss.Label
	}
	if ss.Approver != "" {
		b.session.Approver, b.session.ApproverLabel = "prfectd", ss.Approver
	}
	for _, w := range ss.Waiting {
		req := grantRequest{Pane: w.Pane, Command: w.Command, Why: w.Why, TTL: time.Duration(w.AskedFor) * time.Second, Repo: w.Repo, Perms: w.Perms, Verdict: w.Verdict}
		b.pending[w.Key] = &pendingGrant{k: knownOf(w.ID, w.Name, w.Kind, w.Hosts), req: req, since: w.Since, touch: w.Touch, from: map[string]bool{}}
	}
	for _, l := range ss.Leases {
		ls := &lease{key: l.Key, known: knownOf(l.ID, l.Name, l.Kind, l.Hosts), grantedAt: l.Granted, for_: l.For,
			panes: map[string]int{"": l.Requests}, repo: l.Repo, unpinned: l.Unpinned, perms: l.Perms}
		if l.Until != nil {
			ls.until = *l.Until
		}
		if l.TokenExp != nil {
			ls.tokenExp = *l.TokenExp
		}
		b.leases[l.Key] = ls
	}
	for _, e := range ss.Events {
		b.events = append(b.events, brokerEvent{e.At, e.OK, e.Text})
	}
	return b
}

// daemonActions are the pane's keys, sent to prfectd.
type daemonActions struct {
	session string
	say     func(string)
}

func (a daemonActions) answer(_ *pendingGrant, key string, ttl time.Duration) {
	secs := int64(ttl / time.Second)
	if ttl < 0 {
		secs = -1
	}
	// Touch ID happens in prfectd (it holds the approver); this returns
	// once it's asked, and the next snapshot says how it went.
	go func() {
		if _, err := daemonCall("POST", "/v1/answer", map[string]any{"session": a.session, "key": key, "ttl": secs}); err != nil {
			a.say(err.Error())
		}
	}()
}

func (a daemonActions) revoke(l *lease, _ string) {
	if _, err := daemonCall("POST", "/v1/revoke", map[string]any{"session": a.session, "key": l.key}); err != nil {
		a.say(err.Error())
	}
}

func (a daemonActions) revokeAll() int {
	out, err := daemonCall("POST", "/v1/revoke", map[string]any{"session": a.session, "query": ""})
	if err != nil {
		a.say(err.Error())
		return 0
	}
	var n int
	fmt.Sscan(string(out), &n)
	return n
}

func (a daemonActions) keeps() bool { return true }

type tuiMirror struct{ b *broker }
type tuiSay string

// followDaemon sends each snapshot of the session to out, reconnecting
// when prfectd restarts, until stop closes.
func followDaemon(session string, out func(daemonSnapshot), lost func(error), stop <-chan struct{}) {
	for {
		// Start the session if it hasn't been (env registers it).
		daemonCall("GET", "/v1/env?session="+url.QueryEscape(session), nil)
		resp, err := brokerClient(daemonSock()).Get("http://prfectd/v1/events?session=" + url.QueryEscape(session))
		if err == nil {
			sc := bufio.NewScanner(resp.Body)
			sc.Buffer(make([]byte, 1<<20), 16<<20)
			for sc.Scan() {
				var st daemonSnapshot
				if json.Unmarshal(sc.Bytes(), &st) == nil {
					out(st)
				}
			}
			resp.Body.Close()
			err = fmt.Errorf("prfectd stopped")
		}
		lost(err)
		select {
		case <-stop:
			return
		case <-time.After(2 * time.Second):
		}
	}
}

func rexPaneCommand() *cobra.Command {
	c := &cobra.Command{
		Use:   "pane",
		Short: "Show this session's credentials from prfectd, and answer its requests",
		Long: `The prfect pane, as a client of prfectd: what's waiting, what's lent, and
the keys that answer (an approval asks for Touch ID). Closing it ends no
lease: prfectd holds them until they run out, you revoke them, or the
session ends. prfect rex up --pane opens it beside your pane.`,
		Args: cobra.NoArgs,
	}
	session := c.Flags().String("session", "", "the session (default: this Rex session, or $PRFECT_SESSION)")
	c.Run = func(*cobra.Command, []string) {
		key := *session
		if key == "" {
			key = daemonSession()
		}
		if key == "" {
			log.Fatal("which session? Run it in a Rex pane, or pass --session")
		}
		if !daemonUp() {
			log.Fatal("prfectd isn't running: prfect daemon install, or open the prfect app")
		}
		stop := make(chan struct{})
		sig := make(chan os.Signal, 1)
		signal.Notify(sig, os.Interrupt, syscall.SIGTERM, syscall.SIGHUP)
		go func() { <-sig; close(stop) }()

		if !isTerminal(os.Stdin) || !isTerminal(os.Stdout) || os.Getenv("PRFECT_PLAIN") != "" {
			// No TUI: redraw on each snapshot.
			go followDaemon(key, func(st daemonSnapshot) { mirrorBroker(st, key).draw(stdout) },
				func(err error) { fmt.Fprintln(stderr, err) }, stop)
			<-stop
			fmt.Print(statusSeq("", "clear", "", "", ""))
			return
		}
		b := newSessionBroker(rexInfo{SessionID: key, Session: strings.TrimPrefix(key, "session:")}, nil, nil, "")
		b.daemon = true
		m := &tuiModel{b: b}
		p := tea.NewProgram(m)
		m.act = daemonActions{session: key, say: func(s string) { p.Send(tuiSay(s)) }}
		go followDaemon(key, func(st daemonSnapshot) { p.Send(tuiMirror{mirrorBroker(st, key)}) },
			func(err error) { p.Send(tuiSay(err.Error() + "; reconnecting…")) }, stop)
		go func() { <-stop; p.Quit() }()
		if _, err := p.Run(); err != nil {
			fmt.Fprintln(stderr, err)
		}
		fmt.Print(statusSeq("", "clear", "", "", ""))
	}
	return c
}
