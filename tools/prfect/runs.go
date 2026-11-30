package main

// `prfect runs`: the `prfect run`s on this machine, and a way to stop them.
//
// Each run keeps a record in the user's cache folder (runs/<pid>.json, 0600
// in a 0700 folder): which credentials, their hosts, the command, its limit
// and how many requests each secret went into. Never a secret, a placeholder
// or the proxy password. The record goes when the run exits; `prfect runs`
// clears records whose process has died.

import (
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"syscall"
	"text/tabwriter"
	"time"

	"github.com/spf13/cobra"
)

type runRecord struct {
	PID     int            `json:"pid"`
	Exe     string         `json:"exe"` // to tell our process from a reused pid
	Started time.Time      `json:"started"`
	Expires time.Time      `json:"expires,omitzero"`
	Mode    string         `json:"mode"` // "command", "serve" (no command), "detached" (docker run -d)
	Command string         `json:"command,omitempty"`
	Server  string         `json:"server"`
	Creds   []runCred      `json:"creds"`
	Used    map[string]int `json:"used,omitempty"` // "name → host" -> requests
}

type runCred struct {
	ID    int64    `json:"id"`
	Name  string   `json:"name"`
	Hosts []string `json:"hosts"`
}

// runsDir can be overridden in tests.
var runsDir = func() (string, error) {
	base, err := os.UserCacheDir()
	if err != nil {
		return "", err
	}
	dir := filepath.Join(base, "prfect", "runs")
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return "", err
	}
	return dir, os.Chmod(dir, 0o700)
}

// runTracker writes this run's record and keeps its request counts current.
type runTracker struct {
	path string
	rec  runRecord
	p    *credProxy
	stop chan struct{}
	done chan struct{}
}

func trackRun(p *credProxy, rec runRecord) *runTracker {
	dir, err := runsDir()
	if err != nil {
		warnf("prfect run: can't record this run for `prfect runs`: %v", err)
		return nil
	}
	rec.PID = os.Getpid()
	rec.Exe, _ = os.Executable()
	rec.Started = time.Now().Truncate(time.Second)
	t := &runTracker{path: filepath.Join(dir, strconv.Itoa(rec.PID)+".json"), rec: rec, p: p, stop: make(chan struct{}), done: make(chan struct{})}
	t.write()
	go func() {
		defer close(t.done)
		tick := time.NewTicker(2 * time.Second)
		defer tick.Stop()
		last := -1
		for {
			select {
			case <-t.stop:
				return
			case <-tick.C:
				if n := t.p.requests(); n != last {
					last = n
					t.write()
				}
			}
		}
	}()
	return t
}

func (t *runTracker) setMode(mode string) {
	if t != nil {
		t.rec.Mode = mode
		t.write()
	}
}

func (t *runTracker) write() {
	t.rec.Used = t.p.usage()
	b, _ := json.MarshalIndent(t.rec, "", "  ")
	tmp := t.path + ".tmp"
	if os.WriteFile(tmp, b, 0o600) == nil {
		os.Rename(tmp, t.path)
	}
}

func (t *runTracker) close() {
	if t == nil {
		return
	}
	select {
	case <-t.stop:
		return // already closed
	default:
	}
	close(t.stop)
	<-t.done
	os.Remove(t.path)
}

// usage and requests read the proxy's counts under its lock.
func (p *credProxy) usage() map[string]int {
	p.mu.Lock()
	defer p.mu.Unlock()
	out := make(map[string]int, len(p.used))
	for k, v := range p.used {
		out[k] = v
	}
	return out
}

func (p *credProxy) requests() int {
	n := 0
	for _, v := range p.usage() {
		n += v
	}
	return n
}

// alive reports whether the record's process is still that prfect run: the
// pid exists and runs the same program (pids get reused).
func (r runRecord) alive() bool {
	if r.PID <= 0 {
		return false
	}
	if err := syscall.Kill(r.PID, 0); err != nil { // no such process (EPERM: someone else's)
		return false
	}
	out, err := exec.Command("ps", "-o", "comm=", "-p", strconv.Itoa(r.PID)).Output()
	if err != nil {
		return false
	}
	comm := filepath.Base(strings.TrimSpace(string(out)))
	exe := filepath.Base(r.Exe)
	if len(exe) > 15 && len(comm) == 15 { // Linux truncates comm to 15 bytes
		exe = exe[:15]
	}
	return comm != "" && comm == exe
}

// listRuns reads the records of live runs, removing those that died.
func listRuns() ([]runRecord, error) {
	dir, err := runsDir()
	if err != nil {
		return nil, err
	}
	files, _ := filepath.Glob(filepath.Join(dir, "*.json"))
	var out []runRecord
	for _, f := range files {
		var r runRecord
		b, err := os.ReadFile(f)
		if err != nil || json.Unmarshal(b, &r) != nil || !r.alive() {
			os.Remove(f)
			continue
		}
		out = append(out, r)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Started.Before(out[j].Started) })
	return out, nil
}

func (r runRecord) until() string {
	switch {
	case r.Expires.IsZero():
		return "command exits"
	case r.Mode == "detached":
		return r.Expires.Local().Format("15:04") + " (detached)"
	default:
		return r.Expires.Local().Format("15:04")
	}
}

func (r runRecord) credNames() string {
	names := make([]string, len(r.Creds))
	for i, c := range r.Creds {
		names[i] = fmt.Sprintf("%s #%d", c.Name, c.ID)
	}
	return strings.Join(names, ", ")
}

func runsCommand() *cobra.Command {
	c := &cobra.Command{
		Use:   "runs",
		Short: "List the prfect runs on this machine",
		Long: `List the ` + "`prfect run`" + `s on this machine: which credentials, the command,
how long they last and how many requests each secret went into.

Stop one with ` + "`prfect runs stop <pid>`" + `, which also stops the command it wraps.`,
		Example: `prfect runs
prfect runs stop 41233
prfect runs stop --all`,
		GroupID: "vault",
		Args:    cobra.NoArgs,
	}
	asJSON := c.Flags().Bool("json", false, "print the records as JSON")
	c.Run = func(_ *cobra.Command, _ []string) {
		runs, err := listRuns()
		if err != nil {
			log.Fatal(err)
		}
		if *asJSON {
			if runs == nil {
				runs = []runRecord{}
			}
			b, _ := json.MarshalIndent(runs, "", "  ")
			fmt.Println(string(b))
			return
		}
		if len(runs) == 0 {
			notef("No prfect runs on this machine.")
			return
		}
		w := tabwriter.NewWriter(stdout, 0, 0, 2, ' ', 0)
		// No styling inside the table: tabwriter would count the color codes as width.
		fmt.Fprintln(w, "PID\tCREDENTIALS\tUNTIL\tREQUESTS\tCOMMAND")
		for _, r := range runs {
			n := 0
			for _, v := range r.Used {
				n += v
			}
			cmd := r.Command
			if r.Mode == "serve" {
				cmd = "(no command: serving exports)"
			}
			fmt.Fprintf(w, "%d\t%s\t%s\t%d\t%s\n", r.PID, r.credNames(), r.until(), n, cmd)
		}
		w.Flush()
	}
	c.AddCommand(runsStopCommand())
	return c
}

func runsStopCommand() *cobra.Command {
	c := &cobra.Command{
		Use:   "stop <pid>... | --all",
		Short: "Stop prfect runs, and the commands they wrap",
		Example: `prfect runs stop 41233
prfect runs stop --all`,
	}
	all := c.Flags().Bool("all", false, "stop every run on this machine")
	c.Run = func(_ *cobra.Command, args []string) {
		if !*all && len(args) == 0 {
			log.Fatal("give a pid from `prfect runs`, or --all")
		}
		runs, err := listRuns()
		if err != nil {
			log.Fatal(err)
		}
		want := map[int]bool{}
		for _, a := range args {
			pid, err := strconv.Atoi(a)
			if err != nil {
				log.Fatalf("%q isn't a pid (see `prfect runs`)", a)
			}
			want[pid] = true
		}
		failed := 0
		for _, r := range runs {
			if !*all && !want[r.PID] {
				continue
			}
			delete(want, r.PID)
			if err := stopRun(r); err != nil {
				warnf("%d: %v", r.PID, err)
				failed++
				continue
			}
			okf("stopped %d %s", r.PID, dimStyle.Render("("+r.credNames()+")"))
		}
		for pid := range want {
			warnf("%d isn't a prfect run on this machine (see `prfect runs`)", pid)
			failed++
		}
		if failed > 0 {
			os.Exit(1)
		}
	}
	return c
}

// stopRun asks a run to stop (it forwards SIGTERM to its command) and waits
// for its record to go.
func stopRun(r runRecord) error {
	if err := syscall.Kill(r.PID, syscall.SIGTERM); err != nil {
		return err
	}
	for i := 0; i < 50; i++ {
		if !r.alive() {
			return nil
		}
		time.Sleep(100 * time.Millisecond)
	}
	return errors.New("still running after 5s (its command may be ignoring SIGTERM)")
}
