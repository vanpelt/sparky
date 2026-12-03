package main

// `prfect runs`: the `prfect run`s on this machine, and a way to stop them.
//
// Each run keeps a record in the user's cache folder (runs/<pid>.json, 0600
// in a 0700 folder): which credentials, their hosts, the command, its limit
// and how many requests each secret went into. Never a secret, a placeholder
// or the proxy password. The record goes when the run exits; `prfect runs`
// clears records whose process has died.

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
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

// ---- reporting to the tab (runreg.go is the server's side) ----

// runReporter tells the server this run is alive, as a box sealed to the
// account key (so only your tab can read it), and hears whether the tab
// asked it to stop.
type runReporter struct {
	srv, token string
	dev        *deviceConfig
	snapshot   func() runRecord
	id, key    string
	stopped    chan struct{} // closed when the tab asks this run to stop
	quit, done chan struct{}
	once       sync.Once
}

// reportEvery is how often a run checks in, and so how quickly a Stop lands.
var reportEvery = 5 * time.Second

func startReporter(srv, token string, dev *deviceConfig, snapshot func() runRecord) *runReporter {
	rp := &runReporter{srv: srv, token: token, dev: dev, snapshot: snapshot,
		stopped: make(chan struct{}), quit: make(chan struct{}), done: make(chan struct{})}
	go rp.loop()
	return rp
}

func (rp *runReporter) sealed() ([]byte, error) {
	rec := rp.snapshot()
	host, _ := os.Hostname()
	content, _ := json.Marshal(struct {
		runRecord
		Host string `json:"host"`
	}{rec, host})
	// Post-quantum when this device has pinned the suite-3 key (at enrollment,
	// or at its first upload: pq.go); else the identity key it pinned.
	suiteID, pinned := rp.dev.Suite, rp.dev.AccountPub
	if rp.dev.PQPub != "" {
		suiteID, pinned = pqSuite, rp.dev.PQPub
	}
	if suiteID == 0 {
		suiteID = defaultSuite
	}
	suite, err := suiteByID(suiteID)
	if err != nil {
		return nil, err
	}
	pub, err := unb64u(pinned)
	if err != nil {
		return nil, err
	}
	return seal(suite, pub, SealMeta{Name: "run", Type: "application/json", Size: len(content), Kind: "run"}, content)
}

// call makes one request with a bearer; out may be nil. It returns the status.
func (rp *runReporter) call(method, path, bearer string, body, out any) (int, error) {
	var rd io.Reader
	if body != nil {
		b, _ := json.Marshal(body)
		rd = bytes.NewReader(b)
	}
	req, _ := http.NewRequest(method, rp.srv+path, rd)
	req.Header.Set("Authorization", "Bearer "+bearer)
	req.Header.Set("Content-Type", "application/json")
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	resp, err := http.DefaultClient.Do(req.WithContext(ctx))
	if err != nil {
		return 0, err
	}
	defer resp.Body.Close()
	if out != nil && resp.StatusCode == 200 {
		json.NewDecoder(resp.Body).Decode(out)
	}
	return resp.StatusCode, nil
}

// register (again, after a server restart). The device token lasts 30 min,
// so a late re-register signs in with the device key first.
func (rp *runReporter) register() error {
	box, err := rp.sealed()
	if err != nil {
		return err
	}
	var r struct{ ID, Key string }
	code, err := rp.call("POST", "/api/runs", rp.token, map[string]any{"sealed": b64u(box)}, &r)
	if code == 401 {
		if _, _, tok, err := deviceSession(rp.srv); err == nil {
			rp.token = tok
			code, err = rp.call("POST", "/api/runs", rp.token, map[string]any{"sealed": b64u(box)}, &r)
		}
	}
	if err != nil {
		return err
	}
	if code != 200 {
		return fmt.Errorf("registering the run: %d", code)
	}
	rp.id, rp.key = r.ID, r.Key
	return nil
}

func (rp *runReporter) loop() {
	defer close(rp.done)
	warned := false
	if err := rp.register(); err != nil && !warned {
		warnf("prfect run: your tab won't see this run: %v", err)
		warned = true
	}
	tick := time.NewTicker(reportEvery)
	defer tick.Stop()
	last := ""
	for {
		select {
		case <-rp.quit:
			if rp.id != "" {
				rp.call("DELETE", "/api/runs/"+rp.id, rp.key, nil, nil)
			}
			return
		case <-tick.C:
		}
		if rp.id == "" {
			rp.register()
			continue
		}
		body := map[string]any{}
		if u, _ := json.Marshal(rp.snapshot().Used); string(u) != last { // re-seal only when counts change
			if box, err := rp.sealed(); err == nil {
				body["sealed"] = b64u(box)
				last = string(u)
			}
		}
		var r struct{ Stop bool }
		code, err := rp.call("PUT", "/api/runs/"+rp.id, rp.key, body, &r)
		switch {
		case err != nil: // offline: keep working, try again
		case code == 404:
			rp.id = "" // the server forgot us (restart): register again
			last = ""
		case r.Stop:
			rp.once.Do(func() { close(rp.stopped) })
		}
	}
}

func (rp *runReporter) close() {
	if rp == nil {
		return
	}
	select {
	case <-rp.quit:
		return
	default:
	}
	close(rp.quit)
	select {
	case <-rp.done:
	case <-time.After(5 * time.Second): // don't hang an exit on a slow server
	}
}
