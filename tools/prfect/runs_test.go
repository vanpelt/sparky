package main

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func withRunsDir(t *testing.T) string {
	dir := t.TempDir()
	old := runsDir
	runsDir = func() (string, error) { return dir, nil }
	t.Cleanup(func() { runsDir = old })
	return dir
}

func TestRunRecord(t *testing.T) {
	dir := withRunsDir(t)
	c, err := parseCredential(4, SealMeta{Name: "GitHub", Kind: credentialKind}, []byte(`{"v":1,"secret":"`+testSecret+`","hosts":["api.github.com"],"env":"GH_TOKEN"}`))
	if err != nil {
		t.Fatal(err)
	}
	p, err := newCredProxy([]*credential{c}, time.Time{})
	if err != nil {
		t.Fatal(err)
	}
	tr := trackRun(p, runRecord{Mode: "command", Command: "gh api user", Server: "https://prfect.cvp.sh",
		Creds: []runCred{{ID: 4, Name: "GitHub", Hosts: c.Hosts}}})
	path := filepath.Join(dir, strings.TrimSuffix(filepath.Base(tr.path), ".json")+".json")
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	for _, leak := range []string{testSecret, c.placeholder, p.nonce} {
		if strings.Contains(string(b), leak) {
			t.Fatalf("the record holds %q:\n%s", leak, b)
		}
	}
	if fi, _ := os.Stat(path); fi.Mode().Perm() != 0o600 {
		t.Fatalf("record mode %v", fi.Mode().Perm())
	}

	// It lists, and its request count follows the proxy's.
	p.mu.Lock()
	p.used["GitHub → api.github.com"] = 3
	p.mu.Unlock()
	tr.write()
	runs, err := listRuns()
	if err != nil || len(runs) != 1 || runs[0].PID != os.Getpid() || runs[0].Used["GitHub → api.github.com"] != 3 || runs[0].until() != "command exits" {
		t.Fatalf("listRuns = %+v, %v", runs, err)
	}

	tr.close()
	tr.close() // twice is fine
	if _, err := os.Stat(path); !os.IsNotExist(err) {
		t.Fatal("record left behind after the run closed")
	}
}

func TestListRunsDropsDeadAndForeign(t *testing.T) {
	dir := withRunsDir(t)
	write := func(name string, r runRecord) {
		b, _ := json.Marshal(r)
		os.WriteFile(filepath.Join(dir, name), b, 0o600)
	}
	exe, _ := os.Executable()
	write("dead.json", runRecord{PID: 999999, Exe: exe})            // no such process
	write("reused.json", runRecord{PID: 1, Exe: "/usr/bin/prfect"}) // pid 1 is init/launchd, not a prfect run
	write("junk.json", runRecord{})
	os.WriteFile(filepath.Join(dir, "bad.json"), []byte("{"), 0o600)
	runs, err := listRuns()
	if err != nil || len(runs) != 0 {
		t.Fatalf("listRuns = %+v, %v", runs, err)
	}
	if left, _ := filepath.Glob(filepath.Join(dir, "*.json")); len(left) != 0 {
		t.Fatalf("stale records kept: %v", left)
	}
}

// A run's report is sealed post-quantum once the device pinned the suite-3
// key, and to the identity key before that.
func TestRunReportSuite(t *testing.T) {
	xk, _ := boxSuites[pqSuite].KEM.GenerateKey()
	pk, _ := boxSuites[defaultSuite].KEM.GenerateKey()
	dev := &deviceConfig{Suite: defaultSuite, AccountPub: b64u(pk.PublicKey().Bytes())}
	rp := &runReporter{dev: dev, snapshot: func() runRecord { return runRecord{Mode: "command", Command: "gh api user"} }}
	for _, c := range []struct {
		pq   string
		want byte
	}{{"", defaultSuite}, {b64u(xk.PublicKey().Bytes()), pqSuite}} {
		dev.PQPub = c.pq
		box, err := rp.sealed()
		if err != nil {
			t.Fatal(err)
		}
		if box[0] != c.want {
			t.Fatalf("pinned pq key %v: sealed with suite %d, want %d", c.pq != "", box[0], c.want)
		}
	}
	dev.PQPub = b64u(xk.PublicKey().Bytes())
	box, _ := rp.sealed()
	if meta, content, err := open(xk, box); err != nil || meta.Kind != "run" || !strings.Contains(string(content), "gh api user") {
		t.Fatalf("the X-Wing key doesn't open the report: %v %+v", err, meta)
	}
}
