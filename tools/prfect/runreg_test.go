package main

import (
	"crypto/ecdh"
	"crypto/rand"
	"strings"
	"testing"
	"time"
)

func TestRunRegistry(t *testing.T) {
	s := newTestServer(t)
	alice := &User{Handle: []byte("a"), Name: "alice"}
	bob := &User{Handle: []byte("b"), Name: "bob"}
	must(t, s.store.CreateUser(alice))
	must(t, s.store.CreateUser(bob))
	must(t, s.store.AddToken(alice.ID, "cron", "prf_alice"))
	must(t, s.store.AddSession("alice", alice.ID))
	must(t, s.store.AddSession("bob", bob.ID))
	key := newFileKey(t)
	must(t, s.store.AddDevice(&Device{ID: "dev-a-000000000000", UserID: alice.ID, Label: "a", Pub: key.Public(), Storage: "file", MAC: make([]byte, 32)}))
	tok, _ := s.signIn("dev-a-000000000000", key)

	box := map[string]any{"sealed": b64u([]byte("sealed run report"))}
	if code := s.do("POST", "/api/runs", "prf_alice", box, nil); code != 401 {
		t.Fatalf("an upload token registered a run: %d", code)
	}
	if code := s.do("POST", "/api/runs", tok, map[string]any{"sealed": b64u(make([]byte, runSealedMax+1))}, nil); code != 400 {
		t.Fatalf("an oversized report was accepted: %d", code)
	}
	var reg struct{ ID, Key string }
	if code := s.do("POST", "/api/runs", tok, box, &reg); code != 200 || !strings.HasPrefix(reg.Key, "run_") {
		t.Fatalf("register: %d %+v", code, reg)
	}

	type list struct {
		Runs []struct {
			ID, Device string
			Sealed     string
			Stop       bool
		}
	}
	var l list
	s.do("GET", "/api/runs", "bob", nil, &l)
	if len(l.Runs) != 0 {
		t.Fatalf("bob sees alice's runs: %+v", l)
	}
	s.do("GET", "/api/runs", "alice", nil, &l)
	if len(l.Runs) != 1 || l.Runs[0].Device != "dev-a-000000000000" || l.Runs[0].Sealed != b64u([]byte("sealed run report")) {
		t.Fatalf("alice's list: %+v", l)
	}

	var ci struct{ Stop bool }
	if code := s.do("PUT", "/api/runs/"+reg.ID, "run_wrong", map[string]any{}, nil); code != 404 {
		t.Fatalf("a wrong run key checked in: %d", code)
	}
	if code := s.do("PUT", "/api/runs/"+reg.ID, tok, map[string]any{}, nil); code != 404 {
		t.Fatalf("the device token stood in for the run's key: %d", code)
	}
	if code := s.do("PUT", "/api/runs/"+reg.ID, reg.Key, map[string]any{}, &ci); code != 200 || ci.Stop {
		t.Fatalf("check-in: %d %+v", code, ci)
	}
	if code := s.do("POST", "/api/runs/"+reg.ID+"/stop", "bob", nil, nil); code != 404 {
		t.Fatalf("bob stopped alice's run: %d", code)
	}
	if code := s.do("POST", "/api/runs/"+reg.ID+"/stop", "alice", nil, nil); code != 200 {
		t.Fatalf("stop: %d", code)
	}
	if s.do("PUT", "/api/runs/"+reg.ID, reg.Key, map[string]any{}, &ci); !ci.Stop {
		t.Fatal("the run wasn't told to stop")
	}
	if code := s.do("DELETE", "/api/runs/"+reg.ID, reg.Key, nil, nil); code != 200 {
		t.Fatalf("end: %d", code)
	}
	if s.do("GET", "/api/runs", "alice", nil, &l); len(l.Runs) != 0 {
		t.Fatalf("an ended run is still listed: %+v", l)
	}

	// Removing the device removes its runs.
	s.do("POST", "/api/runs", tok, box, &reg)
	if code := s.do("DELETE", "/api/devices/dev-a-000000000000", "alice", nil, nil); code != 200 {
		t.Fatalf("delete device: %d", code)
	}
	if s.do("GET", "/api/runs", "alice", nil, &l); len(l.Runs) != 0 {
		t.Fatalf("a removed device's run is still listed: %+v", l)
	}
}

func TestRunReporter(t *testing.T) {
	s := newTestServer(t)
	acct, _ := ecdh.P256().GenerateKey(rand.Reader)
	alice := &User{Handle: []byte("a"), Name: "alice"}
	must(t, s.store.CreateUser(alice))
	must(t, s.store.SetupAccount(alice.ID, defaultSuite, acct.PublicKey().Bytes(), []byte("w"), []byte("r"), []byte("a")))
	must(t, s.store.AddSession("alice", alice.ID))
	key := newFileKey(t)
	must(t, s.store.AddDevice(&Device{ID: "dev-a-000000000000", UserID: alice.ID, Label: "a", Pub: key.Public(), Storage: "file", MAC: make([]byte, 32)}))
	tok, _ := s.signIn("dev-a-000000000000", key)

	old := reportEvery
	reportEvery = 50 * time.Millisecond
	t.Cleanup(func() { reportEvery = old })
	dev := &deviceConfig{ID: "dev-a-000000000000", AccountPub: b64u(acct.PublicKey().Bytes()), Suite: defaultSuite}
	rec := runRecord{PID: 42, Mode: "command", Command: "gh pr list", Creds: []runCred{{ID: 4, Name: "GitHub", Hosts: []string{"api.github.com"}}}}
	rp := startReporter(s.ts.URL, tok, dev, func() runRecord { return rec })

	type list struct {
		Runs []struct{ ID, Sealed string }
	}
	var l list
	for i := 0; i < 50 && len(l.Runs) == 0; i++ {
		time.Sleep(20 * time.Millisecond)
		s.do("GET", "/api/runs", "alice", nil, &l)
	}
	if len(l.Runs) != 1 {
		t.Fatal("the run never registered")
	}
	// Only the account key opens the report.
	box, _ := unb64u(l.Runs[0].Sealed)
	sk, _ := boxSuites[defaultSuite].KEM.NewPrivateKey(acct.Bytes())
	meta, content, err := open(sk, box)
	if err != nil || meta.Kind != "run" || !strings.Contains(string(content), `"command":"gh pr list"`) || !strings.Contains(string(content), "api.github.com") {
		t.Fatalf("report: %v %+v %s", err, meta, content)
	}

	s.do("POST", "/api/runs/"+l.Runs[0].ID+"/stop", "alice", nil, nil)
	select {
	case <-rp.stopped:
	case <-time.After(3 * time.Second):
		t.Fatal("the run didn't hear the tab's Stop")
	}
	rp.close()
	if s.do("GET", "/api/runs", "alice", nil, &l); len(l.Runs) != 0 {
		t.Fatal("a closed run is still listed")
	}
}
