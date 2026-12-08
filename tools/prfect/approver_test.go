package main

import (
	"errors"
	"fmt"
	"testing"
)

// A forward whose client went away keeps ~/.prfect-approver.sock bound on
// the host, so every new approver failed with "address already in use".
// Closed: orphans, and this Mac's own away forwards whose approver is dead.
// Never a live forward, another Mac's away one (asleep, will reconnect),
// or a forward of something else.
func TestStaleApprovers(t *testing.T) {
	out := []byte(`{"forwards":[
	 {"session_id":"s:a","block_id":"b:orphan","state":"orphaned","listen":"/Users/v/.prfect-approver.sock"},
	 {"session_id":"s:a","block_id":"b:live","state":"active","client_label":"me","listen":"/Users/v/.prfect-approver.sock","connect":"/x/dead.sock"},
	 {"session_id":"s:a","block_id":"b:other","state":"orphaned","listen":"/Users/v/agent.sock"},
	 {"session_id":"s:a","block_id":"b:mine-dead","state":"away","client_label":"ME","listen":"/Users/v/.prfect-approver.sock","connect":"/x/dead.sock"},
	 {"session_id":"s:a","block_id":"b:mine-alive","state":"away","client_label":"me","listen":"/Users/v/.prfect-approver.sock","connect":"/x/alive.sock"},
	 {"session_id":"s:b","block_id":"b:other-mac","state":"away","client_label":"mini","listen":"/home/v/.prfect-approver.sock","connect":"/x/dead.sock"}]}`)
	dead := func(p string) bool { return p == "/x/dead.sock" }
	got := fmt.Sprint(staleApprovers(out, "me", dead))
	if want := "[[s:a b:orphan] [s:a b:mine-dead]]"; got != want {
		t.Fatalf("got %s, want %s", got, want)
	}
	if got := fmt.Sprint(staleApprovers(out, "", dead)); got != "[[s:a b:orphan]]" {
		t.Fatalf("no hostname: got %s", got)
	}
	if staleApprovers([]byte("warning: not json"), "me", dead) != nil {
		t.Fatal("non-JSON output should close nothing")
	}
}

func TestLastLine(t *testing.T) {
	var l lastLine
	fmt.Fprint(&l, "WARN found a forward\nError: bind: address ")
	fmt.Fprint(&l, "already in use\n\n")
	if got := l.String(); got != "Error: bind: address already in use" {
		t.Fatalf("got %q", got)
	}
}

func TestParseRexHosts(t *testing.T) {
	out := []byte(`{"home":{"label":"","this_machine":true},"hosts":[
	 {"host":{"label":"home-lab-m6","endpoints":["ssh://home-lab-m6"]},"from":"home"},
	 {"host":{"label":"devbox","endpoints":[]}},
	 {"host":{"label":""}}]}`)
	hosts, err := parseRexHosts(out)
	if err != nil {
		t.Fatal(err)
	}
	if got := fmt.Sprint(hosts); got != "[{home-lab-m6 ssh://home-lab-m6} {devbox }]" {
		t.Fatalf("got %s", got)
	}
}

// Only the tab's no refuses an approver for good. A question that didn't
// get through is asked again: a locked Mac mini's device key failing to
// sign (-25308) once refused the laptop's approver until a restart, and
// the mini's own vault kept every request.
func TestRefusedApprover(t *testing.T) {
	if !refusedApprover(errDenied{"no"}) || !refusedApprover(fmt.Errorf("asking: %w", errDenied{})) {
		t.Fatal("a no from the tab should refuse")
	}
	for _, err := range []error{
		errors.New("signing: unable to sign digest (-25308)"),
		errors.New("no tab answered"),
	} {
		if refusedApprover(err) {
			t.Fatalf("%v should be asked again, not refused", err)
		}
	}
}
