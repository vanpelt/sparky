package main

import (
	"encoding/binary"
	"strings"
	"testing"
)

func TestLsofPID(t *testing.T) {
	out := "p4242\nf5\nn127.0.0.1:60667->127.0.0.1:8080\np99\nf6\nn127.0.0.1:8080->127.0.0.1:60667\n"
	if pid, err := lsofPID(out, "127.0.0.1:60667", "127.0.0.1:8080"); err != nil || pid != 4242 {
		t.Errorf("got %d, %v; want the client's 4242, not the proxy's 99", pid, err)
	}
	if _, err := lsofPID(out, "127.0.0.1:60667", "127.0.0.1:9999"); err == nil {
		t.Error("matched a connection to another port")
	}
}

func TestParseProcArgs(t *testing.T) {
	var raw []byte
	raw = binary.LittleEndian.AppendUint32(raw, 3)
	raw = append(raw, "/opt/homebrew/bin/gh\x00\x00\x00\x00gh\x00pr\x00create\x00CLAUDECODE=1\x00GH_TOKEN=ghp_secret\x00DYLD_INSERT_LIBRARIES=/tmp/x.dylib\x00\x00"...)
	exe, args, env := parseProcArgs(raw)
	if exe != "/opt/homebrew/bin/gh" || strings.Join(args, " ") != "gh pr create" {
		t.Fatalf("exe %q args %q", exe, args)
	}
	if env["CLAUDECODE"] != "1" || env["DYLD_INSERT_LIBRARIES"] != "/tmp/x.dylib" {
		t.Fatalf("env %v", env)
	}
	if _, ok := env["GH_TOKEN"]; ok {
		t.Fatal("kept a variable outside procEnvKeep: a secret could end up in a snapshot")
	}
}
