package main

import (
	"slices"
	"testing"
)

func TestNormalizeFlags(t *testing.T) {
	in := []string{"upload", "-server", "http://x", "-browser=false", "--title", "T", "-h", "-", "file", "--", "-literal"}
	want := []string{"upload", "--server", "http://x", "--browser=false", "--title", "T", "-h", "-", "file", "--", "-literal"}
	if got := normalizeFlags(in); !slices.Equal(got, want) {
		t.Fatalf("normalizeFlags\n got %q\nwant %q", got, want)
	}
	run := []string{"run", "--cred", "3", "curl", "-fsSL", "https://x"}
	if got := normalizeFlags(run); !slices.Equal(got, run) {
		t.Fatalf("normalizeFlags rewrote the command run runs: %q", got)
	}
}

func TestEveryCommandHasHelp(t *testing.T) {
	for _, c := range rootCommand().Commands() {
		if c.Short == "" {
			t.Errorf("%s has no short help", c.Name())
		}
		if c.GroupID == "" && !c.Hidden {
			t.Errorf("%s isn't in a help group", c.Name())
		}
	}
}
