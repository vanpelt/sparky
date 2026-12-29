package main

import (
	"os"
	"strings"

	"golang.org/x/sys/unix"
)

// hardenProcess keeps this process's memory out of core dumps and away from
// other processes of the same user, and says what it can't do.
func hardenProcess() (warnings []string) {
	if err := unix.Setrlimit(unix.RLIMIT_CORE, &unix.Rlimit{}); err != nil {
		warnings = append(warnings, "couldn't turn off core dumps: "+err.Error())
	}
	if err := unix.Prctl(unix.PR_SET_DUMPABLE, 0, 0, 0, 0); err != nil {
		warnings = append(warnings, "couldn't keep other processes out of this one's memory: "+err.Error())
	}
	if b, err := os.ReadFile("/proc/swaps"); err == nil && len(strings.Split(strings.TrimSpace(string(b)), "\n")) > 1 {
		warnings = append(warnings, "this machine has swap, so secrets in memory could reach its disk: turn it off (swapoff -a)")
	}
	return warnings
}
