//go:build !linux

package main

import "syscall"

// hardenProcess: see sandbox_harden_linux.go.
func hardenProcess() []string {
	if err := syscall.Setrlimit(syscall.RLIMIT_CORE, &syscall.Rlimit{}); err != nil {
		return []string{"couldn't turn off core dumps: " + err.Error()}
	}
	return nil
}
