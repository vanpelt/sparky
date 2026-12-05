//go:build !darwin && !linux

package main

import (
	"errors"
	"net"
)

// peerUID: no peer credentials here; the socket's 0600 mode is the check.
func peerUID(c *net.UnixConn) (int, error) {
	return -1, errors.New("no peer credentials on this platform")
}
