//go:build !darwin

package main

import (
	"errors"
	"net"
)

func peerToken(*net.UnixConn) ([]byte, error) {
	return nil, errors.New("the prfect app's vault is macOS-only")
}
