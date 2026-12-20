//go:build !darwin && !linux

package main

import (
	"errors"
	"net"
)

var errNoProc = errors.New("reading processes isn't supported here")

func readProc(int) (*procInfo, error)        { return nil, errNoProc }
func peerPIDUnix(*net.UnixConn) (int, error) { return 0, errNoProc }
func peerPIDTCP(string, string) (int, error) { return 0, errNoProc }
func codeSigner(string) *codeSign            { return &codeSign{} }
func ttyDev(string) int64                    { return -1 }
