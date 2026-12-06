package main

import (
	"net"
	"unsafe"

	"golang.org/x/sys/unix"
)

// peerToken is the kernel's audit token for the process at the other end
// of a Unix socket (LOCAL_PEERTOKEN): unlike a pid, it can't be reused by
// another process, so it's what a code signature check is asked about.
func peerToken(c *net.UnixConn) ([]byte, error) {
	raw, err := c.SyscallConn()
	if err != nil {
		return nil, err
	}
	tok := make([]byte, 32)
	var serr error
	raw.Control(func(fd uintptr) {
		n := uint32(len(tok))
		_, _, e := unix.Syscall6(unix.SYS_GETSOCKOPT, fd, unix.SOL_LOCAL, unix.LOCAL_PEERTOKEN,
			uintptr(unsafe.Pointer(&tok[0])), uintptr(unsafe.Pointer(&n)), 0)
		if e != 0 {
			serr = e
		} else if n != 32 {
			serr = unix.EINVAL
		}
	})
	if serr != nil {
		return nil, serr
	}
	return tok, nil
}
