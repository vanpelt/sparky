package main

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"net"
	"os/exec"
	"slices"
	"strconv"
	"strings"
	"time"
	"unsafe"

	"golang.org/x/sys/unix"
)

// readProc reads one process: kern.proc.pid for its parent, name, terminal
// and start; kern.procargs2 for its executable, arguments and environment
// (a process of yours: the kernel shows no one else's); proc_info for its
// folder.
func readProc(pid int) (*procInfo, error) {
	kp, err := unix.SysctlKinfoProc("kern.proc.pid", pid)
	if err != nil {
		return nil, err
	}
	if int(kp.Proc.P_pid) != pid {
		return nil, fmt.Errorf("no process %d", pid)
	}
	p := &procInfo{PID: pid, PPID: int(kp.Eproc.Ppid), TTY: int64(kp.Eproc.Tdev),
		Name:  unix.ByteSliceToString(kp.Proc.P_comm[:]),
		Start: time.Unix(kp.Proc.P_starttime.Sec, int64(kp.Proc.P_starttime.Usec)*1000)}
	if raw, err := unix.SysctlRaw("kern.procargs2", pid); err == nil {
		p.Exe, p.Args, p.Env = parseProcArgs(raw)
	}
	p.Cwd = procCwd(pid)
	p.Signer = signerOf(p.Exe)
	return p, nil
}

// parseProcArgs reads kern.procargs2: argc, the executable's path, padding,
// argv, then the environment, each NUL-terminated.
func parseProcArgs(raw []byte) (string, []string, map[string]string) {
	if len(raw) < 4 {
		return "", nil, nil
	}
	argc := int(binary.LittleEndian.Uint32(raw))
	rest := raw[4:]
	i := bytes.IndexByte(rest, 0)
	if i < 0 {
		return "", nil, nil
	}
	exe := string(rest[:i])
	rest = rest[i:]
	for len(rest) > 0 && rest[0] == 0 {
		rest = rest[1:]
	}
	var args []string
	env := map[string]string{}
	for n := 0; len(rest) > 0; n++ {
		j := bytes.IndexByte(rest, 0)
		if j < 0 {
			j = len(rest)
		}
		s := string(rest[:j])
		rest = rest[min(j+1, len(rest)):]
		if n < argc {
			if len(s) > 200 {
				s = s[:200]
			}
			args = append(args, s)
			continue
		}
		if s == "" {
			break
		}
		if k, v, ok := strings.Cut(s, "="); ok && slices.Contains(procEnvKeep, k) {
			env[k] = v
		}
	}
	if len(env) == 0 {
		env = nil
	}
	return exe, args, env
}

// procCwd asks proc_info for the process's folder (PROC_PIDVNODEPATHINFO):
// struct proc_vnodepathinfo { vnode_info_path cdir, rdir }, each a 152-byte
// vnode_info then a 1024-byte path.
func procCwd(pid int) string {
	const (
		sysProcInfo          = 336
		procInfoCallPIDInfo  = 2
		procPIDVnodePathInfo = 9
		viSize               = 152
		pathMax              = 1024
	)
	buf := make([]byte, 2*(viSize+pathMax))
	n, _, e := unix.Syscall6(sysProcInfo, procInfoCallPIDInfo, uintptr(pid), procPIDVnodePathInfo, 0, uintptr(unsafe.Pointer(&buf[0])), uintptr(len(buf)))
	if e != 0 || int(n) < viSize+pathMax {
		return ""
	}
	return unix.ByteSliceToString(buf[viSize : viSize+pathMax])
}

// peerPIDUnix: LOCAL_PEERPID.
func peerPIDUnix(c *net.UnixConn) (int, error) {
	raw, err := c.SyscallConn()
	if err != nil {
		return 0, err
	}
	pid := 0
	var gerr error
	raw.Control(func(fd uintptr) {
		pid, gerr = unix.GetsockoptInt(int(fd), unix.SOL_LOCAL, unix.LOCAL_PEERPID)
	})
	return pid, gerr
}

// peerPIDTCP finds the process with the client's end of a loopback
// connection. lsof asks each process for its sockets (proc_pidfdinfo):
// ~40ms. (netstat's process column would be quicker, but macOS leaves the
// TCP table out of its output unless a shell ran it.)
func peerPIDTCP(remote, local string) (int, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	out, err := exec.CommandContext(ctx, "/usr/sbin/lsof", "-nP", "-iTCP@"+remote, "-sTCP:ESTABLISHED", "-Fpn").Output()
	if err != nil && len(out) == 0 {
		return 0, errNoPeer
	}
	return lsofPID(string(out), remote, local)
}

// lsofPID reads lsof -Fpn: "p<pid>" starts a process, "n<local>-><remote>"
// is one of its sockets. The client's socket is local=remote (ours).
func lsofPID(out, remote, local string) (int, error) {
	pid := 0
	for _, l := range strings.Split(out, "\n") {
		switch {
		case strings.HasPrefix(l, "p"):
			pid, _ = strconv.Atoi(l[1:])
		case strings.HasPrefix(l, "n"):
			from, to, ok := strings.Cut(l[1:], "->")
			if ok && from == remote && (local == "" || to == local) && pid > 0 {
				return pid, nil
			}
		}
	}
	return 0, errNoPeer
}

// codeSigner asks codesign who signed exe.
func codeSigner(exe string) *codeSign {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	out, err := exec.CommandContext(ctx, "/usr/bin/codesign", "-dv", "--verbose=2", exe).CombinedOutput()
	if err != nil && !strings.Contains(string(out), "not signed") {
		var ee *exec.ExitError
		if !errors.As(err, &ee) {
			return &codeSign{}
		}
	}
	return parseCodesign(string(out))
}

// ttyDev is a terminal's device number, from its path (/dev/ttys003).
func ttyDev(path string) int64 {
	var st unix.Stat_t
	if path == "" || unix.Stat(path, &st) != nil {
		return -1
	}
	return int64(st.Rdev)
}
