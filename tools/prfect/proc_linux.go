package main

import (
	"bufio"
	"bytes"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"time"

	"golang.org/x/sys/unix"
)

// readProc reads one process from /proc.
func readProc(pid int) (*procInfo, error) {
	dir := "/proc/" + strconv.Itoa(pid)
	stat, err := os.ReadFile(dir + "/stat")
	if err != nil {
		return nil, err
	}
	// pid (comm) state ppid pgrp session tty_nr …: comm may hold spaces.
	open, close := bytes.IndexByte(stat, '('), bytes.LastIndexByte(stat, ')')
	if open < 0 || close < open {
		return nil, fmt.Errorf("no process %d", pid)
	}
	p := &procInfo{PID: pid, Name: string(stat[open+1 : close]), TTY: -1}
	f := strings.Fields(string(stat[close+1:]))
	if len(f) > 19 {
		p.PPID, _ = strconv.Atoi(f[1])
		if tty, _ := strconv.ParseInt(f[4], 10, 64); tty != 0 {
			// tty_nr: minor in bits 0-7 and 20-31, major in 8-19.
			p.TTY = int64(unix.Mkdev(uint32(tty>>8&0xfff), uint32(tty&0xff|tty>>12&0xfff00)))
		}
		if ticks, err := strconv.ParseInt(f[19], 10, 64); err == nil {
			p.Start = bootTime().Add(time.Duration(ticks) * time.Second / 100)
		}
	}
	p.Exe, _ = os.Readlink(dir + "/exe")
	p.Cwd, _ = os.Readlink(dir + "/cwd")
	if b, err := os.ReadFile(dir + "/cmdline"); err == nil {
		for _, a := range strings.Split(strings.TrimRight(string(b), "\x00"), "\x00") {
			if len(a) > 200 {
				a = a[:200]
			}
			p.Args = append(p.Args, a)
		}
	}
	if b, err := os.ReadFile(dir + "/environ"); err == nil {
		for _, kv := range strings.Split(string(b), "\x00") {
			if k, v, ok := strings.Cut(kv, "="); ok && slices.Contains(procEnvKeep, k) {
				if p.Env == nil {
					p.Env = map[string]string{}
				}
				p.Env[k] = v
			}
		}
	}
	p.Signer = signerOf(p.Exe)
	return p, nil
}

func bootTime() time.Time {
	f, err := os.Open("/proc/stat")
	if err != nil {
		return time.Time{}
	}
	defer f.Close()
	s := bufio.NewScanner(f)
	for s.Scan() {
		if v, ok := strings.CutPrefix(s.Text(), "btime "); ok {
			n, _ := strconv.ParseInt(v, 10, 64)
			return time.Unix(n, 0)
		}
	}
	return time.Time{}
}

// peerPIDUnix: SO_PEERCRED.
func peerPIDUnix(c *net.UnixConn) (int, error) {
	raw, err := c.SyscallConn()
	if err != nil {
		return 0, err
	}
	pid := 0
	var gerr error
	raw.Control(func(fd uintptr) {
		var cred *unix.Ucred
		cred, gerr = unix.GetsockoptUcred(int(fd), unix.SOL_SOCKET, unix.SO_PEERCRED)
		if gerr == nil {
			pid = int(cred.Pid)
		}
	})
	return pid, gerr
}

// peerPIDTCP: /proc/net/tcp names the client socket's inode; the process
// with that inode among its descriptors holds it.
func peerPIDTCP(remote, local string) (int, error) {
	rhost, rport, err := net.SplitHostPort(remote)
	if err != nil {
		return 0, err
	}
	port, _ := strconv.Atoi(rport)
	ip := net.ParseIP(rhost)
	inode := ""
	for _, file := range []string{"/proc/net/tcp", "/proc/net/tcp6"} {
		b, err := os.ReadFile(file)
		if err != nil {
			continue
		}
		for _, l := range strings.Split(string(b), "\n")[1:] {
			f := strings.Fields(l)
			if len(f) < 10 {
				continue
			}
			a, p, ok := parseProcNetAddr(f[1])
			if ok && p == port && a.Equal(ip) {
				inode = f[9]
				break
			}
		}
		if inode != "" {
			break
		}
	}
	if inode == "" || inode == "0" {
		return 0, errNoPeer
	}
	want := "socket:[" + inode + "]"
	procs, _ := filepath.Glob("/proc/[0-9]*/fd")
	for _, fd := range procs {
		ents, err := os.ReadDir(fd)
		if err != nil {
			continue
		}
		for _, e := range ents {
			if l, _ := os.Readlink(fd + "/" + e.Name()); l == want {
				pid, _ := strconv.Atoi(strings.Split(fd, "/")[2])
				if pid != os.Getpid() {
					return pid, nil
				}
			}
		}
	}
	return 0, errNoPeer
}

// parseProcNetAddr reads "0100007F:1F90" (little-endian words).
func parseProcNetAddr(s string) (net.IP, int, bool) {
	h, p, ok := strings.Cut(s, ":")
	if !ok {
		return nil, 0, false
	}
	port, err := strconv.ParseUint(p, 16, 16)
	if err != nil {
		return nil, 0, false
	}
	raw := make([]byte, len(h)/2)
	for i := range raw {
		v, err := strconv.ParseUint(h[2*i:2*i+2], 16, 8)
		if err != nil {
			return nil, 0, false
		}
		raw[i] = byte(v)
	}
	for i := 0; i+4 <= len(raw); i += 4 {
		raw[i], raw[i+1], raw[i+2], raw[i+3] = raw[i+3], raw[i+2], raw[i+1], raw[i]
	}
	return net.IP(raw), int(port), true
}

// codeSigner: Linux has no signatures. A root-owned file you can't write
// is "system"; anything else, "user".
func codeSigner(exe string) *codeSign {
	st, err := os.Stat(exe)
	if err != nil {
		return &codeSign{}
	}
	if s, ok := st.Sys().(*syscall.Stat_t); ok && s.Uid == 0 && unix.Access(exe, unix.W_OK) != nil {
		return &codeSign{Kind: "system"}
	}
	return &codeSign{Kind: "user"}
}

// ttyDev is a terminal's device number, from its path (/dev/pts/3).
func ttyDev(path string) int64 {
	var st unix.Stat_t
	if path == "" || unix.Stat(path, &st) != nil {
		return -1
	}
	return int64(st.Rdev)
}
