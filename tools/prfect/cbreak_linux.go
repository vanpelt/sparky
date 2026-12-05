package main

import "golang.org/x/sys/unix"

const (
	ioctlGetTermios = unix.TCGETS
	ioctlSetTermios = unix.TCSETS
)

func dupTo(from, to int) error { return unix.Dup3(from, to, 0) }
