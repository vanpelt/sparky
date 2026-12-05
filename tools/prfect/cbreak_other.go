//go:build !darwin && !linux

package main

import "errors"

func cbreak(int) (func(), error) { return nil, errors.New("no single-key input on this platform") }

func dupTo(int, int) error { return errors.New("can't redirect output on this platform") }
