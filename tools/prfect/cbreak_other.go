//go:build !darwin && !linux

package main

import "errors"

func cbreak(int) (func(), error) { return nil, errors.New("no single-key input on this platform") }
