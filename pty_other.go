//go:build !darwin

package main

// The pty implementation is darwin-only because it uses the darwin
// TIOCPTYGNAME/GRANT/UNLK ioctls. This stub exists so `go build ./...` and
// `go vet ./...` succeed on other platforms, which lets the pure parsers be
// vetted and tested on any CI runner.

import (
	"errors"
	"os"
	"os/exec"
)

func startPTY(name string, args ...string) (*os.File, *exec.Cmd, error) {
	return nil, nil, errors.New("anyconnect only supports macOS")
}
