//go:build !darwin && !windows

package main

// Only macOS and Windows have a pseudo-terminal implementation. This stub
// exists so `go build ./...` and `go vet ./...` succeed on other platforms,
// which lets the pure parsers be vetted and tested on any CI runner.

import (
	"errors"
	"io"
)

func startPTY(name string, args ...string) (io.ReadWriteCloser, child, error) {
	return nil, nil, errors.New("anyconnect supports macOS and Windows only")
}
