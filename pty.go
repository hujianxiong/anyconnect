package main

import "os/exec"

// The Cisco client reads credentials straight from its console, so it has to
// be driven through a pseudo terminal: a pty on macOS (pty_darwin.go), a
// pseudo console on Windows (pty_windows.go). startPTY, per platform, returns
// the terminal end we read the client's output from and type replies into
// (an io.ReadWriteCloser), and the child process.

// child is the process started on the pseudo terminal.
type child interface {
	// Wait blocks until the process has exited.
	Wait() error
	// Kill ends the process immediately.
	Kill() error
}

// cmdChild adapts an *exec.Cmd to child.
type cmdChild struct{ cmd *exec.Cmd }

func (c cmdChild) Wait() error { return c.cmd.Wait() }
func (c cmdChild) Kill() error { return c.cmd.Process.Kill() }
