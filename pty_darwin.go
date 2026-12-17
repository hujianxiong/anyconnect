//go:build darwin

package main

// Minimal pseudo-terminal support for macOS using only the standard library
// (syscall + unsafe). This is the /dev/ptmx + ioctl sequence that creack/pty
// performs internally for darwin, vendored here so the binary has zero external
// dependencies. The Cisco `vpn` client reads credentials straight from the
// controlling tty, so a plain stdin pipe will not work — it needs a real pty.

import (
	"bytes"
	"io"
	"os"
	"os/exec"
	"syscall"
	"unsafe"
)

// ioctl request codes for darwin (from <sys/ttycom.h>).
const (
	iocTIOCPTYGNAME = 0x40807453 // get slave device name
	iocTIOCPTYGRANT = 0x20007454 // grantpt
	iocTIOCPTYUNLK  = 0x20007452 // unlockpt
)

func ioctl(f *os.File, request, arg uintptr) error {
	if _, _, e := syscall.Syscall(syscall.SYS_IOCTL, f.Fd(), request, arg); e != 0 {
		return e
	}
	return nil
}

func ptsname(master *os.File) (string, error) {
	var buf [128]byte
	if err := ioctl(master, iocTIOCPTYGNAME, uintptr(unsafe.Pointer(&buf[0]))); err != nil {
		return "", err
	}
	if i := bytes.IndexByte(buf[:], 0); i >= 0 {
		return string(buf[:i]), nil
	}
	return string(buf[:]), nil
}

func openPTY() (master, slave *os.File, err error) {
	master, err = os.OpenFile("/dev/ptmx", os.O_RDWR, 0)
	if err != nil {
		return nil, nil, err
	}
	name, err := ptsname(master)
	if err == nil {
		err = ioctl(master, iocTIOCPTYGRANT, 0) // grantpt
	}
	if err == nil {
		err = ioctl(master, iocTIOCPTYUNLK, 0) // unlockpt
	}
	if err != nil {
		master.Close()
		return nil, nil, err
	}
	slave, err = os.OpenFile(name, os.O_RDWR|syscall.O_NOCTTY, 0)
	if err != nil {
		master.Close()
		return nil, nil, err
	}
	return master, slave, nil
}

// startPTY launches name+args attached to a new pty and returns the master end.
// The caller reads/writes master to drive the child's terminal.
func startPTY(name string, args ...string) (io.ReadWriteCloser, child, error) {
	master, slave, err := openPTY()
	if err != nil {
		return nil, nil, err
	}
	cmd := exec.Command(name, args...)
	cmd.Stdin, cmd.Stdout, cmd.Stderr = slave, slave, slave
	cmd.SysProcAttr = &syscall.SysProcAttr{
		Setsid:  true, // new session
		Setctty: true, // make the slave the controlling tty (uses Ctty=0=stdin)
	}
	if err := cmd.Start(); err != nil {
		master.Close()
		slave.Close()
		return nil, nil, err
	}
	slave.Close() // child holds it; parent only needs the master
	return master, cmdChild{cmd}, nil
}
