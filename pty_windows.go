//go:build windows

package main

// A pseudo console (ConPTY, Windows 10 1809+) using only syscall/unsafe — the
// Windows counterpart of pty_darwin.go. vpncli.exe reads credentials from its
// console, not from a redirected stdin, so it must be given a real (pseudo)
// console: we hold the other end of two pipes, reading what the console
// renders and writing what is "typed".
//
// Two ConPTY behaviours shape this file:
//   - The output pipe does not report EOF when the child exits; it stays open
//     until the pseudo console is closed. A watcher therefore closes the
//     pseudo console once the process ends, so the reader sees EOF as it does
//     on macOS.
//   - The output is a rendering of a screen, with VT escape sequences; the
//     connect loop strips them (termStripper) before matching prompts.

import (
	"errors"
	"io"
	"os"
	"runtime"
	"strings"
	"sync"
	"syscall"
	"time"
	"unsafe"
)

var (
	kernel32                              = syscall.NewLazyDLL("kernel32.dll")
	procCreatePseudoConsole               = kernel32.NewProc("CreatePseudoConsole")
	procClosePseudoConsole                = kernel32.NewProc("ClosePseudoConsole")
	procInitializeProcThreadAttributeList = kernel32.NewProc("InitializeProcThreadAttributeList")
	procUpdateProcThreadAttribute         = kernel32.NewProc("UpdateProcThreadAttribute")
	procDeleteProcThreadAttributeList     = kernel32.NewProc("DeleteProcThreadAttributeList")
)

const (
	extendedStartupInfoPresent       = 0x00080000
	procThreadAttributePseudoConsole = 0x00020016
	// Wide enough that no prompt or status line is wrapped by the renderer.
	conCols, conRows = 500, 50
)

// startupInfoEx is STARTUPINFOEXW.
type startupInfoEx struct {
	syscall.StartupInfo
	attributeList uintptr
}

type conPTY struct {
	in  *os.File // we write keystrokes here
	out *os.File // we read the rendered console here

	hpc       syscall.Handle
	closePC   sync.Once
	mu        sync.Mutex
	process   syscall.Handle
	processUp bool
	exited    chan struct{}
}

func (c *conPTY) Read(p []byte) (int, error)  { return c.out.Read(p) }
func (c *conPTY) Write(p []byte) (int, error) { return c.in.Write(p) }

func (c *conPTY) closePseudoConsole() {
	c.closePC.Do(func() { procClosePseudoConsole.Call(uintptr(c.hpc)) })
}

func (c *conPTY) Close() error {
	c.closePseudoConsole()
	c.in.Close()
	return c.out.Close()
}

func (c *conPTY) Wait() error {
	<-c.exited
	return nil
}

func (c *conPTY) Kill() error {
	c.mu.Lock()
	defer c.mu.Unlock()
	if !c.processUp {
		return nil
	}
	return syscall.TerminateProcess(c.process, 1)
}

func (c *conPTY) watch() {
	syscall.WaitForSingleObject(c.process, syscall.INFINITE)
	c.mu.Lock()
	c.processUp = false
	syscall.CloseHandle(c.process)
	c.mu.Unlock()
	close(c.exited)
	// Let the renderer flush the child's last output before the pseudo
	// console goes; closing it is what makes the reader see EOF.
	time.Sleep(200 * time.Millisecond)
	c.closePseudoConsole()
}

func makeCmdLine(name string, args []string) string {
	parts := []string{syscall.EscapeArg(name)}
	for _, a := range args {
		parts = append(parts, syscall.EscapeArg(a))
	}
	return strings.Join(parts, " ")
}

// startPTY launches name+args attached to a new pseudo console.
func startPTY(name string, args ...string) (io.ReadWriteCloser, child, error) {
	if err := procCreatePseudoConsole.Find(); err != nil {
		return nil, nil, errors.New("this Windows has no pseudo console support " +
			"(needs Windows 10 1809 or later)")
	}

	var inR, inW, outR, outW syscall.Handle
	if err := syscall.CreatePipe(&inR, &inW, nil, 0); err != nil {
		return nil, nil, err
	}
	if err := syscall.CreatePipe(&outR, &outW, nil, 0); err != nil {
		syscall.CloseHandle(inR)
		syscall.CloseHandle(inW)
		return nil, nil, err
	}

	var hpc syscall.Handle
	size := uintptr(uint32(conCols) | uint32(conRows)<<16) // COORD by value
	hr, _, _ := procCreatePseudoConsole.Call(size, uintptr(inR), uintptr(outW),
		0, uintptr(unsafe.Pointer(&hpc)))
	// The pseudo console holds its own duplicates of its ends of the pipes.
	syscall.CloseHandle(inR)
	syscall.CloseHandle(outW)
	in, out := os.NewFile(uintptr(inW), "conpty-in"), os.NewFile(uintptr(outR), "conpty-out")
	if hr != 0 {
		in.Close()
		out.Close()
		return nil, nil, syscall.Errno(hr)
	}
	c := &conPTY{in: in, out: out, hpc: hpc, exited: make(chan struct{})}
	fail := func(err error) (io.ReadWriteCloser, child, error) {
		c.Close()
		return nil, nil, err
	}

	// A one-entry attribute list naming the pseudo console.
	var listSize uintptr
	procInitializeProcThreadAttributeList.Call(0, 1, 0, uintptr(unsafe.Pointer(&listSize)))
	list := make([]byte, listSize)
	if ok, _, err := procInitializeProcThreadAttributeList.Call(
		uintptr(unsafe.Pointer(&list[0])), 1, 0, uintptr(unsafe.Pointer(&listSize))); ok == 0 {
		return fail(err)
	}
	defer procDeleteProcThreadAttributeList.Call(uintptr(unsafe.Pointer(&list[0])))
	if ok, _, err := procUpdateProcThreadAttribute.Call(
		uintptr(unsafe.Pointer(&list[0])), 0, procThreadAttributePseudoConsole,
		uintptr(hpc), unsafe.Sizeof(hpc), 0, 0); ok == 0 {
		return fail(err)
	}

	var si startupInfoEx
	si.Cb = uint32(unsafe.Sizeof(si))
	// Without this the child inherits our standard handles when they are not
	// a console (e.g. output piped to a file or a test runner) and writes
	// there instead of to the pseudo console.
	si.Flags = syscall.STARTF_USESTDHANDLES
	si.attributeList = uintptr(unsafe.Pointer(&list[0]))

	cmdLine, err := syscall.UTF16PtrFromString(makeCmdLine(name, args))
	if err != nil {
		return fail(err)
	}
	var pi syscall.ProcessInformation
	err = syscall.CreateProcess(nil, cmdLine, nil, nil, false,
		extendedStartupInfoPresent, nil, nil, &si.StartupInfo, &pi)
	runtime.KeepAlive(list)
	if err != nil {
		return fail(err)
	}
	syscall.CloseHandle(pi.Thread)

	c.process, c.processUp = pi.Process, true
	go c.watch()
	return c, c, nil
}
