//go:build windows

package main

// Listing and ending the GUI front end, and the other OS touch points, on
// Windows.

import (
	"errors"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"time"
)

// vpnCandidates lists vpncli.exe for Secure Client 5.x, then AnyConnect 4.x,
// under both Program Files roots (x64 installs to the x86 one).
var vpnCandidates = func() []string {
	var roots []string
	for _, env := range []string{"ProgramFiles(x86)", "ProgramFiles"} {
		if r := os.Getenv(env); r != "" {
			roots = append(roots, r)
		}
	}
	if len(roots) == 0 {
		roots = []string{`C:\Program Files (x86)`, `C:\Program Files`}
	}
	var c []string
	for _, product := range []string{"Cisco Secure Client", "Cisco AnyConnect Secure Mobility Client"} {
		for _, r := range roots {
			c = append(c, filepath.Join(r, "Cisco", product, "vpncli.exe"))
		}
	}
	return c
}()

// enterKey ends a reply typed into the pseudo console: the console turns a
// carriage return into Enter; a bare line feed does not end a line there.
const enterKey = "\r"

// checkConfigPerms: Windows reports synthetic 0666 permission bits, so the
// Unix "readable by others" check would always fire. The file lives in the
// user's profile, which is private to the user by default.
const checkConfigPerms = false

// Windows has no executable bit; an existing regular file is enough.
func isExecutable(fi os.FileInfo) bool { return fi.Mode().IsRegular() }

func systemRoot() string {
	if r := os.Getenv("SystemRoot"); r != "" {
		return r
	}
	return `C:\Windows`
}

func guiProcesses() []proc {
	procs, err := listWinGUI()
	if err != nil {
		info("warning: could not list processes to check for the GUI client: %v", err)
		return nil
	}
	return procs
}

// winGUIQuery lists every process and filters by name, rather than
// `Get-Process -Name csc_ui,vpnui`: that form fails (exit 1) whenever one of
// the names is not running — always, since 4.x and 5.x never run together —
// even with -ErrorAction SilentlyContinue, and the failure hid a running GUI.
const winGUIQuery = "Get-Process | " +
	"Where-Object { $_.ProcessName -eq 'csc_ui' -or $_.ProcessName -eq 'vpnui' } | " +
	"ForEach-Object { [string]$_.Id + [char]9 + $_.Path }"

func listWinGUI() ([]proc, error) {
	// Absolute path, for the same reason /bin/ps is used on macOS. tasklist
	// does not report executable paths, which the directory rule needs.
	ps := filepath.Join(systemRoot(), `System32\WindowsPowerShell\v1.0\powershell.exe`)
	out, err := exec.Command(ps, "-NoProfile", "-NonInteractive", "-Command",
		winGUIQuery).Output()
	if err != nil {
		return nil, err
	}
	return parseWinGUIProcs(string(out)), nil
}

// killProc terminates the process. There is no graceful step: closing the
// GUI's window only hides it in the notification area, where it keeps the
// client API. The GUI runs as the logged-in user, so no privileges are needed.
func killProc(pid int) error {
	if pid <= 0 {
		return errors.New("killProc: pid must be positive")
	}
	p, err := os.FindProcess(pid) // opens a handle; fails if it is already gone
	if err != nil {
		return nil
	}
	defer p.Release()
	if err := p.Kill(); err != nil {
		return err
	}
	done := make(chan struct{})
	go func() { _, _ = p.Wait(); close(done) }()
	select {
	case <-done:
		return nil
	case <-time.After(3 * time.Second):
		return errors.New("process did not exit after being terminated")
	}
}

// openConsole opens the console directly for a yes/no question: stdin may be
// redirected.
func openConsole() (io.Reader, io.Writer, func(), error) {
	in, err := os.OpenFile("CONIN$", os.O_RDWR, 0)
	if err != nil {
		return nil, nil, nil, err
	}
	out, err := os.OpenFile("CONOUT$", os.O_RDWR, 0)
	if err != nil {
		in.Close()
		return nil, nil, nil, err
	}
	return in, out, func() { in.Close(); out.Close() }, nil
}
