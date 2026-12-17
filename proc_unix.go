//go:build !windows

package main

// Listing and ending the GUI front end, and the other OS touch points, on macOS
// (and, for vet/build only, other Unix systems).

import (
	"errors"
	"io"
	"os"
	"os/exec"
	"syscall"
	"time"
)

var vpnCandidates = []string{
	"/opt/cisco/secureclient/bin/vpn",
	"/opt/cisco/anyconnect/bin/vpn",
}

// enterKey ends a reply typed into the client's terminal.
const enterKey = "\n"

// checkConfigPerms: Unix permission bits are meaningful, so warn when the
// plaintext config is readable by others.
const checkConfigPerms = true

func isExecutable(fi os.FileInfo) bool { return fi.Mode()&0o111 != 0 }

func guiProcesses() []proc {
	// Absolute path: a PATH that lacks or shadows `ps` would otherwise silently
	// degrade the GUI check to "none found".
	out, err := exec.Command("/bin/ps", "-Ao", "pid,comm").Output()
	if err != nil {
		info("warning: could not list processes to check for the GUI client: %v", err)
		return nil
	}
	return parseGUIProcs(string(out))
}

// killProc asks the process to quit, then insists. syscall.Kill is used rather
// than pkill so there is no pattern matching that could select the wrong
// process. The GUI runs as the logged-in user, so no privileges are needed.
func killProc(pid int) error {
	if pid <= 0 {
		return errors.New("killProc: pid must be positive")
	}
	if err := syscall.Kill(pid, syscall.SIGTERM); err != nil {
		return err
	}
	for i := 0; i < 30; i++ { // up to ~3s
		time.Sleep(100 * time.Millisecond)
		if err := syscall.Kill(pid, 0); err != nil {
			if errors.Is(err, syscall.ESRCH) {
				return nil // it is gone
			}
			// Any other error (e.g. EPERM) means the process still exists, so keep polling
			continue
		}
	}
	return syscall.Kill(pid, syscall.SIGKILL)
}

// openConsole opens the user's terminal for a yes/no question. /dev/tty, not
// stdin: stdin may be redirected.
func openConsole() (io.Reader, io.Writer, func(), error) {
	tty, err := os.OpenFile("/dev/tty", os.O_RDWR, 0)
	if err != nil {
		return nil, nil, nil, err
	}
	return tty, tty, func() { tty.Close() }, nil
}
