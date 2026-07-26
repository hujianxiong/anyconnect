package main

// Finding and ending the Cisco GUI front end.
//
// The GUI holds an exclusive slot on the client API, which makes `vpn connect`
// fail. Ending it does not drop an established tunnel: the tunnel belongs to
// the root vpnagentd daemon, and the GUI is only a front end.
//
// Selection is by install directory plus an explicit exclusion list, never by
// the GUI's product name, because that name changed between AnyConnect 4.x
// ("Cisco AnyConnect Secure Mobility Client") and Secure Client 5.x ("Cisco
// Secure Client") and may change again. vpnagentd (/opt/cisco/...) and the
// acsockext system extension (/Library/SystemExtensions/...) sit outside the
// matched directory, so they cannot be selected however the list evolves.

import (
	"errors"
	"os/exec"
	"path"
	"strconv"
	"strings"
	"syscall"
	"time"
)

type proc struct {
	pid  int
	path string
}

func (p proc) name() string { return path.Base(p.path) }

const guiAppDir = "/Applications/Cisco/"

// guiExclude are helpers that also live under guiAppDir but are not the GUI
// front end and must be left alone.
var guiExclude = []string{
	"socket filter", "uninstall", "notification", "web browser",
	"vpndownloader", "acwebsecagent",
}

func isGUIProcess(exe string) bool {
	if strings.EqualFold(path.Base(exe), "vpnui") {
		return true
	}
	if !strings.HasPrefix(exe, guiAppDir) {
		return false
	}
	low := strings.ToLower(exe)
	for _, bad := range guiExclude {
		if strings.Contains(low, bad) {
			return false
		}
	}
	return true
}

// parseGUIProcs reads `ps -Ao pid,comm` output. The executable path may contain
// spaces, so everything after the pid is taken as the path. Lines whose first
// field is not a number (the header, blank lines) are skipped. Non-positive pids
// are rejected.
func parseGUIProcs(psOut string) []proc {
	var out []proc
	for _, line := range strings.Split(psOut, "\n") {
		line = strings.TrimSpace(line)
		i := strings.IndexAny(line, " \t")
		if i < 0 {
			continue
		}
		pid, err := strconv.Atoi(line[:i])
		if err != nil {
			continue
		}
		if pid <= 0 {
			continue
		}
		exe := strings.TrimSpace(line[i:])
		if !isGUIProcess(exe) {
			continue
		}
		out = append(out, proc{pid: pid, path: exe})
	}
	return out
}

func guiProcesses() []proc {
	out, err := exec.Command("ps", "-Ao", "pid,comm").Output()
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
