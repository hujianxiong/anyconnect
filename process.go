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
// Secure Client") and may change again. The one exception is the basename
// `vpnui`, which is the GUI executable itself — and it too is only matched under
// an install directory (/opt/cisco/ or /Applications/Cisco/), never wherever it
// happens to be found on PATH.
//
// The acsockext system extension (/Library/SystemExtensions/...) sits outside
// every matched directory. vpnagentd lives under /opt/cisco/, which the vpnui
// clause does consult, but its basename is not `vpnui`, so it can never be
// selected; the "never kill the daemon" guarantee comes from that plus the
// /Applications/Cisco/ prefix, not from the exclusion list being exhaustive.

import (
	"path"
	"strconv"
	"strings"
)

type proc struct {
	pid  int
	path string
}

func (p proc) name() string { return path.Base(p.path) }

const (
	guiAppDir = "/Applications/Cisco/"
	// guiCLIDir is where the client's own bin/ lives; vpnui ships there.
	guiCLIDir = "/opt/cisco/"
)

// guiExclude are helpers that also live under guiAppDir but are not the GUI
// front end and must be left alone.
var guiExclude = []string{
	"socket filter", "uninstall", "notification", "web browser",
	"vpndownloader", "acwebsecagent",
}

func isGUIProcess(exe string) bool {
	// vpnui is the GUI's own executable name, but only when it is the installed
	// one: a user's ~/bin/vpnui must never be signalled. The realistic path is
	// /opt/cisco/secureclient/bin/vpnui. Note this clause never reaches
	// vpnagentd or acsockext — their basenames are not "vpnui".
	if strings.EqualFold(path.Base(exe), "vpnui") &&
		(strings.HasPrefix(exe, guiCLIDir) || strings.HasPrefix(exe, guiAppDir)) {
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

// --- Windows -----------------------------------------------------------------
//
// The Windows GUI is csc_ui.exe (Secure Client 5.x) or vpnui.exe (AnyConnect
// 4.x). Like on macOS, a name alone is not enough: the executable must sit in a
// Cisco directory under Program Files. The agent service (vpnagent.exe /
// csc_vpnagent.exe) has neither name, so it can never be selected.

var winGUINames = []string{"csc_ui.exe", "vpnui.exe"}

func isWinGUIProcess(exe string) bool {
	low := strings.ToLower(strings.ReplaceAll(exe, "/", `\`))
	base := low[strings.LastIndexByte(low, '\\')+1:]
	named := false
	for _, n := range winGUINames {
		if base == n {
			named = true
		}
	}
	if !named {
		return false
	}
	// <drive>:\Program Files\... or <drive>:\Program Files (x86)\..., and a
	// \Cisco\ directory component somewhere below it.
	return len(low) > 3 && low[1:3] == `:\` &&
		strings.HasPrefix(low[3:], `program files`) &&
		strings.Contains(low, `\cisco\`)
}

// parseWinGUIProcs reads "<pid>\t<path>" lines, as printed by the PowerShell
// query in proc_windows.go. A process whose path could not be read (empty) is
// skipped: without a path the directory rule cannot be applied.
func parseWinGUIProcs(out string) []proc {
	var procs []proc
	for _, line := range strings.Split(out, "\n") {
		pidStr, exe, ok := strings.Cut(strings.TrimSpace(line), "\t")
		if !ok {
			continue
		}
		pid, err := strconv.Atoi(strings.TrimSpace(pidStr))
		if err != nil || pid <= 0 {
			continue
		}
		exe = strings.TrimSpace(exe)
		if exe == "" || !isWinGUIProcess(exe) {
			continue
		}
		procs = append(procs, proc{pid: pid, path: exe})
	}
	return procs
}
