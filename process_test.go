package main

import (
	"os/exec"
	"strings"
	"syscall"
	"testing"
	"time"
)

// Shaped like real `ps -Ao pid,comm` output on macOS, which prints full
// executable paths without truncation.
const psOut = `  PID COMM
    1 /sbin/launchd
  508 /opt/cisco/anyconnect/bin/vpnagentd
  540 /Library/SystemExtensions/DA76187C/com.cisco.anyconnect.macos.acsockext.systemextension/Contents/MacOS/com.cisco.anyconnect.macos.acsockext
  601 /Applications/Cisco/Cisco AnyConnect Secure Mobility Client.app/Contents/MacOS/Cisco AnyConnect Secure Mobility Client
  602 /Applications/Cisco/Cisco AnyConnect Socket Filter.app/Contents/MacOS/Cisco AnyConnect Socket Filter
  603 /Applications/Cisco/Uninstall AnyConnect.app/Contents/MacOS/Uninstall AnyConnect
  604 /opt/cisco/anyconnect/bin/Cisco AnyConnect Secure Mobility Client Notification.app/Contents/MacOS/Notification
  605 /Applications/Cisco/Cisco Secure Client.app/Contents/MacOS/Cisco Secure Client
  606 /Applications/Cisco/Cisco Secure Client - Socket Filter.app/Contents/MacOS/Cisco Secure Client - Socket Filter
  607 /opt/cisco/secureclient/bin/vpnui
  700 /usr/bin/vim
  701 /Users/someone/bin/vpnui
`

// The critical guarantee: the daemon and the system extension must never be
// selected for termination. The system extension lives outside every matched
// directory; the daemon lives under /opt/cisco/, which only `vpnui` is matched
// under, and its basename is not `vpnui`.
func TestParseGUIProcsNeverSelectsDaemons(t *testing.T) {
	forbidden := []string{
		"vpnagentd",
		"acsockext",
		"Socket Filter",
		"Uninstall",
		"Notification",
		"launchd",
		"vim",
		"/Users/", // a user's own vpnui, outside every install directory
	}
	for _, p := range parseGUIProcs(psOut) {
		for _, bad := range forbidden {
			if strings.Contains(p.path, bad) {
				t.Errorf("parseGUIProcs selected %q (pid %d), which contains %q "+
					"and must never be killed", p.path, p.pid, bad)
			}
		}
	}
}

func TestParseGUIProcsSelectsBothClientGenerations(t *testing.T) {
	got := parseGUIProcs(psOut)
	wantPIDs := map[int]bool{601: false, 605: false, 607: false}
	if len(got) != len(wantPIDs) {
		t.Fatalf("parseGUIProcs returned %d procs (%v), want exactly %d",
			len(got), got, len(wantPIDs))
	}
	for _, p := range got {
		if _, ok := wantPIDs[p.pid]; !ok {
			t.Errorf("unexpected pid %d (%s)", p.pid, p.path)
			continue
		}
		wantPIDs[p.pid] = true
	}
	for pid, seen := range wantPIDs {
		if !seen {
			t.Errorf("pid %d was not selected", pid)
		}
	}
}

// A bare `vpnui` basename used to match with no directory constraint at all, so
// a user's own ~/bin/vpnui would have been SIGTERMed then SIGKILLed.
func TestIsGUIProcessRequiresAnInstallDirectory(t *testing.T) {
	cases := []struct {
		exe  string
		want bool
	}{
		{"/opt/cisco/secureclient/bin/vpnui", true},
		{"/opt/cisco/anyconnect/bin/vpnui", true},
		{"/Applications/Cisco/Cisco Secure Client.app/Contents/MacOS/vpnui", true},
		{"/tmp/vpnui", false},
		{"/Users/someone/bin/vpnui", false},
		{"./vpnui", false},
		// The daemon lives under /opt/cisco/ too; only the basename keeps it out.
		{"/opt/cisco/secureclient/bin/vpnagentd", false},
		{"/opt/cisco/anyconnect/bin/vpnagentd", false},
	}
	for _, c := range cases {
		if got := isGUIProcess(c.exe); got != c.want {
			t.Errorf("isGUIProcess(%q) = %v, want %v", c.exe, got, c.want)
		}
	}
}

func TestProcName(t *testing.T) {
	p := proc{pid: 1, path: "/Applications/Cisco/Cisco Secure Client.app/Contents/MacOS/Cisco Secure Client"}
	if got := p.name(); got != "Cisco Secure Client" {
		t.Errorf("name() = %q, want %q", got, "Cisco Secure Client")
	}
}

func TestParseGUIProcsIgnoresJunkLines(t *testing.T) {
	if got := parseGUIProcs("garbage\n\n  PID COMM\nnotanumber /Applications/Cisco/x.app/Contents/MacOS/x\n"); len(got) != 0 {
		t.Errorf("parseGUIProcs on junk = %v, want empty", got)
	}
}

// Fixture for testing non-positive pid rejection.
const psOutWithInvalidPIDs = `  PID COMM
    0 /Applications/Cisco/Cisco Secure Client.app/Contents/MacOS/Cisco Secure Client
   -1 /Applications/Cisco/Cisco Secure Client.app/Contents/MacOS/Cisco Secure Client
  601 /Applications/Cisco/Cisco AnyConnect Secure Mobility Client.app/Contents/MacOS/Cisco AnyConnect Secure Mobility Client
  605 /Applications/Cisco/Cisco Secure Client.app/Contents/MacOS/Cisco Secure Client
`

func TestParseGUIProcsRejectsNonPositivePIDs(t *testing.T) {
	got := parseGUIProcs(psOutWithInvalidPIDs)
	wantPIDs := map[int]bool{601: false, 605: false}
	if len(got) != len(wantPIDs) {
		t.Fatalf("parseGUIProcs returned %d procs (%v), want exactly %d",
			len(got), got, len(wantPIDs))
	}
	for _, p := range got {
		if _, ok := wantPIDs[p.pid]; !ok {
			t.Errorf("unexpected pid %d (%s)", p.pid, p.path)
			continue
		}
		wantPIDs[p.pid] = true
	}
	for pid, seen := range wantPIDs {
		if !seen {
			t.Errorf("pid %d was not selected", pid)
		}
	}
}

// killProc against a real child process — no VPN or Cisco client involved.
func TestKillProcEndsARealProcess(t *testing.T) {
	cmd := exec.Command("/bin/sh", "-c", "sleep 60")
	if err := cmd.Start(); err != nil {
		t.Fatalf("could not start test child: %v", err)
	}
	pid := cmd.Process.Pid
	if err := killProc(pid); err != nil {
		t.Fatalf("killProc(%d) = %v, want nil", pid, err)
	}
	_ = cmd.Wait() // reap, so the pid is not left as a zombie
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		if err := syscall.Kill(pid, 0); err != nil {
			return // gone, as expected
		}
		time.Sleep(50 * time.Millisecond)
	}
	t.Errorf("pid %d is still alive after killProc", pid)
}

func TestKillProcRejectsNonPositivePIDs(t *testing.T) {
	if err := killProc(0); err == nil {
		t.Errorf("killProc(0) = nil, want non-nil error")
	}
	if err := killProc(-1); err == nil {
		t.Errorf("killProc(-1) = nil, want non-nil error")
	}
}
