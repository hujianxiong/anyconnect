# Pre-connect State Handling Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Make `anyconnect <profile>` work when the Cisco GUI client is running and when already connected to a different server, and stop it from ever reporting success without verifying which server it actually landed on.

**Architecture:** Two new pure-parsing modules (`client.go` for client state, `process.go` for GUI process detection) feed a new `preflight()` orchestrator that runs before the pty is spawned. `connect()` stops treating a `successRE` match as success and instead verifies the connected host against the requested one afterwards. All side effects reachable from `preflight` are injected through an `env` struct so every branch is testable offline, and `connect()` itself is tested end-to-end against a fake `vpn` shell script in `testdata/`.

**Tech Stack:** Go 1.21, standard library only. macOS target. `go test ./...`, `go vet ./...`.

## Global Constraints

- **Zero module dependencies.** `go.mod` must contain no `require` directives. Standard library only.
- **Go 1.21** (the `go.mod` floor). Do not use generics-heavy or newer-than-1.21 stdlib APIs. `errors.As`, `strings.Builder`, `os/exec` are all fine.
- **External processes are limited to** the Cisco `vpn` binary and `ps`. Do not shell out to `pkill`, `osascript`, `awk`, `grep`, or Python.
- **`go build ./...` and `go vet ./...` must succeed on non-darwin.** Only the pty implementation may be darwin-only.
- **Every test must pass offline** via `go test ./...`: no VPN, no network, no Cisco client installed. This is a hard requirement, not a preference.
- **Diagnostics go to stderr** via `info()`/`die()`. Only payload (state output, OTP codes, the `-v` dialogue) goes to stdout.
- **Exit codes:** `0` success (including the idempotent already-connected case), `1` config or usage error, `2` authentication or verification failure, `3` timeout, `4` GUI conflict.
- **Never terminate `vpnagentd` or the `acsockext` system extension.** Only the GUI front end under `/Applications/Cisco/` may be ended.
- `nowFunc` is the only clock injection point. Do not add time-based loops that depend on `nowFunc`, because tests pin it to a constant and such a loop would never terminate.

Spec: `docs/superpowers/specs/2026-07-26-preconnect-state-handling-design.md`

---

## File Structure

**New files:**

| File | Responsibility |
|---|---|
| `client.go` | Parse and query what the Cisco client reports about the current tunnel. Pure parsers plus thin `exec` shells. |
| `client_test.go` | Table tests for `parseClientState`, `normalizeHost`, `sameHost`. |
| `process.go` | Detect the GUI front-end process and end it. Pure matcher plus `ps`/`syscall.Kill` shells. |
| `process_test.go` | Table tests for `parseGUIProcs` (including the never-kill-the-daemon assertions) and a real `killProc` test. |
| `confirm.go` | Ask a yes/no question on `/dev/tty`. |
| `preflight.go` | The `env` injection struct and the `preflight`/`killGUI` orchestration. |
| `preflight_test.go` | All `preflight` branches driven by a fake `env`. |
| `profile_test.go` | `parseINI` and `newProfile` validation tests. |
| `connect_test.go` | End-to-end `connect()` tests driven by the fake `vpn` binary. |
| `testdata/fakevpn.sh` | Fake Cisco `vpn` CLI: implements `state`/`stats`/`disconnect`/`connect` with scenario selection via env vars. |
| `pty_other.go` | `//go:build !darwin` stub so the tree builds and vets on any platform. |

**Modified files:**

| File | Change |
|---|---|
| `main.go` | `reply` struct for `decide`; `guiConflictRE`; `waitOrKill`; `connect` returns `error`; post-connect verification; `newProfile` validation with required `tls` and optional `timeout`; `parseBool`; `parseINI` warnings; `-y`/`--force` and `--version` flags; `exitErr`. |
| `decide_test.go` | Migrate to the `reply` signature; add `sensitive` assertions and a `guiConflictRE` test. |
| `install.sh` | Rewrite to build and install the Go binary and seed the correct config path. |
| `build-pkg.sh` | Inject the version via `-ldflags -X main.version=`. |
| `README.md`, `CLAUDE.md`, `config.example.ini` | Document the new behaviour, flags, fields, and exit codes. |

**Deleted files:** `anyconnect.py`, `test_decide.py`

---

## Task 1: Client state parsing and querying

**Files:**
- Create: `client.go`
- Test: `client_test.go`

**Interfaces:**
- Consumes: `run(vpn string, args ...string) (int, string)` from `main.go:492`.
- Produces:
  - `type clientState struct { connected bool; host, serverAddr string }`
  - `func parseClientState(out string) clientState`
  - `func (st clientState) hostKnown() bool`
  - `func (st clientState) describe() string`
  - `func normalizeHost(s string) string`
  - `func sameHost(profileURL string, st clientState) bool`
  - `func queryState(vpn string) clientState`
  - `func waitDisconnected(vpn string, timeout time.Duration) bool`

- [ ] **Step 1: Write the failing test**

Create `client_test.go`:

```go
package main

import "testing"

// Real output captured from AnyConnect 4.10.02086 on macOS.
const stats410Connected = `Cisco AnyConnect Secure Mobility Client (version 4.10.02086) .

Copyright (c) 2004 - 2021 Cisco Systems, Inc.  All Rights Reserved.


  >> state: Connected
  >> registered with local VPN subsystem.
VPN>   >> state: Connected
  >> notice: Connected to asas-vpn.infra.daypop.ai.
VPN>

[ Connection Information ]

    Connection State:            Connected
    Duration:                    22:44:08

[ Address Information ]

    Client Address (IPv4):       10.120.240.159
    Client Address (IPv6):       Not Available
    Server Address:              188.116.30.172
`

// Plausible Secure Client 5.x shape: different product name and no
// "notice: Connected to" line, so only the structured fields are available.
const stats5xConnected = `Cisco Secure Client (version 5.1.2.42) .

  >> registered with local VPN subsystem.

[ Connection Information ]

    Connection State:            Connected

[ Address Information ]

    Server Address:              203.0.113.9
`

const stats410Disconnected = `Cisco AnyConnect Secure Mobility Client (version 4.10.02086) .

  >> state: Disconnected
  >> registered with local VPN subsystem.

[ Connection Information ]

    Connection State:            Disconnected
`

func TestParseClientState(t *testing.T) {
	cases := []struct {
		name           string
		out            string
		wantConnected  bool
		wantHost       string
		wantServerAddr string
	}{
		{"4.10-connected", stats410Connected, true, "asas-vpn.infra.daypop.ai", "188.116.30.172"},
		{"5.x-connected-no-notice", stats5xConnected, true, "", "203.0.113.9"},
		{"4.10-disconnected", stats410Disconnected, false, "", ""},
		{"connected-host-unknown", "  >> state: Connected\n", true, "", ""},
		{"localised-chinese", "  >> 已连接\n", true, "", ""},
		{"server-addr-not-available", "Connection State: Connected\n    Server Address:  Not Available\n", true, "", ""},
		{"empty", "", false, "", ""},
	}
	for _, c := range cases {
		got := parseClientState(c.out)
		if got.connected != c.wantConnected || got.host != c.wantHost ||
			got.serverAddr != c.wantServerAddr {
			t.Errorf("[%s] = %+v, want connected=%v host=%q serverAddr=%q",
				c.name, got, c.wantConnected, c.wantHost, c.wantServerAddr)
		}
	}
}

func TestClientStateHostKnownAndDescribe(t *testing.T) {
	cases := []struct {
		name      string
		st        clientState
		wantKnown bool
		wantDesc  string
	}{
		{"host", clientState{connected: true, host: "a.example.com"}, true, "a.example.com"},
		{"addr-only", clientState{connected: true, serverAddr: "198.51.100.7"}, true, "198.51.100.7"},
		{"unknown", clientState{connected: true}, false, "an unknown server"},
	}
	for _, c := range cases {
		if got := c.st.hostKnown(); got != c.wantKnown {
			t.Errorf("[%s] hostKnown() = %v, want %v", c.name, got, c.wantKnown)
		}
		if got := c.st.describe(); got != c.wantDesc {
			t.Errorf("[%s] describe() = %q, want %q", c.name, got, c.wantDesc)
		}
	}
}

func TestNormalizeHost(t *testing.T) {
	cases := []struct{ in, want string }{
		{"vpn.example.com", "vpn.example.com"},
		{"VPN.Example.COM", "vpn.example.com"},
		{"vpn.example.com:443", "vpn.example.com"},
		{"https://vpn.example.com", "vpn.example.com"},
		{"https://vpn.example.com/group", "vpn.example.com"},
		{"vpn.example.com.", "vpn.example.com"},
		{"  vpn.example.com  ", "vpn.example.com"},
		{"198.51.100.10:443", "198.51.100.10"},
		{"", ""},
	}
	for _, c := range cases {
		if got := normalizeHost(c.in); got != c.want {
			t.Errorf("normalizeHost(%q) = %q, want %q", c.in, got, c.want)
		}
	}
}

func TestSameHost(t *testing.T) {
	cases := []struct {
		name string
		url  string
		st   clientState
		want bool
	}{
		{"exact", "vpn.example.com",
			clientState{connected: true, host: "vpn.example.com"}, true},
		{"url-has-port", "vpn.example.com:443",
			clientState{connected: true, host: "vpn.example.com"}, true},
		{"case-and-trailing-dot", "VPN.Example.com",
			clientState{connected: true, host: "vpn.example.com."}, true},
		{"different-host", "b.example.com",
			clientState{connected: true, host: "a.example.com"}, false},
		{"url-is-ip-matches-server-addr", "198.51.100.10:443",
			clientState{connected: true, serverAddr: "198.51.100.10"}, true},
		{"url-is-ip-differs-from-server-addr", "198.51.100.11",
			clientState{connected: true, serverAddr: "198.51.100.10"}, false},
		{"host-unknown", "vpn.example.com", clientState{connected: true}, false},
		{"empty-url", "", clientState{connected: true, host: "a.example.com"}, false},
		{"hostname-url-does-not-match-ip", "vpn.example.com",
			clientState{connected: true, serverAddr: "198.51.100.10"}, false},
	}
	for _, c := range cases {
		if got := sameHost(c.url, c.st); got != c.want {
			t.Errorf("[%s] sameHost(%q, %+v) = %v, want %v",
				c.name, c.url, c.st, got, c.want)
		}
	}
}
```

- [ ] **Step 2: Run the tests to verify they fail**

Run: `go test ./... -run 'TestParseClientState|TestClientStateHostKnown|TestNormalizeHost|TestSameHost' -v`

Expected: FAIL to build with `undefined: parseClientState`, `undefined: clientState`, `undefined: normalizeHost`, `undefined: sameHost`.

- [ ] **Step 3: Write the implementation**

Create `client.go`:

```go
package main

// Reading what the Cisco client reports about the current tunnel.
//
// The wording of the client's output differs between AnyConnect 4.x and Secure
// Client 5.x, so three mutually redundant signals are read and any one of them
// is enough. A connected tunnel whose host cannot be determined is represented
// explicitly (connected=true, host and serverAddr both empty) rather than being
// collapsed into either "matches" or "does not match": callers must take the
// conservative branch for it.

import (
	"net"
	"regexp"
	"strings"
	"time"
)

type clientState struct {
	connected  bool
	host       string
	serverAddr string
}

var (
	// `vpn state` prints "state: Connected"; `vpn stats` prints
	// "Connection State: Connected". "Disconnected" does not match because
	// "connected" must follow "state:" immediately.
	stateConnectedRE = regexp.MustCompile(`(?i)(connection )?state:[ \t]*connected|已连接`)
	stateHostRE      = regexp.MustCompile(`(?im)notice:\s*connected to\s+(\S+?)\.?\s*$`)
	stateAddrRE      = regexp.MustCompile(`(?im)^\s*Server Address(?: \(IPv4\))?:\s*(.+?)\s*$`)
)

func parseClientState(out string) clientState {
	st := clientState{connected: stateConnectedRE.MatchString(out)}
	if m := stateHostRE.FindStringSubmatch(out); m != nil {
		st.host = strings.ToLower(m[1])
	}
	if m := stateAddrRE.FindStringSubmatch(out); m != nil {
		// Reject "Not Available" and anything that is not an address.
		if v := strings.TrimSpace(m[1]); net.ParseIP(v) != nil {
			st.serverAddr = v
		}
	}
	return st
}

// hostKnown reports whether we could tell which server the client is on.
func (st clientState) hostKnown() bool {
	return st.host != "" || st.serverAddr != ""
}

func (st clientState) describe() string {
	if st.host != "" {
		return st.host
	}
	if st.serverAddr != "" {
		return st.serverAddr
	}
	return "an unknown server"
}

// normalizeHost reduces a profile url or a reported host to a bare hostname:
// no scheme, no port, no path, no trailing dot, lowercased.
func normalizeHost(s string) string {
	s = strings.ToLower(strings.TrimSpace(s))
	s = strings.TrimPrefix(s, "https://")
	s = strings.TrimPrefix(s, "http://")
	if i := strings.IndexByte(s, '/'); i >= 0 {
		s = s[:i]
	}
	if h, _, err := net.SplitHostPort(s); err == nil {
		s = h
	}
	return strings.TrimSuffix(s, ".")
}

// sameHost reports whether the client is on the server the profile names.
func sameHost(profileURL string, st clientState) bool {
	want := normalizeHost(profileURL)
	if want == "" {
		return false
	}
	if st.host != "" && normalizeHost(st.host) == want {
		return true
	}
	// A profile may name the gateway by IP while the client reports only an
	// address; compare those directly. A hostname is never compared against an
	// address, because we cannot resolve one without a network round trip.
	if st.serverAddr != "" && net.ParseIP(want) != nil {
		return st.serverAddr == want
	}
	return false
}

func queryState(vpn string) clientState {
	_, out := run(vpn, "stats")
	return parseClientState(out)
}

// waitDisconnected polls `vpn state` until the tunnel is down. It counts
// iterations rather than consulting a clock: tests pin nowFunc to a constant,
// and a deadline based on it would never be reached.
func waitDisconnected(vpn string, timeout time.Duration) bool {
	const step = 250 * time.Millisecond
	for i := 0; i <= int(timeout/step); i++ {
		if _, out := run(vpn, "state"); !parseClientState(out).connected {
			return true
		}
		time.Sleep(step)
	}
	return false
}
```

- [ ] **Step 4: Run the tests to verify they pass**

Run: `go test ./... -run 'TestParseClientState|TestClientStateHostKnown|TestNormalizeHost|TestSameHost' -v && go vet ./...`

Expected: all PASS, vet clean.

- [ ] **Step 5: Commit**

```bash
git add client.go client_test.go
git commit -m "feat: read the client's current tunnel state and server host"
```

---

## Task 2: GUI process detection and termination

**Files:**
- Create: `process.go`
- Test: `process_test.go`

**Interfaces:**
- Consumes: `info(format string, a ...any)` from `main.go:41`.
- Produces:
  - `type proc struct { pid int; path string }`
  - `func (p proc) name() string`
  - `func isGUIProcess(exe string) bool`
  - `func parseGUIProcs(psOut string) []proc`
  - `func guiProcesses() []proc`
  - `func killProc(pid int) error`

- [ ] **Step 1: Write the failing test**

Create `process_test.go`:

```go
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
`

// The critical guarantee: the daemon and the system extension must never be
// selected for termination. They live outside /Applications/Cisco/, so the
// path rule excludes them structurally.
func TestParseGUIProcsNeverSelectsDaemons(t *testing.T) {
	forbidden := []string{
		"vpnagentd",
		"acsockext",
		"Socket Filter",
		"Uninstall",
		"Notification",
		"launchd",
		"vim",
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
```

- [ ] **Step 2: Run the tests to verify they fail**

Run: `go test ./... -run 'TestParseGUIProcs|TestProcName|TestKillProc' -v`

Expected: FAIL to build with `undefined: parseGUIProcs`, `undefined: proc`, `undefined: killProc`.

- [ ] **Step 3: Write the implementation**

Create `process.go`:

```go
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
	"fmt"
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
// field is not a number (the header, blank lines) are skipped.
func parseGUIProcs(psOut string) []proc {
	var out []proc
	for _, line := range strings.Split(psOut, "\n") {
		line = strings.TrimSpace(line)
		i := strings.IndexAny(line, " \t")
		if i < 0 {
			continue
		}
		pid, err := strconv.Atoi(line[:i])
		// A non-positive pid must never reach syscall.Kill: kill(-1, sig)
		// signals every process the caller may signal, and kill(0, sig)
		// signals our own process group. Real ps never emits one, but this
		// parses external input that feeds a kill syscall.
		if err != nil || pid <= 0 {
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
	// Guarded independently of parseGUIProcs: a future caller may not come
	// through the parser, and the consequence of a negative pid is signalling
	// every process the caller owns.
	if pid <= 0 {
		return fmt.Errorf("refusing to signal pid %d", pid)
	}
	if err := syscall.Kill(pid, syscall.SIGTERM); err != nil {
		return err
	}
	for i := 0; i < 30; i++ { // up to ~3s
		time.Sleep(100 * time.Millisecond)
		// Only ESRCH means the process is gone. EPERM means it is still
		// there but not ours to signal — treating that as success would
		// skip the SIGKILL below and report a kill that never happened.
		if err := syscall.Kill(pid, 0); errors.Is(err, syscall.ESRCH) {
			return nil
		}
	}
	return syscall.Kill(pid, syscall.SIGKILL)
}
```

- [ ] **Step 4: Run the tests to verify they pass**

Run: `go test ./... -run 'TestParseGUIProcs|TestProcName|TestKillProc' -v && go vet ./...`

Expected: all PASS, vet clean.

- [ ] **Step 5: Commit**

```bash
git add process.go process_test.go
git commit -m "feat: detect and end the Cisco GUI front end without touching vpnagentd"
```

---

## Task 3: Terminal confirmation and the non-darwin pty stub

**Files:**
- Create: `confirm.go`
- Create: `pty_other.go`

**Interfaces:**
- Consumes: `info(format string, a ...any)` from `main.go:41`.
- Produces: `func confirm(question string) bool`; a non-darwin `startPTY` with the same signature as `pty_darwin.go`'s.

There is no test for `confirm` — it reads the controlling terminal, which the
test runner does not provide. It is injected as `env.confirm` in Task 6 and
faked there, which is where its callers are tested.

- [ ] **Step 1: Write `confirm.go`**

```go
package main

// Asking the user a yes/no question.
//
// The question is read from /dev/tty rather than os.Stdin: stdin may be
// redirected, and the connect path is about to hand a pty to the child
// process. Anything other than an explicit yes is a no.

import (
	"bufio"
	"fmt"
	"os"
	"strings"
)

func confirm(question string) bool {
	tty, err := os.OpenFile("/dev/tty", os.O_RDWR, 0)
	if err != nil {
		info("cannot ask (no controlling terminal) — re-run with -y to proceed automatically")
		return false
	}
	defer tty.Close()

	fmt.Fprintf(tty, "[anyconnect] %s [y/N]: ", question)
	line, err := bufio.NewReader(tty).ReadString('\n')
	if err != nil {
		return false
	}
	switch strings.ToLower(strings.TrimSpace(line)) {
	case "y", "yes":
		return true
	}
	return false
}
```

- [ ] **Step 2: Write `pty_other.go`**

```go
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
```

- [ ] **Step 3: Verify both platforms build and vet**

Run:
```bash
go vet ./... && go build ./... && GOOS=linux go vet ./... && GOOS=linux go build ./...
```

Expected: all four succeed with no output. Before this task the two `GOOS=linux`
commands failed with `undefined: startPTY`.

- [ ] **Step 4: Run the full test suite**

Run: `go test ./...`

Expected: PASS.

- [ ] **Step 5: Commit**

```bash
git add confirm.go pty_other.go
git commit -m "feat: add tty confirmation and a non-darwin pty stub so the tree vets everywhere"
```

---

## Task 4: Profile validation — required `tls`, optional `timeout`, INI warnings

**Files:**
- Modify: `main.go` (the `profile` struct at :170, `asBool` at :175, `getProfile` at :183, `parseINI` at :123, `connectTimeout` at :37)
- Test: `profile_test.go`

**Interfaces:**
- Consumes: `parseINI`, `config`, `decodeBase32` from `main.go`.
- Produces:
  - `func parseBool(key, s string) (bool, error)`
  - `func newProfile(name string, sec map[string]string) (*profile, error)`
  - `profile` gains a `timeout time.Duration` field
  - `config` gains a `warnings []string` field
  - `const defaultConnectTimeout = 90 * time.Second` replaces `connectTimeout`

- [ ] **Step 1: Write the failing test**

Create `profile_test.go`:

```go
package main

import (
	"strings"
	"testing"
	"time"
)

func TestParseBool(t *testing.T) {
	for _, s := range []string{"1", "true", "TRUE", "yes", "on", " true "} {
		if v, err := parseBool("tls", s); err != nil || !v {
			t.Errorf("parseBool(%q) = %v, %v; want true, nil", s, v, err)
		}
	}
	for _, s := range []string{"0", "false", "FALSE", "no", "off"} {
		if v, err := parseBool("tls", s); err != nil || v {
			t.Errorf("parseBool(%q) = %v, %v; want false, nil", s, v, err)
		}
	}
	for _, s := range []string{"ture", "", "maybe", "2"} {
		if _, err := parseBool("tls", s); err == nil {
			t.Errorf("parseBool(%q) = nil error; want an error", s)
		}
	}
}

func TestNewProfileValidation(t *testing.T) {
	base := map[string]string{
		"url": "vpn.example.com", "username": "alice",
		"password": "pw", "tls": "true",
	}
	with := func(mut func(map[string]string)) map[string]string {
		m := map[string]string{}
		for k, v := range base {
			m[k] = v
		}
		mut(m)
		return m
	}

	cases := []struct {
		name    string
		sec     map[string]string
		wantErr string // substring; "" means success expected
	}{
		{"valid", base, ""},
		{"missing-tls", with(func(m map[string]string) { delete(m, "tls") }), "tls"},
		{"tls-typo", with(func(m map[string]string) { m["tls"] = "ture" }), "not a boolean"},
		{"secondpassword-typo", with(func(m map[string]string) { m["secondpassword"] = "ture" }), "not a boolean"},
		{"missing-url", with(func(m map[string]string) { delete(m, "url") }), "no url"},
		{"missing-username", with(func(m map[string]string) { delete(m, "username") }), "no username"},
		{"bad-secret", with(func(m map[string]string) { m["secret"] = "not!base32" }), "base32"},
		{"timeout-not-a-number", with(func(m map[string]string) { m["timeout"] = "abc" }), "timeout"},
		{"timeout-zero", with(func(m map[string]string) { m["timeout"] = "0" }), "timeout"},
		{"timeout-negative", with(func(m map[string]string) { m["timeout"] = "-5" }), "timeout"},
	}
	for _, c := range cases {
		p, err := newProfile("x", c.sec)
		switch {
		case c.wantErr == "" && err != nil:
			t.Errorf("[%s] unexpected error: %v", c.name, err)
		case c.wantErr == "" && p == nil:
			t.Errorf("[%s] returned a nil profile with no error", c.name)
		case c.wantErr != "" && err == nil:
			t.Errorf("[%s] got no error, want one containing %q", c.name, c.wantErr)
		case c.wantErr != "" && !strings.Contains(err.Error(), c.wantErr):
			t.Errorf("[%s] error = %q, want it to contain %q", c.name, err, c.wantErr)
		}
	}
}

func TestNewProfileDefaultsAndTimeout(t *testing.T) {
	p, err := newProfile("x", map[string]string{
		"url": "vpn.example.com", "username": "alice", "tls": "false",
	})
	if err != nil {
		t.Fatalf("newProfile: %v", err)
	}
	if p.timeout != defaultConnectTimeout {
		t.Errorf("timeout = %v, want the default %v", p.timeout, defaultConnectTimeout)
	}
	if p.tlsTrusted {
		t.Error("tls = false should give tlsTrusted == false")
	}
	if p.secondPassword {
		t.Error("secondpassword absent should give secondPassword == false")
	}

	p, err = newProfile("x", map[string]string{
		"url": "vpn.example.com", "username": "alice", "tls": "true", "timeout": "15",
	})
	if err != nil {
		t.Fatalf("newProfile: %v", err)
	}
	if p.timeout != 15*time.Second {
		t.Errorf("timeout = %v, want 15s", p.timeout)
	}
}

func TestParseINI(t *testing.T) {
	in := `# a comment
; another
[one]
url = vpn.example.com
password = p%ss|wo}rd
TLS = True

[two]
url = other.example.com
`
	cfg, err := parseINI(strings.NewReader(in))
	if err != nil {
		t.Fatalf("parseINI: %v", err)
	}
	if want := []string{"one", "two"}; len(cfg.order) != 2 ||
		cfg.order[0] != want[0] || cfg.order[1] != want[1] {
		t.Errorf("order = %v, want %v", cfg.order, want)
	}
	// Values are kept verbatim after '=' because passwords contain % | }.
	if got := cfg.sections["one"]["password"]; got != "p%ss|wo}rd" {
		t.Errorf("password = %q, want %q", got, "p%ss|wo}rd")
	}
	// Keys are lowercased so `TLS` and `tls` are the same setting.
	if got := cfg.sections["one"]["tls"]; got != "True" {
		t.Errorf("tls = %q, want %q", got, "True")
	}
}

func TestParseINIDuplicateSectionIsAnError(t *testing.T) {
	_, err := parseINI(strings.NewReader("[a]\nurl = x\n[a]\nurl = y\n"))
	if err == nil || !strings.Contains(err.Error(), "duplicate") {
		t.Errorf("err = %v, want a duplicate-section error", err)
	}
}

func TestParseINIWarnsOnLinesWithoutEquals(t *testing.T) {
	cfg, err := parseINI(strings.NewReader("[a]\nurl = x\nthis line has no equals sign\n"))
	if err != nil {
		t.Fatalf("parseINI: %v", err)
	}
	if len(cfg.warnings) != 1 || !strings.Contains(cfg.warnings[0], "3") {
		t.Errorf("warnings = %v, want one warning naming line 3", cfg.warnings)
	}
}

// Locks in the documented behaviour: surrounding whitespace is trimmed, so a
// password cannot carry leading or trailing spaces.
func TestParseINITrimsValueWhitespace(t *testing.T) {
	cfg, err := parseINI(strings.NewReader("[a]\npassword =   spaced   \n"))
	if err != nil {
		t.Fatalf("parseINI: %v", err)
	}
	if got := cfg.sections["a"]["password"]; got != "spaced" {
		t.Errorf("password = %q, want %q", got, "spaced")
	}
}
```

- [ ] **Step 2: Run the tests to verify they fail**

Run: `go test ./... -run 'TestParseBool|TestNewProfile|TestParseINI' -v`

Expected: FAIL to build with `undefined: parseBool`, `undefined: newProfile`, `undefined: defaultConnectTimeout`, and `cfg.warnings` undefined.

- [ ] **Step 3: Replace `connectTimeout` with a default constant**

In `main.go`, replace line 37:

```go
const connectTimeout = 90 * time.Second
```

with:

```go
// defaultConnectTimeout is used when a profile does not set `timeout`.
const defaultConnectTimeout = 90 * time.Second
```

- [ ] **Step 4: Add warnings to `config` and emit them from `parseINI`**

In `main.go`, change the `config` struct (:118):

```go
type config struct {
	order    []string
	sections map[string]map[string]string
	warnings []string
}
```

In `parseINI` (:145), replace:

```go
		eq := strings.IndexByte(s, '=')
		if eq < 0 || cur == "" {
			continue
		}
```

with:

```go
		eq := strings.IndexByte(s, '=')
		if eq < 0 {
			// Silently skipping these hides config typos.
			cfg.warnings = append(cfg.warnings, fmt.Sprintf(
				"line %d has no '=' and was ignored: %q", line, s))
			continue
		}
		if cur == "" {
			cfg.warnings = append(cfg.warnings, fmt.Sprintf(
				"line %d is outside any [profile] section and was ignored: %q", line, s))
			continue
		}
```

In `loadConfig` (:155), print the warnings after a successful parse — insert
before `return cfg`:

```go
	for _, w := range cfg.warnings {
		info("warning: in %s: %s", path, w)
	}
```

- [ ] **Step 5: Add `timeout` to the profile struct and replace `asBool` with `parseBool`**

In `main.go`, change the `profile` struct (:170):

```go
type profile struct {
	name, url, group, username, password, secret string
	tlsTrusted, secondPassword                   bool
	timeout                                      time.Duration
}
```

Replace `asBool` (:175-181) entirely with:

```go
// parseBool is strict: an unrecognised value is an error rather than a silent
// false. `tls` selects whether an untrusted certificate is accepted, so a typo
// there must not quietly turn certificate checking off.
func parseBool(key, s string) (bool, error) {
	switch strings.ToLower(strings.TrimSpace(s)) {
	case "1", "true", "yes", "on":
		return true, nil
	case "0", "false", "no", "off":
		return false, nil
	}
	return false, fmt.Errorf("%s = %q is not a boolean (use true or false)", key, s)
}
```

- [ ] **Step 6: Split `getProfile` into a pure validator plus a dying wrapper**

Replace `getProfile` (:183-210) with:

```go
// newProfile validates one INI section. It returns errors rather than exiting
// so the rules can be tested.
func newProfile(name string, sec map[string]string) (*profile, error) {
	p := &profile{
		name:     name,
		url:      sec["url"],
		group:    sec["group"],
		username: sec["username"],
		password: sec["password"],
		secret:   sec["secret"],
		timeout:  defaultConnectTimeout,
	}
	if p.url == "" {
		return nil, fmt.Errorf("profile [%s] has no url", name)
	}
	if p.username == "" {
		return nil, fmt.Errorf("profile [%s] has no username", name)
	}

	raw, ok := sec["tls"]
	if !ok {
		return nil, fmt.Errorf("profile [%s] has no tls setting — add `tls = true` "+
			"if the server certificate is valid, or `tls = false` to auto-accept "+
			"an untrusted certificate", name)
	}
	v, err := parseBool("tls", raw)
	if err != nil {
		return nil, fmt.Errorf("profile [%s]: %v", name, err)
	}
	p.tlsTrusted = v

	// secondpassword selects a prompt flow rather than a security posture, so
	// its absence is a plain default. An unparseable value is still an error.
	if raw, ok := sec["secondpassword"]; ok {
		v, err := parseBool("secondpassword", raw)
		if err != nil {
			return nil, fmt.Errorf("profile [%s]: %v", name, err)
		}
		p.secondPassword = v
	}

	if raw, ok := sec["timeout"]; ok {
		n, err := strconv.Atoi(strings.TrimSpace(raw))
		if err != nil || n <= 0 {
			return nil, fmt.Errorf("profile [%s]: timeout = %q must be a positive "+
				"number of seconds", name, raw)
		}
		p.timeout = time.Duration(n) * time.Second
	}

	if p.secret != "" {
		if _, err := decodeBase32(p.secret); err != nil {
			return nil, fmt.Errorf("profile [%s] has an invalid base32 secret: %v",
				name, err)
		}
	}
	return p, nil
}

func getProfile(cfg *config, name string) *profile {
	sec, ok := cfg.sections[name]
	if !ok {
		die(1, "no profile [%s]. Available: %s", name, strings.Join(cfg.order, ", "))
	}
	p, err := newProfile(name, sec)
	if err != nil {
		die(1, "%v", err)
	}
	return p
}
```

Add `"strconv"` to the import block in `main.go`.

- [ ] **Step 7: Point `connect` at the per-profile timeout**

In `connect` (:425), replace:

```go
	overall := time.NewTimer(connectTimeout)
```

with:

```go
	overall := time.NewTimer(p.timeout)
```

and at :480 replace `connectTimeout` with `p.timeout`:

```go
		die(3, "timed out after %s. Re-run with -v to see the prompts.", p.timeout)
```

- [ ] **Step 8: Add `tls` to every profile in the bundled template**

`config.example.ini` already sets `tls` in all four profiles, so no change is
needed. Verify with:

```bash
grep -c '^tls' config.example.ini
```

Expected: `4`. If it is not 4, add the missing `tls` lines before continuing —
the embedded template must not produce a profile that fails validation.

- [ ] **Step 9: Run the tests to verify they pass**

Run: `go test ./... -v && go vet ./... && GOOS=linux go build ./...`

Expected: all PASS.

- [ ] **Step 10: Verify the new validation end to end**

```bash
go build -o /tmp/ac-t4 .
printf '[a]\nurl = vpn.example.com\nusername = u\npassword = p\n' > /tmp/ac-notls.ini
ANYCONNECT_CONFIG=/tmp/ac-notls.ini /tmp/ac-t4 otp a; echo "exit=$?"
printf '[b]\nurl = vpn.example.com\nusername = u\npassword = p\ntls = ture\n' > /tmp/ac-typo.ini
ANYCONNECT_CONFIG=/tmp/ac-typo.ini /tmp/ac-t4 otp b; echo "exit=$?"
```

Expected: the first reports the missing `tls` setting and exits 1; the second
reports `tls = "ture" is not a boolean` and exits 1. Previously both silently
meant "accept any certificate".

- [ ] **Step 11: Commit**

```bash
git add main.go profile_test.go
git commit -m "fix: require an explicit tls setting and reject unparseable profile values

An unrecognised or missing tls value silently meant 'auto-accept an untrusted
certificate', so a typo such as 'tls = ture' turned certificate checking off
without a word. Validation now returns errors from a pure newProfile, which
also makes the rules testable, and adds an optional per-profile timeout."
```

---

## Task 5: A `reply` struct so `-v` can mask the live passcode

**Files:**
- Modify: `main.go` (`decide` at :299-378, `connect` at :391-490)
- Modify: `decide_test.go`

**Interfaces:**
- Produces:
  - `type reply struct { line, label string; sensitive bool }`
  - `func decide(buf string, p *profile, st *pstate) (reply, bool)` — replaces the `(string, string, bool)` signature.

- [ ] **Step 1: Rewrite `decide_test.go` against the new signature**

Replace the whole file with:

```go
package main

import (
	"testing"
	"time"
)

// Offline tests for the prompt-matching state machine — no VPN required.
// Each step feeds one stable prompt to decide() exactly as the connect loop
// would (resetting the buffer after each reply) and asserts the response.

func prof(mut func(*profile)) *profile {
	p := &profile{
		name: "x", url: "h", username: "alice", password: "pw",
		timeout: defaultConnectTimeout,
	}
	if mut != nil {
		mut(p)
	}
	return p
}

func TestDecideScenarios(t *testing.T) {
	nowFunc = func() time.Time { return time.Unix(1111111111, 0) }
	t.Cleanup(func() { nowFunc = time.Now })

	const seed = "JBSWY3DPEHPK3PXP"
	otp := totp(seed)
	if otp == "" {
		t.Fatal("totp produced empty code for a valid seed")
	}

	type step struct {
		prompt, want  string
		wantSensitive bool
	}
	cases := []struct {
		name  string
		p     *profile
		steps []step
	}{
		{"basic", prof(nil), []step{
			{"Username: ", "alice", false},
			{"Password: ", "pw", true},
		}},
		{"bracketed-defaults", prof(nil), []step{
			{"Username: [alice]", "alice", false},
			{"Password: ", "pw", true},
		}},
		{"group-name", prof(func(p *profile) { p.group = "push" }), []step{
			{"Group: ", "push", false},
			{"Username: ", "alice", false},
			{"Password: ", "pw", true},
		}},
		{"group-numbered-menu", prof(func(p *profile) { p.group = "push" }), []step{
			{"0) eng\n1) push\n2) ops\nGroup: ", "1", false},
			{"Username: [alice]", "alice", false},
			{"Password: ", "pw", true},
		}},
		{"group-default", prof(nil), []step{
			{"Group: [eng]", "", false},
			{"Username: ", "alice", false},
			{"Password: ", "pw", true},
		}},
		// secondpassword=true: OTP entered at a separate prompt.
		{"second-password-otp", prof(func(p *profile) {
			p.secret = seed
			p.secondPassword = true
		}), []step{
			{"Username: ", "alice", false},
			{"Password: ", "pw", true},
			{"Second Password: ", otp, true},
		}},
		{"challenge-otp", prof(func(p *profile) {
			p.secret = seed
			p.secondPassword = true
		}), []step{
			{"Username: ", "alice", false},
			{"Password: ", "pw", true},
			{"Answer: ", otp, true},
		}},
		{"group+creds+otp", prof(func(p *profile) {
			p.group = "push"
			p.secret = seed
			p.secondPassword = true
		}), []step{
			{"0) push\n1) eng\nGroup: ", "0", false},
			{"Username: [alice]", "alice", false},
			{"Password: ", "pw", true},
			{"Second Password: ", otp, true},
		}},
		// No secondpassword: server validates password+OTP in one field (matrx).
		{"combined-otp", prof(func(p *profile) { p.secret = seed }), []step{
			{"Username: [alice]", "alice", false},
			{"Password: ", "pw" + otp, true},
		}},
		// matrx rejection: after the combined field, another plain Password
		// prompt means rejection — we must NOT resend the OTP, but fail clearly.
		{"combined-otp-rejected", prof(func(p *profile) { p.secret = seed }), []step{
			{"Username: ", "alice", false},
			{"Password: ", "pw" + otp, true},
			{"  >> wrong otp pin\nPassword: ", "", false},
		}},
		{"cert-selfsigned-accept", prof(nil), []step{ // tls=false (default)
			{"WARNING: Untrusted VPN Server Certificate!\nConnect Anyway? [y/n]: ", "y", false},
			{"Username: ", "alice", false},
		}},
		{"second-password-no-secret", prof(nil), []step{
			{"Username: ", "alice", false},
			{"Password: ", "pw", true},
			{"Password: ", "", false},
		}},
	}

	for _, c := range cases {
		st := &pstate{}
		for i, s := range c.steps {
			got, ok := decide(s.prompt, c.p, st)
			if !ok || got.line != s.want {
				t.Errorf("[%s] step %d: prompt=%q -> line=%q ok=%v, want %q",
					c.name, i, s.prompt, got.line, ok, s.want)
			}
			if got.sensitive != s.wantSensitive {
				t.Errorf("[%s] step %d: prompt=%q -> sensitive=%v, want %v",
					c.name, i, s.prompt, got.sensitive, s.wantSensitive)
			}
		}
	}
}

func TestCertPromptWithTLSTrueIsFatal(t *testing.T) {
	// tls=true means the cert should be valid; an untrusted prompt is anomalous
	// so we decline and mark it fatal.
	st := &pstate{}
	p := prof(func(p *profile) { p.tlsTrusted = true })
	got, ok := decide("Untrusted server!\nConnect Anyway? [y/n]: ", p, st)
	if !ok || got.line != "n" || st.fatal == "" {
		t.Errorf("untrusted+tls=true: line=%q ok=%v fatal=%q; want n / true / non-empty",
			got.line, ok, st.fatal)
	}
}

func TestTOTPRFC6238Vector(t *testing.T) {
	// RFC 6238 SHA1 vector: ASCII "12345678901234567890" at T=59 -> 94287082.
	nowFunc = func() time.Time { return time.Unix(59, 0) }
	t.Cleanup(func() { nowFunc = time.Now })
	// base32 of the ASCII key:
	if got := totp("GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ"); got != "287082" {
		t.Errorf("totp RFC6238 = %q, want 287082", got)
	}
}

// The GUI conflict message differs between client generations, so the pattern
// must not depend on the product name.
func TestGUIConflictRE(t *testing.T) {
	match := []string{
		// The real AnyConnect 4.10 string, from libvpnapi.dylib.
		"  >> error: Connect not available. Another AnyConnect application is " +
			"running or this functionality was not requested by this application.",
		// A plausible Secure Client 5.x rewording.
		"Another Secure Client application is running.",
		"connect not available.",
	}
	for _, s := range match {
		if !guiConflictRE.MatchString(s) {
			t.Errorf("guiConflictRE did not match %q", s)
		}
	}
	noMatch := []string{
		"Username: ",
		"  >> notice: Connected to vpn.example.com.",
		"Login failed.",
	}
	for _, s := range noMatch {
		if guiConflictRE.MatchString(s) {
			t.Errorf("guiConflictRE unexpectedly matched %q", s)
		}
	}
}
```

- [ ] **Step 2: Run the tests to verify they fail**

Run: `go test ./... -run 'TestDecide|TestCertPrompt|TestGUIConflict' -v`

Expected: FAIL to build — `decide` returns three values, and `guiConflictRE` is undefined.

- [ ] **Step 3: Add `guiConflictRE` and the `reply` struct**

In `main.go`, add to the regexp `var` block (after `failureRE` at :252):

```go
	// The GUI front end holds an exclusive slot on the client API. The wording
	// names the product ("AnyConnect" in 4.x, "Secure Client" in 5.x), so match
	// only the parts that do not.
	guiConflictRE = regexp.MustCompile(`(?i)connect not available|another .*application is running`)
```

Add above `decide` (before :295):

```go
// reply is what to send in answer to a prompt. sensitive marks replies that
// must never appear in the -v transcript, which includes the passcode
// generated for this session.
type reply struct {
	line      string
	label     string
	sensitive bool
}
```

- [ ] **Step 4: Change `decide` to return a `reply`**

Change the signature and every return in `decide` (:299-378). The full replacement:

```go
// decide returns the reply to the trailing prompt and whether it recognised
// one. Driven by what the server asks (not a fixed order); cert/group/OTP are
// matched before the generic username/password so a specific prompt wins. It
// may set st.fatal. Matches only the last line and tolerates `[default]`.
func decide(buf string, p *profile, st *pstate) (reply, bool) {
	line := lastLine(buf)
	if !promptReady(line) {
		return reply{}, false
	}
	low := strings.ToLower(line)

	// 1. Untrusted server certificate. tls=false means we expect a self-signed
	//    cert and accept the warning; tls=true means the cert should be valid,
	//    so an untrusted prompt is anomalous and we decline.
	if certRE.MatchString(buf) {
		if !p.tlsTrusted {
			return reply{line: "y", label: "accept untrusted certificate (tls=false)"}, true
		}
		st.fatal = "got an untrusted-certificate prompt but tls=true (cert " +
			"should be valid); declined. Set tls=false if you trust this server."
		return reply{line: "n", label: "decline unexpected untrusted certificate"}, true
	}

	// 2. Tunnel group (numbered menu -> index, else name, else default).
	if groupRE.MatchString(low) && !st.groupSent {
		st.groupSent = true
		ans := groupAnswer(buf, p)
		label := "group=default"
		if ans != "" {
			label = "group=" + ans
		}
		return reply{line: ans, label: label}, true
	}

	// 3. Explicit one-time passcode / second password / challenge prompt.
	if otpRE.MatchString(low) {
		if p.secret == "" {
			return reply{label: "otp (none configured)"}, true
		}
		if st.otpSent {
			st.fatal = "OTP was rejected (the server asked for it again)"
			return reply{label: "otp rejected"}, true
		}
		st.otpSent = true
		return reply{line: totp(p.secret), label: "one-time passcode", sensitive: true}, true
	}

	// 4. Username.
	if userRE.MatchString(low) && !st.userSent {
		st.userSent = true
		return reply{line: p.username, label: "username"}, true
	}

	// 5. Password prompt.
	if strings.Contains(low, "password") {
		st.pwCount++
		if st.pwCount == 1 {
			// First password prompt. When the profile has a secret but is NOT
			// marked secondpassword, the server validates password+OTP in this
			// single field (e.g. ocserv "wrong otp pin" setups), so append the
			// code. Otherwise send just the login password.
			if p.secret != "" && !p.secondPassword {
				st.otpSent = true
				return reply{line: p.password + totp(p.secret),
					label: "password + one-time passcode", sensitive: true}, true
			}
			return reply{line: p.password, label: "password", sensitive: true}, true
		}
		// A later password prompt: only the secondpassword flow expects the OTP
		// at a separate prompt; otherwise the server rejected what we sent.
		if p.secret != "" && p.secondPassword && !st.otpSent {
			st.otpSent = true
			return reply{line: totp(p.secret),
				label: "one-time passcode (2nd password prompt)", sensitive: true}, true
		}
		st.fatal = "server re-prompted for a password — credentials or OTP rejected"
		return reply{label: "credentials rejected"}, true
	}

	// 6. Generic yes/no continue.
	if strings.Contains(low, "[y/n]") ||
		strings.HasSuffix(strings.TrimRight(low, " \t\r"), "?") {
		return reply{line: "y", label: "accept prompt"}, true
	}
	return reply{}, false
}
```

- [ ] **Step 5: Update the call site in `connect` to mask sensitive replies**

In `connect` (:450-461), replace the `case <-idle.C:` body:

```go
		case <-idle.C:
			// No output for a moment: the client is likely waiting at a prompt.
			line, label, ok := decide(buf.String(), p, st)
			if ok {
				info("-> %s", label)
				master.WriteString(line + "\n")
				buf.Reset()
				if st.fatal != "" {
					result = "fatal"
					break loop
				}
			}
```

with:

```go
		case <-idle.C:
			// No output for a moment: the client is likely waiting at a prompt.
			r, ok := decide(buf.String(), p, st)
			if ok {
				info("-> %s", r.label)
				if r.sensitive && r.line != "" {
					// The pty echoes what we type, so the code we just
					// generated would otherwise land in the -v transcript.
					secrets = append(secrets, r.line)
				}
				master.WriteString(r.line + "\n")
				buf.Reset()
				if st.fatal != "" {
					result = "fatal"
					break loop
				}
			}
```

- [ ] **Step 6: Run the tests to verify they pass**

Run: `go test ./... -v && go vet ./...`

Expected: all PASS. `TestDecideScenarios` now also asserts that password, password+OTP and OTP replies are marked sensitive while username and group replies are not.

- [ ] **Step 7: Commit**

```bash
git add main.go decide_test.go
git commit -m "fix: mask the generated passcode in -v output

scrub was seeded with the password and the base32 seed. The seed is never
echoed; the six-digit code is. decide now reports whether a reply is
sensitive, so connect can add it to the mask list."
```

---

## Task 6: `preflight` — the pre-connect orchestration

**Files:**
- Create: `preflight.go`
- Test: `preflight_test.go`
- Modify: `main.go` (add `exitErr` and `failf`)

**Interfaces:**
- Consumes: `clientState`, `sameHost`, `queryState`, `waitDisconnected` (Task 1); `proc`, `guiProcesses`, `killProc` (Task 2); `confirm` (Task 3); `run` (`main.go:492`).
- Produces:
  - `type exitErr struct { code int; msg string }` with `func (e *exitErr) Error() string`
  - `func failf(code int, format string, a ...any) error`
  - `type env struct { state func() clientState; disconnect func() error; guis func() []proc; kill func(int) error; confirm func(string) bool }`
  - `func realEnv(vpn string) env`
  - `func preflight(p *profile, e env, force bool) (bool, error)`
  - `func killGUI(procs []proc, e env, force bool) bool`

- [ ] **Step 1: Write the failing test**

Create `preflight_test.go`:

```go
package main

import (
	"errors"
	"strings"
	"testing"
)

// fakeEnv records what preflight did so each branch can be asserted.
type fakeEnv struct {
	states       []clientState // consumed one per state() call; last one repeats
	stateCalls   int
	disconnects  int
	disconnectErr []error // consumed one per disconnect() call; nil-padded
	procs        []proc
	killed       []int
	killErr      error
	confirmReply bool
	confirmCalls int
	confirmed    []string
}

func (f *fakeEnv) env() env {
	return env{
		state: func() clientState {
			// The last entry repeats, so a test that only cares about the
			// first call does not have to pad the slice. `min` is the Go 1.21
			// builtin.
			st := f.states[min(f.stateCalls, len(f.states)-1)]
			f.stateCalls++
			return st
		},
		disconnect: func() error {
			var err error
			if f.disconnects < len(f.disconnectErr) {
				err = f.disconnectErr[f.disconnects]
			}
			f.disconnects++
			return err
		},
		guis: func() []proc { return f.procs },
		kill: func(pid int) error {
			if f.killErr != nil {
				return f.killErr
			}
			f.killed = append(f.killed, pid)
			return nil
		},
		confirm: func(q string) bool {
			f.confirmCalls++
			f.confirmed = append(f.confirmed, q)
			return f.confirmReply
		},
	}
}

func tprof(url string) *profile {
	return &profile{name: "t", url: url, username: "alice", password: "pw",
		timeout: defaultConnectTimeout}
}

func TestPreflightAlreadyOnTargetSkips(t *testing.T) {
	f := &fakeEnv{states: []clientState{{connected: true, host: "vpn.example.com"}}}
	skip, err := preflight(tprof("vpn.example.com"), f.env(), false)
	if err != nil {
		t.Fatalf("err = %v, want nil", err)
	}
	if !skip {
		t.Error("skip = false, want true when already connected to the target")
	}
	if f.disconnects != 0 {
		t.Errorf("disconnect called %d times, want 0 — it must not drop a good tunnel",
			f.disconnects)
	}
}

func TestPreflightDisconnectsWhenOnAnotherServer(t *testing.T) {
	f := &fakeEnv{states: []clientState{{connected: true, host: "old.example.com"}}}
	skip, err := preflight(tprof("new.example.com"), f.env(), false)
	if err != nil || skip {
		t.Fatalf("skip=%v err=%v, want false/nil", skip, err)
	}
	if f.disconnects != 1 {
		t.Errorf("disconnect called %d times, want 1", f.disconnects)
	}
}

func TestPreflightDisconnectsWhenHostIsUnknown(t *testing.T) {
	// Connected but the client version did not report which server. Assuming
	// a match would be the original bug; assume nothing and switch.
	f := &fakeEnv{states: []clientState{{connected: true}}}
	skip, err := preflight(tprof("new.example.com"), f.env(), false)
	if err != nil || skip {
		t.Fatalf("skip=%v err=%v, want false/nil", skip, err)
	}
	if f.disconnects != 1 {
		t.Errorf("disconnect called %d times, want 1", f.disconnects)
	}
}

func TestPreflightNotConnectedDoesNothing(t *testing.T) {
	f := &fakeEnv{states: []clientState{{connected: false}}}
	skip, err := preflight(tprof("new.example.com"), f.env(), false)
	if err != nil || skip {
		t.Fatalf("skip=%v err=%v, want false/nil", skip, err)
	}
	if f.disconnects != 0 {
		t.Errorf("disconnect called %d times, want 0", f.disconnects)
	}
}

func TestPreflightDisconnectFailureEndsGUIAndRetries(t *testing.T) {
	f := &fakeEnv{
		states:        []clientState{{connected: true, host: "old.example.com"}},
		disconnectErr: []error{errors.New("still connected"), nil},
		procs:         []proc{{pid: 601, path: guiAppDir + "Cisco Secure Client.app/Contents/MacOS/Cisco Secure Client"}},
		confirmReply:  true,
	}
	skip, err := preflight(tprof("new.example.com"), f.env(), false)
	if err != nil || skip {
		t.Fatalf("skip=%v err=%v, want false/nil", skip, err)
	}
	if f.disconnects != 2 {
		t.Errorf("disconnect called %d times, want 2 (initial failure then retry)",
			f.disconnects)
	}
	if len(f.killed) != 1 || f.killed[0] != 601 {
		t.Errorf("killed = %v, want [601]", f.killed)
	}
}

func TestPreflightDisconnectFailureIsFatalWhenItCannotRecover(t *testing.T) {
	f := &fakeEnv{
		states:        []clientState{{connected: true, host: "old.example.com"}},
		disconnectErr: []error{errors.New("still connected")},
	}
	_, err := preflight(tprof("new.example.com"), f.env(), false)
	if err == nil {
		t.Fatal("err = nil, want a failure")
	}
	var ee *exitErr
	if !errors.As(err, &ee) || ee.code != 2 {
		t.Errorf("err = %v, want an exitErr with code 2", err)
	}
}

func TestPreflightPromptsBeforeEndingTheGUI(t *testing.T) {
	f := &fakeEnv{
		states:       []clientState{{connected: false}},
		procs:        []proc{{pid: 601, path: guiAppDir + "Cisco Secure Client.app/Contents/MacOS/Cisco Secure Client"}},
		confirmReply: true,
	}
	if _, err := preflight(tprof("new.example.com"), f.env(), false); err != nil {
		t.Fatalf("err = %v", err)
	}
	if f.confirmCalls != 1 {
		t.Fatalf("confirm called %d times, want 1", f.confirmCalls)
	}
	if !strings.Contains(f.confirmed[0], "Cisco Secure Client") ||
		!strings.Contains(f.confirmed[0], "601") {
		t.Errorf("prompt = %q, want it to name the app and the pid", f.confirmed[0])
	}
	if len(f.killed) != 1 || f.killed[0] != 601 {
		t.Errorf("killed = %v, want [601]", f.killed)
	}
}

func TestPreflightDecliningTheGUIStillProceeds(t *testing.T) {
	// Whether 5.x really enforces exclusion is unverified; if it does not, a
	// declined prompt must not block the connect attempt.
	f := &fakeEnv{
		states:       []clientState{{connected: false}},
		procs:        []proc{{pid: 601, path: guiAppDir + "Cisco Secure Client.app/Contents/MacOS/Cisco Secure Client"}},
		confirmReply: false,
	}
	skip, err := preflight(tprof("new.example.com"), f.env(), false)
	if err != nil || skip {
		t.Fatalf("skip=%v err=%v, want false/nil", skip, err)
	}
	if len(f.killed) != 0 {
		t.Errorf("killed = %v, want nothing killed after declining", f.killed)
	}
}

func TestPreflightForceSkipsTheConfirmation(t *testing.T) {
	f := &fakeEnv{
		states: []clientState{{connected: false}},
		procs:  []proc{{pid: 601, path: guiAppDir + "Cisco Secure Client.app/Contents/MacOS/Cisco Secure Client"}},
	}
	if _, err := preflight(tprof("new.example.com"), f.env(), true); err != nil {
		t.Fatalf("err = %v", err)
	}
	if f.confirmCalls != 0 {
		t.Errorf("confirm called %d times with force=true, want 0", f.confirmCalls)
	}
	if len(f.killed) != 1 || f.killed[0] != 601 {
		t.Errorf("killed = %v, want [601]", f.killed)
	}
}

func TestPreflightNoGUIAsksNothing(t *testing.T) {
	f := &fakeEnv{states: []clientState{{connected: false}}}
	if _, err := preflight(tprof("new.example.com"), f.env(), false); err != nil {
		t.Fatalf("err = %v", err)
	}
	if f.confirmCalls != 0 {
		t.Errorf("confirm called %d times with no GUI running, want 0", f.confirmCalls)
	}
}
```

- [ ] **Step 2: Run the tests to verify they fail**

Run: `go test ./... -run TestPreflight -v`

Expected: FAIL to build with `undefined: preflight`, `undefined: env`, `undefined: exitErr`.

- [ ] **Step 3: Add `exitErr` and `failf` to `main.go`**

Insert after the `die` helper (:48) in `main.go`:

```go
// exitErr carries an exit code out of the connect path so the code can be
// tested. Exit codes: 1 config/usage, 2 authentication or verification,
// 3 timeout, 4 GUI conflict.
type exitErr struct {
	code int
	msg  string
}

func (e *exitErr) Error() string { return e.msg }

func failf(code int, format string, a ...any) error {
	return &exitErr{code: code, msg: fmt.Sprintf(format, a...)}
}
```

- [ ] **Step 4: Write `preflight.go`**

```go
package main

// Bringing the client into a state where connecting can succeed.
//
// Two things stop a connect from working: the tunnel is already up (the client
// then reports its existing state, which used to be mistaken for success), and
// the GUI front end holds an exclusive slot on the client API.
//
// The state check runs first. If we are already on the requested server there
// is nothing to do and the user's GUI is never touched. `vpn state` and
// `vpn stats` are read-only and are not subject to the exclusive slot — the
// client's error is specific to Connect — so querying first is safe even with
// the GUI running.
//
// Every side effect is reached through env so all branches can be tested
// without a VPN, a Cisco client, or a real GUI process.

import (
	"fmt"
	"strings"
	"time"
)

type env struct {
	state      func() clientState
	disconnect func() error
	guis       func() []proc
	kill       func(int) error
	confirm    func(string) bool
}

func realEnv(vpn string) env {
	return env{
		state: func() clientState { return queryState(vpn) },
		disconnect: func() error {
			run(vpn, "disconnect")
			if !waitDisconnected(vpn, 10*time.Second) {
				return fmt.Errorf("still connected after `vpn disconnect`")
			}
			return nil
		},
		guis:    guiProcesses,
		kill:    killProc,
		confirm: confirm,
	}
}

// preflight reports skip=true when we are already connected to p, in which case
// the caller should stop and report success. It returns errors rather than
// exiting so its branches can be tested.
func preflight(p *profile, e env, force bool) (bool, error) {
	cur := e.state()
	guiHandled := false
	if cur.connected {
		if sameHost(p.url, cur) {
			info("already connected to %s.", cur.describe())
			return true, nil
		}
		info("connected to %s — disconnecting to switch to %s", cur.describe(), p.url)
		err := e.disconnect()
		if err != nil {
			// `vpn disconnect` may itself be blocked by the GUI holding the
			// client API. Ending the GUI and retrying once is the recovery.
			if procs := e.guis(); len(procs) > 0 && killGUI(procs, e, force) {
				guiHandled = true
				err = e.disconnect()
			}
		}
		if err != nil {
			return false, failf(2, "could not disconnect from %s: %v",
				cur.describe(), err)
		}
	}

	// Skipped when the recovery path above already closed it: killProc does not
	// confirm death after SIGKILL, so `ps` may still list a dying process and
	// we would prompt and kill a second time in one invocation.
	if !guiHandled {
		if procs := e.guis(); len(procs) > 0 {
			if !killGUI(procs, e, force) {
				// Whether 5.x really enforces exclusion is unverified. If it does
				// not, refusing to try would be wrong; a real conflict is caught
				// by guiConflictRE with a clear message instead.
				info("continuing anyway — the connect may fail while the GUI holds " +
					"the client API")
			}
		}
	}
	return false, nil
}

// killGUI reports whether the GUI front end was ended.
func killGUI(procs []proc, e env, force bool) bool {
	names := make([]string, 0, len(procs))
	for _, pr := range procs {
		names = append(names, fmt.Sprintf("%s (pid %d)", pr.name(), pr.pid))
	}
	if !force && !e.confirm(fmt.Sprintf(
		"the Cisco GUI client is running (%s) and will block the CLI. "+
			"Close it and continue?", strings.Join(names, ", "))) {
		return false
	}
	ended := false
	for _, pr := range procs {
		if err := e.kill(pr.pid); err != nil {
			info("could not close %s (pid %d): %v", pr.name(), pr.pid, err)
			continue
		}
		info("closed %s (pid %d)", pr.name(), pr.pid)
		ended = true
	}
	return ended
}
```

- [ ] **Step 5: Run the tests to verify they pass**

Run: `go test ./... -v && go vet ./...`

Expected: all PASS.

- [ ] **Step 6: Commit**

```bash
git add preflight.go preflight_test.go main.go
git commit -m "feat: add preflight so a live tunnel or a running GUI no longer breaks connect

Already on the requested server exits successfully without touching the
tunnel; on a different one (or one the client will not name) it disconnects
first; a running GUI front end prompts to close it. Side effects are injected
so every branch is tested offline."
```

---

## Task 7: `connect` verifies the host instead of trusting the banner

**Files:**
- Modify: `main.go` (`connect` at :391-490, `cmdConnect` at :509, `main` at :570)

**Interfaces:**
- Consumes: `queryState`, `sameHost`, `clientState.describe`, `clientState.hostKnown` (Task 1); `preflight`, `realEnv`, `exitErr`, `failf` (Task 6); `guiConflictRE` (Task 5).
- Produces:
  - `func connect(vpn string, p *profile, verbose bool) error` — replaces the `int`-returning version
  - `func waitOrKill(cmd *exec.Cmd, grace time.Duration)`
  - `func cmdConnect(profileName string, verbose, force bool) int`
  - `isConnected` is deleted; `queryState(vpn).connected` replaces it.

- [ ] **Step 1: Write the failing test**

Append to `preflight_test.go`:

```go
func TestWaitOrKillReapsAHungChild(t *testing.T) {
	// The bug this guards: connect() used to call cmd.Wait() on a child that
	// was still sitting at a prompt, so the timeout path blocked forever and
	// the "timed out" message was never printed.
	cmd := exec.Command("/bin/sh", "-c", "sleep 60")
	if err := cmd.Start(); err != nil {
		t.Fatalf("could not start test child: %v", err)
	}
	done := make(chan struct{})
	go func() { waitOrKill(cmd, 200*time.Millisecond); close(done) }()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		_ = cmd.Process.Kill()
		t.Fatal("waitOrKill did not return: it blocked on a child that never exits")
	}
}

func TestWaitOrKillReturnsPromptlyForAChildThatExits(t *testing.T) {
	cmd := exec.Command("/bin/sh", "-c", "exit 0")
	if err := cmd.Start(); err != nil {
		t.Fatalf("could not start test child: %v", err)
	}
	start := time.Now()
	waitOrKill(cmd, 10*time.Second)
	if elapsed := time.Since(start); elapsed > 5*time.Second {
		t.Errorf("waitOrKill took %v for a child that exits immediately", elapsed)
	}
}
```

Add `"os/exec"` and `"time"` to `preflight_test.go`'s imports.

- [ ] **Step 2: Run the test to verify it fails**

Run: `go test ./... -run TestWaitOrKill -v`

Expected: FAIL to build with `undefined: waitOrKill`.

- [ ] **Step 3: Add `waitOrKill`**

In `main.go`, add above `connect` (before :391):

```go
// waitOrKill reaps the child, killing it if it does not exit within grace.
// Without this, a child still sitting at a prompt (the timeout path) makes
// cmd.Wait() block forever and the timeout is never reported. Killing the
// `vpn` CLI does not drop an established tunnel — the tunnel belongs to the
// root vpnagentd daemon — so this is safe on the success path too.
func waitOrKill(cmd *exec.Cmd, grace time.Duration) {
	done := make(chan struct{})
	go func() { _ = cmd.Wait(); close(done) }()
	select {
	case <-done:
	case <-time.After(grace):
		if cmd.Process != nil {
			_ = cmd.Process.Kill()
		}
		<-done
	}
}
```

- [ ] **Step 4: Rework `connect` to return an error and verify the host**

Replace `connect`'s signature, the two terminal-marker checks, and the whole
tail after the loop. The signature (:391) becomes:

```go
func connect(vpn string, p *profile, verbose bool) error {
```

Replace the `die` on startup failure (:397-399) with:

```go
	master, cmd, err := startPTY(vpn, "connect", p.url)
	if err != nil {
		return failf(1, "could not start vpn: %v", err)
	}
```

In the read branch (:442-449), add the conflict check alongside the existing
markers:

```go
			buf.WriteString(text)
			if guiConflictRE.MatchString(buf.String()) {
				result = "conflict"
				break loop
			}
			if successRE.MatchString(buf.String()) {
				result = "claimed"
				break loop
			}
			if failureRE.MatchString(buf.String()) {
				result = "failed"
				break loop
			}
```

Replace everything from `_ = cmd.Wait()` (:469) to the end of the function
(:489) with:

```go
	waitOrKill(cmd, 3*time.Second)

	switch result {
	case "conflict":
		return failf(4, "the Cisco GUI client is holding the client API, so the "+
			"CLI cannot connect. Close it, or re-run with -y to let anyconnect "+
			"close it automatically.")
	case "failed":
		return failf(2, "connection failed (check credentials / OTP / server).")
	case "fatal":
		return failf(2, "%s", st.fatal)
	case "timeout":
		return failf(3, "timed out after %s. Re-run with -v to see the prompts.",
			p.timeout)
	}

	// "claimed" (a success marker in the output) and "" (the child exited with
	// no marker) are both unverified. The client prints its *existing* state in
	// its startup banner, so a success marker is not by itself evidence that
	// this attempt did anything. Confirm against the server we are actually on.
	cur := queryState(vpn)
	switch {
	case cur.connected && sameHost(p.url, cur):
		info("connected to %s.", cur.describe())
		return nil
	case cur.connected && !cur.hostKnown():
		info("connected, but this client version did not report the server "+
			"name, so it could not be confirmed as %s.", p.url)
		return nil
	case cur.connected:
		return failf(2, "connected to %s, not the requested %s",
			cur.describe(), p.url)
	default:
		return failf(2, "session ended but not connected (run `anyconnect status`).")
	}
}
```

Delete `isConnected` (:502-505) — `queryState(vpn).connected` replaces it.

Also change `result = "connected"` to nothing: the only assignments now are
`"conflict"`, `"claimed"`, `"failed"`, `"fatal"`, `"timeout"`, and the empty
default. Verify none of the old names survive:

```bash
grep -n '"connected"' main.go
```

Expected: no output.

- [ ] **Step 5: Wire `preflight` into `cmdConnect` and add the `-y` flag**

Replace `cmdConnect` (:509-514):

```go
func cmdConnect(profileName string, verbose, force bool) int {
	vpn := findVPN()
	path := findConfig(true)
	warnIfWorldReadable(path)
	p := getProfile(loadConfig(path), profileName)

	skip, err := preflight(p, realEnv(vpn), force)
	if err == nil && !skip {
		err = connect(vpn, p, verbose)
	}
	if err == nil {
		return 0
	}
	var ee *exitErr
	if errors.As(err, &ee) {
		fmt.Fprintf(os.Stderr, "[anyconnect] error: %s\n", ee.msg)
		return ee.code
	}
	fmt.Fprintf(os.Stderr, "[anyconnect] error: %v\n", err)
	return 1
}
```

Add `"errors"` to the import block in `main.go`.

In `main` (:591-605), extend the `connect` case to parse `-y`/`--force`:

```go
	case "connect":
		verbose, force := false, false
		var name string
		for _, a := range rest {
			switch a {
			case "-v", "--verbose":
				verbose = true
			case "-y", "--yes", "--force":
				force = true
			default:
				name = a
			}
		}
		if name == "" {
			die(1, "connect needs a profile name")
		}
		os.Exit(cmdConnect(name, verbose, force))
```

Add `-y` to the `usage` string (:558-568):

```go
const usage = `anyconnect — auto-connect Cisco Secure Client VPN from a profile

usage:
  anyconnect <profile>        connect (shorthand for: connect <profile>)
  anyconnect connect <profile> [-v] [-y]
      -v  echo the password-masked dialogue
      -y  do not ask before closing a running GUI client
  anyconnect disconnect       drop the active VPN
  anyconnect status           show VPN state
  anyconnect list             list profiles
  anyconnect otp <profile>    print the current one-time passcode
  anyconnect init             create the config from the template

exit codes: 0 ok  1 config/usage  2 auth or verification  3 timeout
            4 the GUI client is holding the client API
`
```

Also add `"-y"`, `"--yes"`, `"--force"` handling to the `known` map? No — those
are flags, not commands, and the bare-profile rewrite at :584 only inspects
`args[0]`. Leave `known` unchanged.

- [ ] **Step 6: Run the tests and both builds**

Run: `go test ./... -v && go vet ./... && GOOS=linux go vet ./... && go build -o /tmp/ac-t7 .`

Expected: all PASS.

- [ ] **Step 7: Verify the usage text and that nothing regressed offline**

```bash
/tmp/ac-t7 --help
printf '[a]\nurl = vpn.example.com\nusername = u\npassword = p\ntls = true\nsecret = JBSWY3DPEHPK3PXP\n' > /tmp/ac-ok.ini
ANYCONNECT_CONFIG=/tmp/ac-ok.ini /tmp/ac-t7 list
ANYCONNECT_CONFIG=/tmp/ac-ok.ini /tmp/ac-t7 otp a
```

Expected: usage shows `-y` and the exit-code table; `list` prints the profile;
`otp` prints six digits.

- [ ] **Step 8: Commit**

```bash
git add main.go preflight_test.go
git commit -m "fix: verify which server we landed on instead of trusting the client's banner

The vpn CLI prints its current state in its startup banner, so successRE
matched 'state: Connected' from a pre-existing tunnel and connect reported
success without authenticating anything. A success marker is now only a
claim; the outcome is decided by comparing the connected host to the
requested one. Also reaps the child before Wait, so the timeout path can no
longer hang, and reports a GUI conflict as exit 4."
```

---

## Task 8: End-to-end `connect` tests against a fake `vpn` binary

**Files:**
- Create: `testdata/fakevpn.sh`
- Test: `connect_test.go`

**Interfaces:**
- Consumes: `connect`, `preflight`, `realEnv`, `exitErr` (Tasks 6-7); `newProfile` (Task 4).
- Produces: no production code. `testdata/` is ignored by the go tool, so the script is never compiled.

`startPTY` takes a binary path, so pointing it at a shell script exercises the
whole driver — pty, idle detection, `decide`, the terminal markers, child
reaping and the post-connect verification — with no VPN and no Cisco client.

- [ ] **Step 1: Write the fake client**

Create `testdata/fakevpn.sh`:

```sh
#!/bin/sh
# A fake Cisco `vpn` CLI for offline tests. It reproduces the parts of the real
# client's behaviour that the driver depends on: a startup banner that reports
# the *current* state (the source of the false-success bug), interactive
# Username/Password prompts on the controlling tty, and the "notice: Connected
# to <host>." line that names the server.
#
# FAKEVPN_STATE    path to a file holding "Disconnected" or "Connected:<host>"
# FAKEVPN_SCENARIO which connect behaviour to act out (default: simple)

set -u
: "${FAKEVPN_STATE:?FAKEVPN_STATE must be set}"
SCENARIO="${FAKEVPN_SCENARIO:-simple}"

current() { cat "$FAKEVPN_STATE" 2>/dev/null || echo Disconnected; }

banner() {
	echo "Cisco AnyConnect Secure Mobility Client (version 4.10.02086) ."
	echo ""
	case "$(current)" in
	Connected:*) echo "  >> state: Connected" ;;
	*)           echo "  >> state: Disconnected" ;;
	esac
	echo "  >> registered with local VPN subsystem."
}

case "${1:-}" in
state)
	banner
	exit 0
	;;
stats)
	banner
	cur=$(current)
	case "$cur" in
	Connected:*)
		echo "  >> notice: Connected to ${cur#Connected:}."
		echo ""
		echo "[ Connection Information ]"
		echo ""
		echo "    Connection State:            Connected"
		;;
	*)
		echo ""
		echo "[ Connection Information ]"
		echo ""
		echo "    Connection State:            Disconnected"
		;;
	esac
	exit 0
	;;
disconnect)
	echo Disconnected > "$FAKEVPN_STATE"
	banner
	exit 0
	;;
connect)
	;;
*)
	echo "usage: vpn [state|stats|connect|disconnect]" >&2
	exit 2
	;;
esac

host="${2:?connect needs a host}"
banner

case "$SCENARIO" in
conflict)
	echo "  >> error: Connect not available. Another AnyConnect application is running or this functionality was not requested by this application."
	exit 1
	;;
stale-banner)
	# Prints a Connected banner (because the state file says so) but does not
	# connect to anything. This is the regression: the driver used to read the
	# banner as proof of success.
	exit 0
	;;
esac

printf 'Username: '
read -r user
printf 'Password: '
read -r pass

case "$SCENARIO" in
wrongpw)
	echo ""
	echo "  >> Login failed."
	exit 1
	;;
hang)
	# Never answers again: exercises the connect timeout and child reaping.
	while : ; do sleep 1; done
	;;
esac

echo ""
echo "Connected:$host" > "$FAKEVPN_STATE"
echo "  >> notice: Connected to $host."
echo "  >> state: Connected"
exit 0
```

Make it executable and confirm git records the bit:

```bash
chmod +x testdata/fakevpn.sh
test -x testdata/fakevpn.sh && echo "executable ok"
```

- [ ] **Step 2: Write the failing test**

Create `connect_test.go`:

```go
package main

import (
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"
)

// fakeVPN prepares the fake client and its state file, and returns the path to
// pass as the `vpn` binary.
func fakeVPN(t *testing.T, scenario, initialState string) string {
	t.Helper()
	if runtime.GOOS != "darwin" {
		t.Skip("startPTY is implemented for darwin only")
	}
	script, err := filepath.Abs("testdata/fakevpn.sh")
	if err != nil {
		t.Fatalf("resolving the fake client: %v", err)
	}
	if fi, err := os.Stat(script); err != nil || fi.Mode()&0o111 == 0 {
		t.Fatalf("%s must exist and be executable (err=%v)", script, err)
	}
	stateFile := filepath.Join(t.TempDir(), "state")
	if err := os.WriteFile(stateFile, []byte(initialState+"\n"), 0o600); err != nil {
		t.Fatalf("writing the fake state file: %v", err)
	}
	t.Setenv("FAKEVPN_STATE", stateFile)
	t.Setenv("FAKEVPN_SCENARIO", scenario)
	return script
}

func testProfile(t *testing.T, url string, timeout time.Duration) *profile {
	t.Helper()
	p, err := newProfile("t", map[string]string{
		"url": url, "username": "alice", "password": "pw", "tls": "true",
	})
	if err != nil {
		t.Fatalf("newProfile: %v", err)
	}
	p.timeout = timeout
	return p
}

func wantExitCode(t *testing.T, err error, code int) *exitErr {
	t.Helper()
	if err == nil {
		t.Fatalf("err = nil, want exit code %d", code)
	}
	var ee *exitErr
	if !errors.As(err, &ee) {
		t.Fatalf("err = %v (%T), want an *exitErr", err, err)
	}
	if ee.code != code {
		t.Fatalf("exit code = %d (%s), want %d", ee.code, ee.msg, code)
	}
	return ee
}

func TestConnectSucceedsFromDisconnected(t *testing.T) {
	vpn := fakeVPN(t, "simple", "Disconnected")
	p := testProfile(t, "vpn.example.com", 20*time.Second)
	if err := connect(vpn, p, false); err != nil {
		t.Fatalf("connect = %v, want nil", err)
	}
	if st := queryState(vpn); !st.connected || st.host != "vpn.example.com" {
		t.Errorf("post-connect state = %+v, want connected to vpn.example.com", st)
	}
}

// The regression. The client's startup banner reports the *existing* tunnel, so
// a run that never authenticated anything used to be reported as success.
func TestConnectDoesNotTrustAConnectedBanner(t *testing.T) {
	vpn := fakeVPN(t, "stale-banner", "Connected:old.example.com")
	p := testProfile(t, "new.example.com", 20*time.Second)
	ee := wantExitCode(t, connect(vpn, p, false), 2)
	if !strings.Contains(ee.msg, "old.example.com") ||
		!strings.Contains(ee.msg, "new.example.com") {
		t.Errorf("message = %q, want it to name both the actual and requested hosts",
			ee.msg)
	}
}

func TestConnectReportsAGUIConflictAsExit4(t *testing.T) {
	vpn := fakeVPN(t, "conflict", "Disconnected")
	p := testProfile(t, "vpn.example.com", 20*time.Second)
	wantExitCode(t, connect(vpn, p, false), 4)
}

func TestConnectReportsRejectedCredentialsAsExit2(t *testing.T) {
	vpn := fakeVPN(t, "wrongpw", "Disconnected")
	p := testProfile(t, "vpn.example.com", 20*time.Second)
	wantExitCode(t, connect(vpn, p, false), 2)
}

// Guards the hang: the child sits at a prompt forever, so before waitOrKill
// this test would never finish.
func TestConnectTimesOutAndReturns(t *testing.T) {
	vpn := fakeVPN(t, "hang", "Disconnected")
	p := testProfile(t, "vpn.example.com", 2*time.Second)
	done := make(chan error, 1)
	go func() { done <- connect(vpn, p, false) }()
	select {
	case err := <-done:
		wantExitCode(t, err, 3)
	case <-time.After(30 * time.Second):
		t.Fatal("connect never returned: the timeout path is still hanging")
	}
}

// preflight + connect together: connected to one server, asked for another.
func TestSwitchingProfilesDisconnectsThenConnects(t *testing.T) {
	vpn := fakeVPN(t, "simple", "Connected:old.example.com")
	p := testProfile(t, "new.example.com", 20*time.Second)

	e := realEnv(vpn)
	e.guis = func() []proc { return nil } // ignore any real GUI on the dev machine

	skip, err := preflight(p, e, true)
	if err != nil {
		t.Fatalf("preflight = %v, want nil", err)
	}
	if skip {
		t.Fatal("skip = true, want false when connected to a different server")
	}
	if err := connect(vpn, p, false); err != nil {
		t.Fatalf("connect = %v, want nil", err)
	}
	if st := queryState(vpn); !st.connected || st.host != "new.example.com" {
		t.Errorf("post-switch state = %+v, want connected to new.example.com", st)
	}
}

// Asking for the profile we are already on must not disturb the tunnel.
func TestConnectingToTheCurrentProfileIsIdempotent(t *testing.T) {
	vpn := fakeVPN(t, "simple", "Connected:vpn.example.com")
	p := testProfile(t, "vpn.example.com", 20*time.Second)

	e := realEnv(vpn)
	e.guis = func() []proc { return nil }

	skip, err := preflight(p, e, true)
	if err != nil {
		t.Fatalf("preflight = %v, want nil", err)
	}
	if !skip {
		t.Fatal("skip = false, want true when already on the requested server")
	}
	if st := queryState(vpn); !st.connected || st.host != "vpn.example.com" {
		t.Errorf("state = %+v, want the tunnel left untouched", st)
	}
}
```

- [ ] **Step 3: Run the tests to verify they fail**

Run: `go test ./... -run 'TestConnect|TestSwitching' -v`

Expected: FAIL — `testdata/fakevpn.sh` was only just created, so if it was not
made executable the tests fail in `fakeVPN` with a clear message. If the script
is in place, the tests must all pass; they are written against the Task 7
implementation, so a failure here means Task 7 is incomplete.

- [ ] **Step 4: Run the whole suite and time it**

Run: `time go test ./... -v`

Expected: all PASS. `TestConnectTimesOutAndReturns` dominates the runtime at
roughly 2-5 seconds; the whole suite should finish well under 60 seconds.

- [ ] **Step 5: Prove the regression test actually catches the old bug**

Temporarily reintroduce the defect to confirm the test is meaningful. In
`main.go`, change the `"claimed"` verification to trust the marker:

```go
	// TEMPORARY - do not commit
	if result == "claimed" {
		info("connected.")
		return nil
	}
```

Run: `go test ./... -run TestConnectDoesNotTrustAConnectedBanner -v`

Expected: FAIL with a message naming `old.example.com`. Then **revert the
temporary change** (`git checkout main.go` would discard Task 7's work if it is
uncommitted — it is committed, so use `git diff` to confirm only this block
differs, then remove it by hand) and re-run to confirm PASS.

- [ ] **Step 6: Commit**

```bash
git add testdata/fakevpn.sh connect_test.go
git commit -m "test: drive connect end-to-end against a fake vpn client

startPTY takes a binary path, so a shell script standing in for the Cisco CLI
exercises the whole driver offline: the pty, idle prompt detection, decide,
the terminal markers, child reaping and the post-connect host check. Covers
the false-success regression, GUI conflict, rejected credentials, the timeout
hang, profile switching and the idempotent case."
```

---

## Task 9: `--version`

**Files:**
- Modify: `main.go` (`main` at :570, the `known` map at :579)
- Modify: `build-pkg.sh` (the two `go build` invocations)

**Interfaces:**
- Produces: `var version = "dev"` in `main.go`.

- [ ] **Step 1: Add the version variable and flag**

In `main.go`, add after the `exampleConfig` embed block (:30):

```go
// version is overwritten at build time via -ldflags "-X main.version=...".
var version = "dev"
```

In `main`, add `"--version"` and `"-V"` to the `known` map:

```go
		known := map[string]bool{
			"connect": true, "disconnect": true, "down": true, "status": true,
			"state": true, "list": true, "otp": true, "init": true,
			"-h": true, "--help": true, "--version": true, "-V": true,
		}
```

and add a case to the switch, before `case "connect":`:

```go
		case "--version", "-V":
			fmt.Println(version)
```

- [ ] **Step 2: Verify the default and an injected value**

```bash
go build -o /tmp/ac-dev . && /tmp/ac-dev --version
go build -ldflags "-X main.version=9.9.9" -o /tmp/ac-ver . && /tmp/ac-ver -V
```

Expected: `dev`, then `9.9.9`.

- [ ] **Step 3: Inject the version in `build-pkg.sh`**

In `build-pkg.sh`, replace the two build lines:

```bash
CGO_ENABLED=0 GOARCH=arm64 go build -trimpath -ldflags "-s -w" \
  -o "$BUILD/anyconnect.arm64" .
CGO_ENABLED=0 GOARCH=amd64 go build -trimpath -ldflags "-s -w" \
  -o "$BUILD/anyconnect.amd64" .
```

with:

```bash
LDFLAGS="-s -w -X main.version=$VERSION"
CGO_ENABLED=0 GOARCH=arm64 go build -trimpath -ldflags "$LDFLAGS" \
  -o "$BUILD/anyconnect.arm64" .
CGO_ENABLED=0 GOARCH=amd64 go build -trimpath -ldflags "$LDFLAGS" \
  -o "$BUILD/anyconnect.amd64" .
```

- [ ] **Step 4: Verify the injection path without building a package**

```bash
VERSION=1.1.0 sh -c 'CGO_ENABLED=0 go build -trimpath \
  -ldflags "-s -w -X main.version=$VERSION" -o /tmp/ac-pkgver . && /tmp/ac-pkgver --version'
```

Expected: `1.1.0`.

- [ ] **Step 5: Run the suite**

Run: `go test ./... && go vet ./...`

Expected: PASS.

- [ ] **Step 6: Commit**

```bash
git add main.go build-pkg.sh
git commit -m "feat: report the build version with --version

The version passed to build-pkg.sh only reached the package metadata, so an
installed binary could not be identified."
```

---

## Task 10: Remove the legacy Python implementation

**Files:**
- Delete: `anyconnect.py`, `test_decide.py`
- Modify: `install.sh`

`install.sh` currently symlinks the *Python* implementation to
`/usr/local/bin/anyconnect` — the same path the `.pkg` installs the Go binary
to — and seeds the template to `~/.config/anyconnect/config.ini`, which the Go
binary never reads.

- [ ] **Step 1: Confirm nothing references the Python files**

```bash
grep -rn "anyconnect.py\|test_decide.py" --include='*.go' --include='*.sh' --include='*.md' --include='*.ini' . | grep -v '^./docs/'
```

Expected: only `install.sh` matches. If anything else does, update it in this
task rather than leaving a dangling reference.

- [ ] **Step 2: Delete them**

```bash
git rm anyconnect.py test_decide.py
```

They remain in history from the initial commit, so this is revertible.

- [ ] **Step 3: Rewrite `install.sh`**

```bash
#!/usr/bin/env bash
# Build and install `anyconnect` from source on macOS. For distribution to
# other Macs use ./build-pkg.sh instead, which produces a signable .pkg.
set -euo pipefail

SRC_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
BIN="/usr/local/bin/anyconnect"
CFG="$HOME/.anyconnectconfig.ini"

if ! command -v go >/dev/null 2>&1; then
  echo "error: Go is required to build from source. Install Go, or use the .pkg" >&2
  echo "       produced by ./build-pkg.sh, which needs no toolchain to install." >&2
  exit 1
fi

echo "Building anyconnect"
VERSION="$(git -C "$SRC_DIR" describe --tags --always --dirty 2>/dev/null || echo dev)"
( cd "$SRC_DIR" && CGO_ENABLED=0 go build -trimpath \
    -ldflags "-s -w -X main.version=$VERSION" -o "$SRC_DIR/anyconnect" . )

echo "Installing $BIN"
if [ -w "$(dirname "$BIN")" ]; then
  install -m 0755 "$SRC_DIR/anyconnect" "$BIN"
else
  echo "(needs sudo to write /usr/local/bin)"
  sudo install -m 0755 "$SRC_DIR/anyconnect" "$BIN"
fi

# Seed the config on first install only; never overwrite real secrets.
# This must be the path the binary actually reads: $ANYCONNECT_CONFIG, then
# ~/.anyconnectconfig.ini, then ./config.ini.
if [ ! -f "$CFG" ]; then
  cp "$SRC_DIR/config.example.ini" "$CFG"
  echo "Created $CFG — edit it with your real passwords/secrets."
fi
chmod 600 "$CFG" 2>/dev/null || true

if [ -x /opt/cisco/secureclient/bin/vpn ] || [ -x /opt/cisco/anyconnect/bin/vpn ]; then
  echo "Cisco Secure Client found."
else
  echo "warning: Cisco Secure Client 'vpn' not found under /opt/cisco — install it first." >&2
fi

echo "Done. Try:  anyconnect list   then   anyconnect <profile>"
```

- [ ] **Step 4: Verify the script is syntactically valid without running it**

```bash
bash -n install.sh && echo "syntax ok"
grep -c 'anyconnect.py' install.sh || echo "no python references"
```

Expected: `syntax ok`, then `no python references` (grep exits 1 on no match).

- [ ] **Step 5: Run the suite**

Run: `go test ./... && go vet ./...`

Expected: PASS — nothing in the Go code referenced the Python files.

- [ ] **Step 6: Commit**

```bash
git add install.sh
git commit -m "chore: remove the legacy Python implementation

install.sh symlinked the Python version to /usr/local/bin/anyconnect, the
same path the .pkg installs the Go binary to, and seeded the template to
~/.config/anyconnect/config.ini, which the Go binary never reads. It now
builds and installs the Go binary and seeds the path the binary looks at."
```

---

## Task 11: Documentation

**Files:**
- Modify: `README.md`, `CLAUDE.md`, `config.example.ini`

- [ ] **Step 1: Update `config.example.ini`**

In the header comment block, add `timeout` to the field list after the
`secondpassword` entry:

```
#   timeout        = seconds to wait for the connection (optional, default 90)
```

and change the `tls` line to record that it is now mandatory:

```
#   tls            = false -> self-signed/untrusted cert: auto-accept the warning
#                    true  -> cert is valid; no warning expected
#                    REQUIRED: there is no default, because guessing here would
#                    mean guessing whether to accept an untrusted certificate
```

- [ ] **Step 2: Update the `README.md` usage and field table**

Replace the usage block:

```bash
anyconnect <profile>        # connect (shorthand for `connect <profile>`)
anyconnect connect <p> -v   # connect, echoing the password-masked dialogue
anyconnect connect <p> -y   # connect, closing a running GUI client without asking
anyconnect disconnect       # drop the active VPN
anyconnect status           # show VPN state
anyconnect list             # list profiles (and which require an OTP)
anyconnect otp <profile>    # print the current 6-digit code (debugging)
anyconnect init             # create the config from the template
anyconnect --version        # print the build version
```

In the profile-fields table, change the `tls` row and add `timeout`:

```
| `tls`            | **required.** `false` = self-signed/untrusted cert → auto-accept the warning; `true` = cert is valid (no warning expected) |
| `timeout`        | seconds to wait for the connection (optional, default 90) |
```

- [ ] **Step 3: Add a behaviour section to `README.md`**

Insert after the "Profile fields" section:

```markdown
## Switching profiles, and the GUI client

`anyconnect <profile>` checks what the client is already doing before it tries
to connect:

- **Already connected to that profile's server** — reports it and exits 0
  without touching the tunnel, so the command is safe to repeat in a script.
- **Connected to a different server** — disconnects, waits for the tunnel to
  drop, then connects to the requested one. No manual `disconnect` needed.
- **The Cisco GUI client is running** — it holds an exclusive slot on the
  client API, so the CLI cannot connect. `anyconnect` offers to close it and
  continue; `-y` skips the question. Closing the GUI does not drop an
  established tunnel, which belongs to the `vpnagentd` daemon. `vpnagentd` and
  the socket-filter system extension are never touched.

Success is decided by comparing the server actually connected to against the
one the profile names — not by matching the client's output, whose wording
differs between AnyConnect 4.x and Secure Client 5.x. If the installed client
does not report the server name, the connection is reported as successful with
a warning that it could not be confirmed.

## Exit codes

| Code | Meaning |
|------|---------|
| `0` | connected (including "already connected") |
| `1` | config or usage error |
| `2` | authentication failed, or the connection could not be verified |
| `3` | timed out |
| `4` | the GUI client is holding the client API |
```

- [ ] **Step 4: Update `CLAUDE.md`**

Replace the "Architecture" file list ("Three Go files in `package main`") with:

```markdown
Files in `package main`:

- **`main.go`** — config discovery/seeding, INI parsing, profile validation,
  TOTP, the `decide()` state machine, the connection driver, and subcommand
  dispatch.
- **`client.go`** — reading what the client reports about the current tunnel:
  `parseClientState` (pure, version-tolerant), `queryState`, `sameHost`,
  `waitDisconnected`.
- **`process.go`** — finding and ending the GUI front end: `parseGUIProcs`
  (pure), `guiProcesses`, `killProc`.
- **`preflight.go`** — the `env` injection struct and `preflight()`, which
  brings the client into a state where connecting can succeed.
- **`confirm.go`** — yes/no prompt read from `/dev/tty`.
- **`pty_darwin.go`** — a minimal pseudo-terminal (`/dev/ptmx` + the darwin
  `TIOCPTYGNAME/GRANT/UNLK` ioctls) using only `syscall`/`unsafe`. This exists
  because the Cisco client reads credentials straight from the controlling tty;
  a plain stdin pipe does not work. It's what `creack/pty` does internally,
  vendored so there are no module dependencies. Build-tagged `//go:build darwin`.
- **`pty_other.go`** — `//go:build !darwin` stub, so `go vet ./...` and
  `go build ./...` work on any platform.
- Tests: `decide_test.go`, `client_test.go`, `process_test.go`,
  `preflight_test.go`, `profile_test.go`, `connect_test.go`, plus
  `testdata/fakevpn.sh`.
```

Add to the "Architecture" prose, after the `decide()` bullets:

```markdown
Before the pty is spawned, `preflight()` (`preflight.go`) reconciles the
client's current state with the request: already on the target → report and
skip; on another server, or on a server the client will not name → disconnect
and wait; GUI front end running → offer to close it (`-y` to skip the ask).
All of its side effects go through the `env` struct so every branch is tested
offline in `preflight_test.go`.

**A `successRE` match is not success.** The `vpn` CLI prints its *existing*
state in its startup banner, so matching `state: Connected` used to report
success for a run that never authenticated. `connect()` now treats a marker as
a claim and decides the outcome by comparing `queryState()`'s host against the
profile url. All loop exits go through `waitOrKill`, so a child still sitting
at a prompt can no longer make `cmd.Wait()` block forever.
```

Add to "Conventions / gotchas":

```markdown
- `tls` is **required** in every profile: `parseBool` rejects unrecognised
  values and `newProfile` rejects a missing `tls`, because the old silent
  default meant "accept any certificate".
- Exit codes are contractual: `0` ok, `1` config/usage, `2` auth or
  verification, `3` timeout, `4` GUI conflict.
- The version is injected with `-ldflags "-X main.version=..."`; an
  uninjected build reports `dev`.
- Never terminate `vpnagentd` or the `acsockext` system extension. `process.go`
  only matches under `/Applications/Cisco/`, which excludes them structurally —
  keep it that way.
- All tests run offline: `go test ./...` needs no VPN and no Cisco client.
  `connect()` is exercised end-to-end against `testdata/fakevpn.sh`, which
  `startPTY` runs in place of the real binary.
```

Update the "Commands" block:

```bash
go test ./...                 # offline: TOTP, decide(), client/process parsers,
                              # preflight branches, and connect() end-to-end
                              # against testdata/fakevpn.sh
go vet ./...                  # clean on darwin and non-darwin
go build -o anyconnect .      # local binary
./build-pkg.sh 1.0.0          # universal arm64+x86_64 binary -> anyconnect-1.0.0.pkg
```

and replace the line claiming only `list`/`otp`/`init` work without the client:

```markdown
`disconnect`/`status` and a real connection need the Cisco client at
`/opt/cisco/secureclient/bin/vpn` (4.x installs to `/opt/cisco/anyconnect/bin/vpn`).
Everything else — `list`, `otp`, `init`, and the whole test suite including
`connect()` — runs without it.
```

- [ ] **Step 5: Check the docs against the code**

```bash
go build -o /tmp/ac-docs . && /tmp/ac-docs --help
grep -n 'timeout' config.example.ini README.md
grep -n 'exit code\|Exit codes' README.md
```

Expected: the usage text and the README agree on the flags; `timeout` is
documented in both files; the exit-code table is present.

- [ ] **Step 6: Full verification**

```bash
go vet ./... && GOOS=linux go vet ./... && go test ./... && ./build-pkg.sh 1.0.2 && \
  ls -la anyconnect-1.0.2.pkg
```

Expected: vet clean on both platforms, all tests pass, and the package builds.
If `build-pkg.sh` cannot run (missing `lipo`/`pkgbuild`), note it and continue —
the remaining steps do not depend on it.

- [ ] **Step 7: Commit**

```bash
git add README.md CLAUDE.md config.example.ini
git commit -m "docs: describe profile switching, GUI handling, exit codes and the new files"
```

---

## Manual verification (requires the real client)

Two things cannot be checked offline. Run these on a machine with the Cisco
client and real profiles, after Task 11.

- [ ] **Connect to a profile you are not on, with the GUI closed.**
  `anyconnect connect <profile> -v` → connects, and the final line names the
  server. Then run the same command again → `already connected to <host>.` and
  exit 0 without a reconnect (`echo $?`).

- [ ] **Switch profiles.** Connected to `a`, run `anyconnect b -v` → it reports
  disconnecting from `a`, then connects to `b`. Confirm with
  `anyconnect status`.

- [ ] **GUI conflict.** Open the Cisco GUI, then `anyconnect <profile>` → it
  names the GUI and its pid and asks. Answer `n` → it says it is continuing
  anyway; if the connect then fails it must exit `4`, not time out. Re-run with
  `-y` → it closes the GUI without asking and connects. Afterwards confirm
  `pgrep -f vpnagentd` still returns a pid: the daemon must have survived.

- [ ] **Whether `vpn disconnect` is blocked by a 5.x GUI.** This decides
  whether `preflight`'s disconnect-retry path is reachable or dead code. With
  the GUI open and a tunnel up, run
  `/opt/cisco/secureclient/bin/vpn disconnect` directly and record whether it
  succeeds. If it always succeeds on every client generation, the retry path in
  `preflight` can be removed in a follow-up; if it fails, the path is load-bearing.

- [ ] **Check the `-v` transcript masks the passcode.** Run
  `anyconnect connect <otp-profile> -v` and confirm no six-digit code appears in
  the output.

---

## Self-Review

**Spec coverage.** Every section of the spec maps to a task:

| Spec section | Task |
|---|---|
| `client.go` — `parseClientState`, `sameHost`, `queryState`, `waitDisconnected` | 1 |
| `process.go` — path-based matching, exclusion list, `killProc` | 2 |
| `confirm.go`, `pty_other.go` | 3 |
| `tls` required, `parseBool`, `timeout` field, `parseINI` warnings | 4 |
| `reply` struct, passcode masking, `guiConflictRE` | 5 |
| `preflight`, `env` injection, disconnect-failure recovery, decline-and-continue | 6 |
| `waitOrKill`, six loop outcomes, post-connect verification gate, exit code 4 | 7 |
| Offline testing of `connect()` (extends the spec, which listed this as untestable) | 8 |
| `--version` and `-ldflags` injection | 9 |
| Delete Python, rewrite `install.sh` | 10 |
| README / CLAUDE.md / config.example.ini | 11 |
| Manual validation of the two unverifiable behaviours | Manual verification section |

Spec phase 0 (`git init`, `.gitignore`) was completed before this plan was
written: commits `eb714e5` and `d93904d`.

One deliberate deviation from the spec: the spec listed `connect()` end-to-end
testing as "explicitly not covered offline". Task 8 covers it with a fake `vpn`
binary, which removes the larger of the two gaps. The remaining gap — whether
`vpn disconnect` is blocked by a 5.x GUI — stays manual, as it is a fact about
the real client rather than about this code.

**Type consistency.** `clientState`, `proc`, `reply`, `env`, `exitErr` are each
defined in exactly one task and used with the same field names afterwards.
`decide` changes signature once, in Task 5, and its only caller is updated in
the same task. `connect` changes signature once, in Task 7, and its only caller
(`cmdConnect`) is updated in the same task. `isConnected` is deleted in Task 7
after its last use is replaced by `queryState(vpn).connected`. `connectTimeout`
becomes `defaultConnectTimeout` in Task 4, and both of its uses in `connect` are
updated in the same task.

**Ordering.** Tasks 1-3 add code without changing behaviour; the suite stays
green throughout, so a problem in Tasks 4-8 can be reverted to a known-good
tree. Task 8's tests depend on Task 7's implementation and will not pass before
it, which its Step 3 states.
