package main

import (
	"errors"
	"io"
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

// captureStdout redirects os.Stdout to a pipe and returns a function that
// restores it and yields everything written. The -v transcript is the only thing
// connect() writes to stdout, so this is how it is inspected.
func captureStdout(t *testing.T) func() string {
	t.Helper()
	return captureStream(t, &os.Stdout)
}

// captureStderr does the same for the diagnostics stream that info() writes to.
func captureStderr(t *testing.T) func() string {
	t.Helper()
	return captureStream(t, &os.Stderr)
}

func captureStream(t *testing.T, target **os.File) func() string {
	t.Helper()
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatalf("os.Pipe: %v", err)
	}
	saved := *target
	*target = w
	restored := false
	restore := func() {
		if !restored {
			*target, restored = saved, true
			_ = w.Close()
		}
	}
	t.Cleanup(restore)

	got := make(chan string, 1)
	go func() {
		b, _ := io.ReadAll(r)
		got <- string(b)
	}()
	return func() string {
		restore()
		s := <-got
		_ = r.Close()
		return s
	}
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

// The Cisco client's own exit code must not be forwarded: `anyconnect
// disconnect` returning 2 would read as "authentication failed" against the
// documented contract, where 2/3/4 belong to connect.
func TestCmdSimpleDoesNotForwardTheClientExitCode(t *testing.T) {
	vpn := fakeVPN(t, "simple", "Connected:vpn.example.com")

	read := captureStdout(t)
	// The fake client exits 2 for an unrecognised subcommand, like the real one.
	code := cmdSimpleWith(vpn, "bogus")
	out := read()

	if code != 1 {
		t.Errorf("cmdSimpleWith(bogus) = %d, want 1 (not the client's own 2)", code)
	}
	// The client's diagnostic must still reach the user.
	if !strings.Contains(out, "usage: vpn") {
		t.Errorf("stdout = %q, want the client's own output printed", out)
	}
}

func TestCmdSimpleReturnsZeroOnSuccess(t *testing.T) {
	vpn := fakeVPN(t, "simple", "Connected:vpn.example.com")
	read := captureStdout(t)
	code := cmdSimpleWith(vpn, "state")
	out := read()
	if code != 0 {
		t.Errorf("cmdSimpleWith(state) = %d, want 0", code)
	}
	if !strings.Contains(out, "state: Connected") {
		t.Errorf("stdout = %q, want the client's state output", out)
	}
}

func TestUsageListsTheVersionFlag(t *testing.T) {
	if !strings.Contains(usage, "--version") || !strings.Contains(usage, "-V") {
		t.Errorf("usage does not mention --version/-V:\n%s", usage)
	}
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

// The critical regression, end to end: with no `secondpassword` the reply is
// password+OTP, the pty echoes it, and scrub used to destroy the long secret by
// replacing its own password prefix first — printing the live passcode in clear.
func TestConnectVerboseDoesNotLeakTheOneTimePasscode(t *testing.T) {
	vpn := fakeVPN(t, "simple", "Disconnected")

	const seed = "JBSWY3DPEHPK3PXP"
	p, err := newProfile("t", map[string]string{
		"url": "vpn.example.com", "username": "alice", "password": "hunter2",
		"secret": seed, "tls": "true",
	})
	if err != nil {
		t.Fatalf("newProfile: %v", err)
	}
	p.timeout = 20 * time.Second

	savedNow := nowFunc
	nowFunc = func() time.Time { return time.Unix(1_700_000_000, 0) }
	t.Cleanup(func() { nowFunc = savedNow })
	code := totp(seed)

	read := captureStdout(t)
	cerr := connect(vpn, p, true)
	transcript := read()

	if cerr != nil {
		t.Fatalf("connect = %v, want nil", cerr)
	}
	// Without this the test would pass vacuously if the pty never echoed the
	// reply: it proves a secret really did reach the transcript and was masked.
	if !strings.Contains(transcript, "********") {
		t.Fatalf("transcript = %q, want it to contain a masked secret", transcript)
	}
	if strings.Contains(transcript, code) {
		t.Errorf("transcript = %q, want the one-time passcode %s masked", transcript, code)
	}
	if strings.Contains(transcript, "hunter2") {
		t.Errorf("transcript = %q, want the password masked", transcript)
	}
}

// A Secure Client 5.x-shaped report (Connected + "Server Address:", no host
// name) against a profile that names a hostname is *incomparable*, not a
// mismatch. Treating it as a mismatch failed a connection that had genuinely
// succeeded.
func TestConnectAcceptsAnUnconfirmableHost(t *testing.T) {
	vpn := fakeVPN(t, "simple", "Disconnected")
	t.Setenv("FAKEVPN_STATS", "addronly")
	p := testProfile(t, "vpn.example.com", 20*time.Second)
	if err := connect(vpn, p, false); err != nil {
		t.Fatalf("connect = %v, want nil — an unconfirmable host is not a mismatch", err)
	}
}

// An address-only report that *disagrees* with an IP-valued profile url is still
// a definite mismatch: both sides are addresses, so they are comparable.
func TestConnectRejectsAMismatchedAddress(t *testing.T) {
	vpn := fakeVPN(t, "simple", "Disconnected")
	t.Setenv("FAKEVPN_STATS", "addronly")
	p := testProfile(t, "198.51.100.10", 20*time.Second)
	ee := wantExitCode(t, connect(vpn, p, false), 2)
	if !strings.Contains(ee.msg, "203.0.113.9") ||
		!strings.Contains(ee.msg, "198.51.100.10") {
		t.Errorf("message = %q, want it to name both addresses", ee.msg)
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

// A server that restarts the login instead of printing a failure line must be
// reported as rejected credentials promptly, not after the whole timeout.
func TestConnectReportsAUsernameRepromptAsExit2(t *testing.T) {
	vpn := fakeVPN(t, "userloop", "Disconnected")
	p := testProfile(t, "vpn.example.com", 20*time.Second)
	start := time.Now()
	wantExitCode(t, connect(vpn, p, false), 2)
	if d := time.Since(start); d > 10*time.Second {
		t.Errorf("took %s, want the rejection noticed well before the timeout", d)
	}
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
