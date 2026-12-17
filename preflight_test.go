package main

import (
	"errors"
	"os/exec"
	"strings"
	"testing"
	"time"
)

// fakeEnv records what preflight did so each branch can be asserted.
type fakeEnv struct {
	states        []clientState // consumed one per state() call; last one repeats
	stateCalls    int
	disconnects   int
	disconnectErr []error // consumed one per disconnect() call; nil-padded
	procs         []proc
	guisCalls     int
	killed        []int
	killErr       error
	killErrFor    map[int]error // per-pid override, for partial-failure cases
	confirmReply  bool
	confirmCalls  int
	confirmed     []string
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
		guis: func() []proc {
			f.guisCalls++
			return f.procs
		},
		kill: func(pid int) error {
			if err, ok := f.killErrFor[pid]; ok {
				return err
			}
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
	if f.guisCalls != 0 {
		t.Errorf("guis() called %d times, want 0 — the GUI must not even be "+
			"enumerated when already on the target", f.guisCalls)
	}
}

// The 5.x shape: the client reports only "Server Address:", and the profile also
// names the gateway by IP, so the pair *is* comparable and must compare equal.
// Routing this through the mismatch branch tore down a good tunnel on every
// invocation, breaking the documented idempotence.
func TestPreflightAlreadyOnTargetByAddressSkips(t *testing.T) {
	f := &fakeEnv{states: []clientState{{connected: true, serverAddr: "203.0.113.9"}}}
	skip, err := preflight(tprof("203.0.113.9"), f.env(), false)
	if err != nil {
		t.Fatalf("err = %v, want nil", err)
	}
	if !skip {
		t.Error("skip = false, want true when the reported address is the requested one")
	}
	if f.disconnects != 0 {
		t.Errorf("disconnect called %d times, want 0 — the tunnel must be untouched",
			f.disconnects)
	}
	if f.guisCalls != 0 {
		t.Errorf("guis() called %d times, want 0", f.guisCalls)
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

// Hostname profile, address-only client report: still disconnect (conservative),
// but the reported reason must not claim a different server — nothing was
// compared.
func TestPreflightDisconnectsWhenHostIsIncomparable(t *testing.T) {
	f := &fakeEnv{states: []clientState{{connected: true, serverAddr: "203.0.113.9"}}}
	read := captureStderr(t)
	skip, err := preflight(tprof("new.example.com"), f.env(), false)
	msgs := read()
	if err != nil || skip {
		t.Fatalf("skip=%v err=%v, want false/nil", skip, err)
	}
	if f.disconnects != 1 {
		t.Errorf("disconnect called %d times, want 1", f.disconnects)
	}
	if strings.Contains(msgs, "switch to") {
		t.Errorf("message = %q, want it not to claim a different server — "+
			"nothing comparable was reported", msgs)
	}
	if !strings.Contains(msgs, "did not report a name") {
		t.Errorf("message = %q, want it to say the client reported no comparable name",
			msgs)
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
	if f.confirmCalls != 1 {
		t.Errorf("confirm called %d times, want 1 — the GUI must not be "+
			"prompted for a second time once the recovery path already closed it",
			f.confirmCalls)
	}
	if len(f.killed) != 1 || f.killed[0] != 601 {
		t.Errorf("killed = %v, want [601] — the GUI must not be killed twice",
			f.killed)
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

// killGUI used to return true if *any* kill succeeded. With two GUI processes
// and one failure the survivor still holds the client API, so the caller must be
// told the GUI was not dealt with.
func TestKillGUIReportsFailureWhenOnlySomeKillsSucceed(t *testing.T) {
	const app = guiAppDir + "Cisco Secure Client.app/Contents/MacOS/Cisco Secure Client"
	procs := []proc{{pid: 601, path: app}, {pid: 602, path: app}}
	f := &fakeEnv{
		states:     []clientState{{connected: false}},
		procs:      procs,
		killErrFor: map[int]error{601: errors.New("operation not permitted")},
	}
	if killGUI(procs, f.env(), true) {
		t.Error("killGUI = true, want false when one process could not be ended")
	}
	// The second process must still have been attempted, not short-circuited.
	if len(f.killed) != 1 || f.killed[0] != 602 {
		t.Errorf("killed = %v, want [602] — every process must be attempted", f.killed)
	}
}

func TestKillGUISucceedsWhenEveryKillSucceeds(t *testing.T) {
	const app = guiAppDir + "Cisco Secure Client.app/Contents/MacOS/Cisco Secure Client"
	procs := []proc{{pid: 601, path: app}, {pid: 602, path: app}}
	f := &fakeEnv{states: []clientState{{connected: false}}, procs: procs}
	if !killGUI(procs, f.env(), true) {
		t.Error("killGUI = false, want true when every process was ended")
	}
	if len(f.killed) != 2 {
		t.Errorf("killed = %v, want both pids", f.killed)
	}
}

// The user is approving a signal to a specific executable, so the prompt must
// name the full path, not just the basename.
func TestKillGUIPromptNamesTheFullPath(t *testing.T) {
	const app = guiAppDir + "Cisco Secure Client.app/Contents/MacOS/Cisco Secure Client"
	procs := []proc{{pid: 601, path: app}}
	f := &fakeEnv{states: []clientState{{connected: false}}, procs: procs,
		confirmReply: false}
	killGUI(procs, f.env(), false)
	if f.confirmCalls != 1 {
		t.Fatalf("confirm called %d times, want 1", f.confirmCalls)
	}
	if !strings.Contains(f.confirmed[0], app) {
		t.Errorf("prompt = %q, want it to contain the full path %q", f.confirmed[0], app)
	}
}

func TestWaitOrKillReapsAHungChild(t *testing.T) {
	// The bug this guards: connect() used to call cmd.Wait() on a child that
	// was still sitting at a prompt, so the timeout path blocked forever and
	// the "timed out" message was never printed.
	cmd := exec.Command(fakeBin(t), "sleep")
	if err := cmd.Start(); err != nil {
		t.Fatalf("could not start test child: %v", err)
	}
	done := make(chan struct{})
	go func() { waitOrKill(cmdChild{cmd}, 200*time.Millisecond); close(done) }()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		_ = cmd.Process.Kill()
		t.Fatal("waitOrKill did not return: it blocked on a child that never exits")
	}
}

func TestWaitOrKillReturnsPromptlyForAChildThatExits(t *testing.T) {
	cmd := exec.Command(fakeBin(t), "exit")
	if err := cmd.Start(); err != nil {
		t.Fatalf("could not start test child: %v", err)
	}
	start := time.Now()
	waitOrKill(cmdChild{cmd}, 10*time.Second)
	if elapsed := time.Since(start); elapsed > 5*time.Second {
		t.Errorf("waitOrKill took %v for a child that exits immediately", elapsed)
	}
}
