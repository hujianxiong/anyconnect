package main

import (
	"errors"
	"strings"
	"testing"
)

// fakeEnv records what preflight did so each branch can be asserted.
type fakeEnv struct {
	states        []clientState // consumed one per state() call; last one repeats
	stateCalls    int
	disconnects   int
	disconnectErr []error // consumed one per disconnect() call; nil-padded
	procs         []proc
	killed        []int
	killErr       error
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
			// Mirror a real `ps` listing: a pid that killProc has already
			// ended no longer shows up. Without this, preflight's second,
			// unconditional guis() check (after a disconnect-retry that
			// killed the GUI) would see the same fake proc again and kill it
			// a second time — a fake-fidelity gap, not a preflight bug.
			if len(f.killed) == 0 {
				return f.procs
			}
			dead := make(map[int]bool, len(f.killed))
			for _, pid := range f.killed {
				dead[pid] = true
			}
			var alive []proc
			for _, p := range f.procs {
				if !dead[p.pid] {
					alive = append(alive, p)
				}
			}
			return alive
		},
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
