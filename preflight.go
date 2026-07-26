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
		verdict := compareHost(p.url, cur)
		if verdict == hostMatch {
			info("already connected to %s.", cur.describe())
			return true, nil
		}
		if verdict == hostMismatch {
			info("connected to %s — disconnecting to switch to %s", cur.describe(), p.url)
		} else {
			// Incomparable: nothing reported, or only an address while the
			// profile names a hostname. Assuming a match is the original bug, so
			// disconnect — but do not claim it is a different server.
			info("connected, but the client did not report a name that can be "+
				"compared with %s — disconnecting to be sure", p.url)
		}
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
	// confirm death after SIGKILL, so `ps` may still list a dying process and we
	// would prompt and kill a second time.
	if !guiHandled {
		if procs := e.guis(); len(procs) > 0 {
			if !killGUI(procs, e, force) {
				// Whether 5.x really enforces exclusion is unverified. If it
				// does not, refusing to try would be wrong; a real conflict is
				// caught by guiConflictRE with a clear message instead.
				info("continuing anyway — the connect may fail while the GUI holds " +
					"the client API")
			}
		}
	}
	return false, nil
}

// killGUI reports whether *every* GUI process was ended. A partial success is a
// failure: one survivor still holds the client API, and reporting true made the
// caller skip its own sweep and hand the connect a guaranteed exit 4 or timeout.
func killGUI(procs []proc, e env, force bool) bool {
	// The full path, not just the basename: the user is approving a signal to a
	// specific executable and must be able to see which one.
	names := make([]string, 0, len(procs))
	for _, pr := range procs {
		names = append(names, fmt.Sprintf("%s (pid %d)", pr.path, pr.pid))
	}
	if !force && !e.confirm(fmt.Sprintf(
		"the Cisco GUI client is running (%s) and will block the CLI. "+
			"Close it and continue?", strings.Join(names, ", "))) {
		return false
	}
	ended := true
	for _, pr := range procs {
		if err := e.kill(pr.pid); err != nil {
			info("could not close %s (pid %d): %v", pr.path, pr.pid, err)
			ended = false
			continue
		}
		info("closed %s (pid %d)", pr.path, pr.pid)
	}
	return ended
}
