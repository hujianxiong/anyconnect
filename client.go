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
