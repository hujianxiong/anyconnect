package main

// Reading what the Cisco client reports about the current tunnel.
//
// The wording of the client's output differs between AnyConnect 4.x and Secure
// Client 5.x, so three mutually redundant signals are read and any one of them
// is enough. A connected tunnel whose host cannot be determined — nothing
// reported at all, or only an address when the profile names a hostname — is
// represented explicitly by compareHost's hostUnknown rather than being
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

// hostVerdict is the outcome of comparing the profile's url with what the client
// reports. hostUnknown is a first-class answer, not a shade of hostMismatch: a
// hostname cannot be compared with a bare address without resolving one, and
// treating that as a definite mismatch made connect() report a failure for a
// tunnel that had just come up and made preflight tear down a good tunnel on
// every invocation.
type hostVerdict int

const (
	hostMatch hostVerdict = iota
	hostMismatch
	hostUnknown
)

func (v hostVerdict) String() string {
	switch v {
	case hostMatch:
		return "hostMatch"
	case hostMismatch:
		return "hostMismatch"
	default:
		return "hostUnknown"
	}
}

// compareHost reports whether the client is on the server the profile names.
func compareHost(profileURL string, st clientState) hostVerdict {
	want := normalizeHost(profileURL)
	if want == "" {
		return hostUnknown
	}
	// The client named a host, so the comparison is definitive either way.
	if st.host != "" {
		if normalizeHost(st.host) == want {
			return hostMatch
		}
		return hostMismatch
	}
	if st.serverAddr != "" {
		// A profile may name the gateway by IP while the client reports only an
		// address; those compare directly. A hostname is never compared against
		// an address — resolving one would need a network round trip — so that
		// pair is incomparable, which is unknown rather than a mismatch.
		if net.ParseIP(want) != nil {
			if st.serverAddr == want {
				return hostMatch
			}
			return hostMismatch
		}
		return hostUnknown
	}
	return hostUnknown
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
