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

func TestClientStateDescribe(t *testing.T) {
	cases := []struct {
		name     string
		st       clientState
		wantDesc string
	}{
		{"host", clientState{connected: true, host: "a.example.com"}, "a.example.com"},
		{"addr-only", clientState{connected: true, serverAddr: "198.51.100.7"}, "198.51.100.7"},
		{"unknown", clientState{connected: true}, "an unknown server"},
	}
	for _, c := range cases {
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

func TestCompareHost(t *testing.T) {
	cases := []struct {
		name string
		url  string
		st   clientState
		want hostVerdict
	}{
		{"exact", "vpn.example.com",
			clientState{connected: true, host: "vpn.example.com"}, hostMatch},
		{"url-has-port", "vpn.example.com:443",
			clientState{connected: true, host: "vpn.example.com"}, hostMatch},
		{"case-and-trailing-dot", "VPN.Example.com",
			clientState{connected: true, host: "vpn.example.com."}, hostMatch},
		{"different-host", "b.example.com",
			clientState{connected: true, host: "a.example.com"}, hostMismatch},
		// A named host is definitive even when an unrelated address is also
		// reported: the name is the stronger signal.
		{"named-host-wins-over-addr", "vpn.example.com",
			clientState{connected: true, host: "vpn.example.com", serverAddr: "198.51.100.10"},
			hostMatch},
		{"url-is-ip-matches-server-addr", "198.51.100.10:443",
			clientState{connected: true, serverAddr: "198.51.100.10"}, hostMatch},
		{"url-is-ip-differs-from-server-addr", "198.51.100.11",
			clientState{connected: true, serverAddr: "198.51.100.10"}, hostMismatch},
		{"nothing-reported", "vpn.example.com",
			clientState{connected: true}, hostUnknown},
		{"empty-url", "", clientState{connected: true, host: "a.example.com"}, hostUnknown},
		// The 5.x shape: Connected plus a Server Address, no "notice: Connected
		// to" line. A hostname cannot be compared with an address without DNS, so
		// this is incomparable — not a mismatch. Calling it a mismatch made
		// connect() fail a successful connection and made preflight tear down a
		// good tunnel on every invocation.
		{"hostname-url-vs-addr-only-is-unknown", "vpn.example.com",
			clientState{connected: true, serverAddr: "198.51.100.10"}, hostUnknown},
		{"5x-fixture-shape", "vpn.example.com",
			parseClientState(stats5xConnected), hostUnknown},
	}
	for _, c := range cases {
		if got := compareHost(c.url, c.st); got != c.want {
			t.Errorf("[%s] compareHost(%q, %+v) = %v, want %v",
				c.name, c.url, c.st, got, c.want)
		}
	}
}
