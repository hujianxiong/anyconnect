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
