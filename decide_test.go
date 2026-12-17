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

// A second Username: prompt means the login was rejected and restarted.
// Before, decide recognised nothing and the connect sat until the timeout
// (exit 3) instead of failing as rejected credentials (exit 2).
func TestUsernameRepromptIsFatal(t *testing.T) {
	st := &pstate{}
	p := prof(nil)
	decide("Username: ", p, st)
	decide("Password: ", p, st)
	got, ok := decide("Login failed.\nUsername: [alice]", p, st)
	if !ok || got.line != "" || st.fatal == "" {
		t.Errorf("username re-prompt: line=%q ok=%v fatal=%q; want \"\" / true / non-empty",
			got.line, ok, st.fatal)
	}
}

// A login banner that mentions certificate-ish words must not turn the next
// ordinary prompt into a certificate answer — with tls=true that used to make
// the connect fatal, with tls=false it typed "y" as the username.
func TestCertWordsInABannerDoNotHijackAPrompt(t *testing.T) {
	banner := "Security warning: authorised users only.\nUsername: "
	for _, trusted := range []bool{true, false} {
		st := &pstate{}
		p := prof(func(p *profile) { p.tlsTrusted = trusted })
		got, ok := decide(banner, p, st)
		if !ok || got.line != "alice" || st.fatal != "" {
			t.Errorf("tls=%v: line=%q ok=%v fatal=%q; want alice / true / empty",
				trusted, got.line, ok, st.fatal)
		}
	}
}

// The cert warning may sit on the line above a bare "[y/n]" question; tls=true
// must still decline it rather than fall through to the generic "y".
func TestCertWarningAboveABareYesNoIsStillDeclined(t *testing.T) {
	st := &pstate{}
	p := prof(func(p *profile) { p.tlsTrusted = true })
	got, ok := decide("Certificate is from an untrusted source.\n[y/n]: ", p, st)
	if !ok || got.line != "n" || st.fatal == "" {
		t.Errorf("line=%q ok=%v fatal=%q; want n / true / non-empty", got.line, ok, st.fatal)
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
