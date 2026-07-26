package main

import (
	"testing"
	"time"
)

// Offline tests for the prompt-matching state machine — no VPN required.
// Each step feeds one stable prompt to decide() exactly as the connect loop
// would (resetting the buffer after each reply) and asserts the response.

func prof(mut func(*profile)) *profile {
	p := &profile{name: "x", url: "h", username: "alice", password: "pw"}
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

	type step struct{ prompt, want string }
	cases := []struct {
		name  string
		p     *profile
		steps []step
	}{
		{"basic", prof(nil), []step{
			{"Username: ", "alice"},
			{"Password: ", "pw"},
		}},
		{"bracketed-defaults", prof(nil), []step{
			{"Username: [alice]", "alice"},
			{"Password: ", "pw"},
		}},
		{"group-name", prof(func(p *profile) { p.group = "push" }), []step{
			{"Group: ", "push"},
			{"Username: ", "alice"},
			{"Password: ", "pw"},
		}},
		{"group-numbered-menu", prof(func(p *profile) { p.group = "push" }), []step{
			{"0) eng\n1) push\n2) ops\nGroup: ", "1"},
			{"Username: [alice]", "alice"},
			{"Password: ", "pw"},
		}},
		{"group-default", prof(nil), []step{
			{"Group: [eng]", ""},
			{"Username: ", "alice"},
			{"Password: ", "pw"},
		}},
		// secondpassword=true: OTP entered at a separate prompt.
		{"second-password-otp", prof(func(p *profile) {
			p.secret = seed
			p.secondPassword = true
		}), []step{
			{"Username: ", "alice"},
			{"Password: ", "pw"},
			{"Second Password: ", otp},
		}},
		{"challenge-otp", prof(func(p *profile) {
			p.secret = seed
			p.secondPassword = true
		}), []step{
			{"Username: ", "alice"},
			{"Password: ", "pw"},
			{"Answer: ", otp},
		}},
		{"group+creds+otp", prof(func(p *profile) {
			p.group = "push"
			p.secret = seed
			p.secondPassword = true
		}), []step{
			{"0) push\n1) eng\nGroup: ", "0"},
			{"Username: [alice]", "alice"},
			{"Password: ", "pw"},
			{"Second Password: ", otp},
		}},
		// No secondpassword: server validates password+OTP in one field (matrx).
		{"combined-otp", prof(func(p *profile) { p.secret = seed }), []step{
			{"Username: [alice]", "alice"},
			{"Password: ", "pw" + otp},
		}},
		// matrx rejection: after the combined field, another plain Password
		// prompt means rejection — we must NOT resend the OTP, but fail clearly.
		{"combined-otp-rejected", prof(func(p *profile) { p.secret = seed }), []step{
			{"Username: ", "alice"},
			{"Password: ", "pw" + otp},
			{"  >> wrong otp pin\nPassword: ", ""}, // sets st.fatal, no resend
		}},
		{"cert-selfsigned-accept", prof(nil), []step{ // tls=false (default)
			{"WARNING: Untrusted VPN Server Certificate!\nConnect Anyway? [y/n]: ", "y"},
			{"Username: ", "alice"},
		}},
		{"second-password-no-secret", prof(nil), []step{
			{"Username: ", "alice"},
			{"Password: ", "pw"},
			{"Password: ", ""}, // also sets st.fatal
		}},
	}

	for _, c := range cases {
		st := &pstate{}
		for i, s := range c.steps {
			got, _, ok := decide(s.prompt, c.p, st)
			if !ok || got != s.want {
				t.Errorf("[%s] step %d: prompt=%q -> got=%q ok=%v, want %q",
					c.name, i, s.prompt, got, ok, s.want)
			}
		}
	}
}

func TestCertPromptWithTLSTrueIsFatal(t *testing.T) {
	// tls=true means the cert should be valid; an untrusted prompt is anomalous
	// so we decline and mark it fatal.
	st := &pstate{}
	p := prof(func(p *profile) { p.tlsTrusted = true })
	got, _, ok := decide("Untrusted server!\nConnect Anyway? [y/n]: ", p, st)
	if !ok || got != "n" || st.fatal == "" {
		t.Errorf("untrusted+tls=true: got=%q ok=%v fatal=%q; want n / true / non-empty",
			got, ok, st.fatal)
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
