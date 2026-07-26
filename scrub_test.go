package main

import (
	"strings"
	"testing"
)

// The regression: `connect` seeds the mask list with the password and then
// appends the combined password+OTP reply. Replacing in slice order let the
// password consume its own prefix inside the longer secret, leaving the live
// six-digit passcode in the -v transcript.
func TestScrubMasksASecretThatContainsAShorterOne(t *testing.T) {
	secrets := []string{"hunter2", "SEED", "hunter2358462"}
	text := "Password: hunter2358462\r\n"

	got := scrub(text, secrets)

	if strings.Contains(got, "hunter2358462") {
		t.Errorf("scrub = %q, want the combined password+OTP masked", got)
	}
	if strings.Contains(got, "358462") {
		t.Errorf("scrub = %q, want the one-time passcode masked, not just its prefix", got)
	}
}

func TestScrubIsOrderIndependent(t *testing.T) {
	text := "Username: alice\r\nPassword: hunter2358462\r\nsecond: hunter2\r\n"
	orders := [][]string{
		{"hunter2", "SEED", "hunter2358462"},
		{"hunter2358462", "hunter2", "SEED"},
		{"SEED", "hunter2358462", "hunter2"},
		{"hunter2", "hunter2358462", "SEED"},
	}
	want := scrub(text, orders[0])
	for _, o := range orders[1:] {
		if got := scrub(text, o); got != want {
			t.Errorf("scrub with secrets %v = %q, want %q (same as %v)",
				o, got, want, orders[0])
		}
	}
	if strings.Contains(want, "358462") || strings.Contains(want, "hunter2") {
		t.Errorf("scrub = %q, want every secret masked", want)
	}
}

func TestScrubDoesNotMutateTheCallersSlice(t *testing.T) {
	secrets := []string{"hunter2", "SEED", "hunter2358462"}
	scrub("hunter2358462", secrets)
	want := []string{"hunter2", "SEED", "hunter2358462"}
	for i := range want {
		if secrets[i] != want[i] {
			t.Fatalf("secrets = %v after scrub, want %v unchanged", secrets, want)
		}
	}
}

func TestScrubIgnoresEmptySecrets(t *testing.T) {
	// A profile with no `secret` seeds an empty string; masking it would replace
	// between every character.
	if got := scrub("Username: alice", []string{"", ""}); got != "Username: alice" {
		t.Errorf("scrub = %q, want the text untouched", got)
	}
}
