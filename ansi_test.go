package main

import (
	"strings"
	"testing"
)

// Shaped like Windows pseudo console output: mode switches and a title first,
// cursor hide/show and erase around text, a cursor-home between lines.
const conptyOut = "\x1b[?9001h\x1b[?1004h\x1b[?25l\x1b[2J\x1b[m\x1b[H" +
	"Cisco Secure Client (version 5.1.2.42) .\r\n\r\n  >> state: Disconnected\x1b[K\r\n" +
	"\x1b]0;C:\\Program Files (x86)\\Cisco\\Cisco Secure Client\\vpncli.exe\x07" +
	"\x1b[?25h\x1b[5;1HUsername: [alice]\x1b[3C"

func TestTermStripperProducesPlainText(t *testing.T) {
	var s termStripper
	got := s.push(conptyOut)
	if strings.ContainsRune(got, 0x1b) || strings.ContainsRune(got, 0x07) {
		t.Fatalf("stripped = %q, still contains control sequences", got)
	}
	if !strings.Contains(got, "state: Disconnected") {
		t.Errorf("stripped = %q, want the state line kept", got)
	}
	// The prompt must end up on its own last line, so decide() can match it.
	if last := lastLine(got); !strings.HasPrefix(last, "Username: [alice]") {
		t.Errorf("last line = %q, want the Username prompt", last)
	}
	st := &pstate{}
	if r, ok := decide(got, prof(nil), st); !ok || r.line != "alice" {
		t.Errorf("decide on stripped output = %q ok=%v, want alice", r.line, ok)
	}
}

// Sequences split across reads must give the same text as one read.
func TestTermStripperHandlesSequencesSplitAcrossChunks(t *testing.T) {
	var whole termStripper
	want := whole.push(conptyOut)
	for i := 0; i <= len(conptyOut); i++ {
		var s termStripper
		got := s.push(conptyOut[:i]) + s.push(conptyOut[i:])
		if got != want {
			t.Fatalf("split at %d: got %q, want %q", i, got, want)
		}
	}
}

func TestTermStripperLeavesPlainOutputAlone(t *testing.T) {
	var s termStripper
	in := "  >> notice: Connected to vpn.example.com.\r\nPassword: "
	if got := s.push(in); got != in {
		t.Errorf("push = %q, want plain text untouched", got)
	}
}

func TestTermStripperDoesNotStallOnAStrayEscape(t *testing.T) {
	var s termStripper
	got := s.push("\x1b]unterminated" + strings.Repeat("x", maxEscape+10))
	if !strings.Contains(got, "unterminated") {
		t.Errorf("an unterminated string sequence held back %d bytes forever", len(s.pending))
	}
}
