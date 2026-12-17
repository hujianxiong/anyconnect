package main

// Stripping terminal control sequences from the client's output.
//
// The Windows pseudo console does not pass the client's bytes through: it
// renders a screen and sends that as VT output, interleaving escape sequences
// (cursor moves, erase, window title, cursor visibility) with the text. Prompt
// matching and the -v transcript need the plain text. The macOS pty passes
// the client's own output, which has no escapes, so there this is a no-op.
//
// Output arrives in arbitrary chunks, so a sequence may be split across two;
// an incomplete trailing sequence is held back until the next chunk.

import (
	"strconv"
	"strings"
)

type termStripper struct{ pending string }

// maxEscape bounds a held-back sequence. A string sequence (OSC, DCS) with no
// terminator after this many bytes is treated as noise and its ESC dropped,
// so one stray ESC cannot stall the output.
const maxEscape = 4096

func (t *termStripper) push(chunk string) string {
	s := t.pending + chunk
	var b strings.Builder
	i := 0
	for i < len(s) {
		c := s[i]
		if c == 0x1b {
			n, repl, ok := escape(s[i:])
			if !ok {
				break // incomplete: hold the rest back
			}
			b.WriteString(repl)
			i += n
			continue
		}
		// Drop other C0 controls except tab, line feed and carriage return.
		if c < 0x20 && c != '\t' && c != '\n' && c != '\r' {
			i++
			continue
		}
		b.WriteByte(c)
		i++
	}
	t.pending = s[i:]
	return b.String()
}

// escape measures the sequence at the start of s (s[0] is ESC) and returns its
// length, its plain-text replacement, and false if it is not yet complete.
func escape(s string) (int, string, bool) {
	if len(s) < 2 {
		return 0, "", false
	}
	switch s[1] {
	case '[': // CSI: parameters 0x30-0x3F, intermediates 0x20-0x2F, final 0x40-0x7E
		j := 2
		for j < len(s) && s[j] >= 0x20 && s[j] <= 0x3f {
			j++
		}
		if j == len(s) {
			return 0, "", j > maxEscape
		}
		final := s[j]
		if final < 0x40 || final > 0x7e {
			return 1, "", true // malformed: drop the ESC, keep the rest as text
		}
		return j + 1, csiText(final, s[2:j]), true
	case ']', 'P', '_', '^': // string sequences, ended by BEL or ESC \
		for j := 2; j < len(s); j++ {
			if s[j] == 0x07 {
				return j + 1, "", true
			}
			if s[j] == 0x1b && j+1 < len(s) && s[j+1] == '\\' {
				return j + 2, "", true
			}
		}
		if len(s) > maxEscape {
			return 1, "", true
		}
		return 0, "", false
	case '(', ')', '*', '+': // character set designation: one more byte
		if len(s) < 3 {
			return 0, "", false
		}
		return 3, "", true
	}
	return 2, "", true
}

// csiText is the plain text a CSI sequence stands for. Moving the cursor to
// the start of a line (CUP with column 1) separates lines the way a newline
// does; moving it right is spacing the renderer chose not to send as spaces.
// Everything else (colours, erase, cursor visibility) is dropped.
func csiText(final byte, params string) string {
	switch final {
	case 'H', 'f':
		col := "1"
		if _, c, ok := strings.Cut(params, ";"); ok && c != "" {
			col = c
		}
		if col == "1" {
			return "\n"
		}
	case 'C':
		n, err := strconv.Atoi(params)
		if params == "" || err != nil || n < 1 {
			n = 1
		}
		return strings.Repeat(" ", min(n, conColsMax))
	}
	return ""
}

// conColsMax caps the spaces a cursor-forward may expand to.
const conColsMax = 512
