package main

// Asking the user a yes/no question.
//
// The question goes to the console itself (openConsole: /dev/tty, or CONIN$ /
// CONOUT$ on Windows) rather than stdin/stdout: stdin may be redirected, and
// the connect path is about to hand a terminal to the child process. Anything
// other than an explicit yes is a no.

import (
	"bufio"
	"fmt"
	"strings"
)

func confirm(question string) bool {
	in, out, closeFn, err := openConsole()
	if err != nil {
		info("cannot ask (no console) — re-run with -y to proceed automatically")
		return false
	}
	defer closeFn()

	fmt.Fprintf(out, "[anyconnect] %s [y/N]: ", question)
	line, err := bufio.NewReader(in).ReadString('\n')
	if err != nil && line == "" {
		return false
	}
	switch strings.ToLower(strings.TrimSpace(line)) {
	case "y", "yes":
		return true
	}
	return false
}
