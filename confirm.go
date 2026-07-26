package main

// Asking the user a yes/no question.
//
// The question is read from /dev/tty rather than os.Stdin: stdin may be
// redirected, and the connect path is about to hand a pty to the child
// process. Anything other than an explicit yes is a no.

import (
	"bufio"
	"fmt"
	"os"
	"strings"
)

func confirm(question string) bool {
	tty, err := os.OpenFile("/dev/tty", os.O_RDWR, 0)
	if err != nil {
		info("cannot ask (no controlling terminal) — re-run with -y to proceed automatically")
		return false
	}
	defer tty.Close()

	fmt.Fprintf(tty, "[anyconnect] %s [y/N]: ", question)
	line, err := bufio.NewReader(tty).ReadString('\n')
	if err != nil {
		return false
	}
	switch strings.ToLower(strings.TrimSpace(line)) {
	case "y", "yes":
		return true
	}
	return false
}
