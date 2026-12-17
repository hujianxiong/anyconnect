// Command fakevpn is a fake Cisco client CLI (`vpn` / `vpncli.exe`) for the
// offline tests, written in Go so the same fake runs on macOS and Windows. It
// reproduces the parts of the real client's behaviour that the driver depends
// on: a startup banner that reports the *current* state (the source of the
// false-success bug), interactive Username/Password prompts read from the
// console, and the "notice: Connected to <host>." line that names the server.
//
// FAKEVPN_STATE    path to a file holding "Disconnected" or "Connected:<host>"
// FAKEVPN_SCENARIO which connect behaviour to act out (default: simple)
// FAKEVPN_STATS    "notice" (default) prints the 4.x "notice: Connected to
//
//	<host>." line; "addronly" prints only a Secure Client 5.x
//	style "Server Address:" field, so the host is never named
//
// Two extra subcommands serve process tests: `sleep` runs until killed and
// `exit` exits at once.
package main

import (
	"bufio"
	"fmt"
	"os"
	"strings"
	"time"
)

func current() string {
	b, err := os.ReadFile(os.Getenv("FAKEVPN_STATE"))
	if err != nil {
		return "Disconnected"
	}
	return strings.TrimSpace(string(b))
}

func setState(s string) {
	if err := os.WriteFile(os.Getenv("FAKEVPN_STATE"), []byte(s+"\n"), 0o600); err != nil {
		fmt.Fprintln(os.Stderr, "fakevpn:", err)
		os.Exit(1)
	}
}

func banner() {
	fmt.Println("Cisco AnyConnect Secure Mobility Client (version 4.10.02086) .")
	fmt.Println()
	if strings.HasPrefix(current(), "Connected:") {
		fmt.Println("  >> state: Connected")
	} else {
		fmt.Println("  >> state: Disconnected")
	}
	fmt.Println("  >> registered with local VPN subsystem.")
}

func stats() {
	banner()
	cur := current()
	host, connected := strings.CutPrefix(cur, "Connected:")
	switch {
	case !connected:
		fmt.Print("\n[ Connection Information ]\n\n    Connection State:            Disconnected\n")
	case os.Getenv("FAKEVPN_STATS") == "addronly":
		fmt.Print("\n[ Connection Information ]\n\n    Connection State:            Connected\n" +
			"\n[ Address Information ]\n\n    Server Address:              203.0.113.9\n")
	default:
		fmt.Printf("  >> notice: Connected to %s.\n", host)
		fmt.Print("\n[ Connection Information ]\n\n    Connection State:            Connected\n")
	}
}

func forever() {
	for {
		time.Sleep(time.Second)
	}
}

func main() {
	arg := ""
	if len(os.Args) > 1 {
		arg = os.Args[1]
	}
	switch arg {
	case "sleep":
		forever()
	case "exit":
		return
	case "state":
		if os.Getenv("FAKEVPN_STATE") == "" {
			os.Exit(2)
		}
		banner()
		return
	case "stats":
		stats()
		return
	case "disconnect":
		setState("Disconnected")
		banner()
		return
	case "connect":
	default:
		fmt.Fprintln(os.Stderr, "usage: vpn [state|stats|connect|disconnect]")
		os.Exit(2)
	}

	if len(os.Args) < 3 {
		fmt.Fprintln(os.Stderr, "connect needs a host")
		os.Exit(2)
	}
	host := os.Args[2]
	scenario := os.Getenv("FAKEVPN_SCENARIO")
	if scenario == "" {
		scenario = "simple"
	}
	banner()

	switch scenario {
	case "conflict":
		fmt.Println("  >> error: Connect not available. Another AnyConnect application " +
			"is running or this functionality was not requested by this application.")
		os.Exit(1)
	case "stale-banner":
		// Prints a Connected banner (because the state file says so) but does
		// not connect to anything. This is the regression: the driver used to
		// read the banner as proof of success.
		return
	}

	in := bufio.NewReader(os.Stdin)
	ask := func(prompt string) string {
		fmt.Print(prompt)
		line, _ := in.ReadString('\n')
		return strings.TrimRight(line, "\r\n")
	}

	ask("Username: ")
	if scenario == "userloop" {
		// Rejects the login by restarting it, as some servers do instead of
		// printing a failure line.
		ask("Username: ")
		forever()
	}
	ask("Password: ")

	switch scenario {
	case "wrongpw":
		fmt.Print("\n  >> Login failed.\n")
		os.Exit(1)
	case "hang":
		// Never answers again: exercises the connect timeout and child reaping.
		forever()
	}

	fmt.Println()
	setState("Connected:" + host)
	fmt.Printf("  >> notice: Connected to %s.\n", host)
	fmt.Println("  >> state: Connected")
}
