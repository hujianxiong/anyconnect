//go:build windows

package main

import (
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
	"time"
)

// The regression: `Get-Process -Name csc_ui,vpnui` exits 1 whenever one of the
// names is not running, so with only Secure Client 5.x's csc_ui up the GUI was
// reported as "could not list processes" and never offered for closing.
func TestListWinGUISucceedsWithNoGUIRunning(t *testing.T) {
	if _, err := listWinGUI(); err != nil {
		t.Fatalf("listWinGUI = %v, want no error when no GUI is running", err)
	}
}

// End to end on a real process, for both client generations: a copy of the
// fake client placed where each GUI is installed must be found and ended. CI
// runners are administrators; elsewhere the copy cannot be made and the test
// is skipped.
func TestListWinGUIFindsAndKillsAnInstalledGUI(t *testing.T) {
	root := os.Getenv("ProgramFiles")
	if root == "" {
		t.Skip("ProgramFiles is not set")
	}
	cases := []struct{ name, product, rel string }{
		{"secure client 5.x", "Cisco Secure Client", `UI\csc_ui.exe`},
		{"anyconnect 4.x", "Cisco AnyConnect Secure Mobility Client", `vpnui.exe`},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			// A unique product folder, so a real installed client is never touched.
			dir := filepath.Join(root, "Cisco",
				c.product+" anyconnect-test "+time.Now().Format("150405.000"))
			gui := filepath.Join(dir, c.rel)
			if err := os.MkdirAll(filepath.Dir(gui), 0o755); err != nil {
				t.Skipf("cannot write under %s (not an administrator?): %v", root, err)
			}
			t.Cleanup(func() { os.RemoveAll(dir) })
			copyFile(t, fakeBin(t), gui)

			cmd := exec.Command(gui, "sleep")
			if err := cmd.Start(); err != nil {
				t.Fatalf("starting the fake GUI: %v", err)
			}
			exited := make(chan struct{})
			go func() { _ = cmd.Wait(); close(exited) }()
			t.Cleanup(func() { _ = cmd.Process.Kill(); <-exited })

			procs, err := listWinGUI()
			if err != nil {
				t.Fatalf("listWinGUI = %v", err)
			}
			found := false
			for _, p := range procs {
				if p.pid == cmd.Process.Pid {
					found = true
				}
			}
			if !found {
				t.Fatalf("listWinGUI = %v, want pid %d (%s) among them",
					procs, cmd.Process.Pid, gui)
			}

			if err := killProc(cmd.Process.Pid); err != nil {
				t.Fatalf("killProc = %v", err)
			}
			select {
			case <-exited:
			case <-time.After(5 * time.Second):
				t.Fatal("the fake GUI is still running after killProc")
			}
		})
	}
}

func copyFile(t *testing.T, from, to string) {
	t.Helper()
	src, err := os.Open(from)
	if err != nil {
		t.Fatal(err)
	}
	defer src.Close()
	dst, err := os.Create(to)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := io.Copy(dst, src); err != nil {
		t.Fatal(err)
	}
	if err := dst.Close(); err != nil {
		t.Fatal(err)
	}
}
