package main

import (
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"sync"
	"testing"
)

// The fake client (testdata/fakevpn) is built once per test run, for the
// platform the tests run on.
var (
	fakeOnce sync.Once
	fakePath string
	fakeErr  error
	fakeDir  string
)

func TestMain(m *testing.M) {
	code := m.Run()
	if fakeDir != "" {
		os.RemoveAll(fakeDir)
	}
	os.Exit(code)
}

func fakeBin(t *testing.T) string {
	t.Helper()
	fakeOnce.Do(func() {
		fakeDir, fakeErr = os.MkdirTemp("", "anyconnect-fakevpn-")
		if fakeErr != nil {
			return
		}
		name := "vpn"
		if runtime.GOOS == "windows" {
			name = "vpncli.exe"
		}
		fakePath = filepath.Join(fakeDir, name)
		gobin := filepath.Join(runtime.GOROOT(), "bin", "go")
		if _, err := os.Stat(gobin); err != nil {
			gobin = "go"
		}
		out, err := exec.Command(gobin, "build", "-o", fakePath, "./testdata/fakevpn").CombinedOutput()
		if err != nil {
			fakeErr = fmt.Errorf("building the fake client: %v\n%s", err, out)
		}
	})
	if fakeErr != nil {
		t.Fatal(fakeErr)
	}
	return fakePath
}

// fakeVPN prepares the fake client and its state file, and returns the path to
// pass as the client binary.
func fakeVPN(t *testing.T, scenario, initialState string) string {
	t.Helper()
	if runtime.GOOS != "darwin" && runtime.GOOS != "windows" {
		t.Skip("startPTY is implemented for macOS and Windows only")
	}
	bin := fakeBin(t)
	stateFile := filepath.Join(t.TempDir(), "state")
	if err := os.WriteFile(stateFile, []byte(initialState+"\n"), 0o600); err != nil {
		t.Fatalf("writing the fake state file: %v", err)
	}
	t.Setenv("FAKEVPN_STATE", stateFile)
	t.Setenv("FAKEVPN_SCENARIO", scenario)
	return bin
}
