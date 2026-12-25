package wg

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// fakeBinDir writes a fake command that shadows a real one on PATH for the
// duration of the test.
func fakeBinDir(t *testing.T, name, body string) {
	t.Helper()
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, name), []byte("#!/bin/sh\n"+body), 0o755); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", dir+string(os.PathListSeparator)+os.Getenv("PATH"))
}

// The deadline kill of a long command MUST be reported as a timeout — never
// as a plain "signal: killed" exit error. Before v1.4.3 the normalized
// timeoutError was documented but never produced, so DeviceExists could
// misread "the ip command was killed" (timeout, OOM kill) as "the command
// ran fine and the device is absent", and a reconcile re-created an
// interface on top of unknown kernel state.
func TestDeadlineKillIsReportedAsTimeout(t *testing.T) {
	var out bytes.Buffer
	err := runCmd(250*time.Millisecond, &out, &out, "sleep", "5")
	if err == nil {
		t.Fatal("want an error when the deadline killed the command")
	}
	if !isTimeout(err) {
		t.Fatalf("deadline kill must classify as timeoutError, got: %v (%T)", err, err)
	}
	if !strings.Contains(err.Error(), "timed out after") {
		t.Errorf("timeout error must be human-readable: %v", err)
	}
}

// A device probe whose command is killed by a signal must return "state
// unknown" (an error), never "device absent" — otherwise a reconcile would
// run `quick up` on top of an interface that may still exist.
func TestKilledDeviceProbeIsStateUnknownNotAbsent(t *testing.T) {
	fakeBinDir(t, "ip", "exec sleep 30") // hangs: runCmd will kill it at the deadline

	r := &Runner{}
	ok, err := r.DeviceExists("wg0")
	if ok {
		t.Fatal("a killed probe must not report the device as present")
	}
	if err == nil {
		t.Fatal("a killed probe must report unknown state (an error), not 'device absent'")
	}
	if !strings.Contains(err.Error(), "timed out") {
		t.Errorf("the deadline kill must surface as a timeout: %v", err)
	}
}

// A device probe whose command exits non-zero on its own must keep reporting
// "device absent" (the load-bearing exit path of DeviceExists).
func TestExitCodeProbeIsDeviceAbsent(t *testing.T) {
	fakeBinDir(t, "ip", "exit 1") // what `ip link show <missing>` does

	r := &Runner{}
	ok, err := r.DeviceExists("wg0")
	if ok || err != nil {
		t.Fatalf("exit-1 probe must be (false, nil) 'device absent', got (%v, %v)", ok, err)
	}
}

// A device probe killed by an external signal (simulating an OOM kill) must
// return "state unknown", not "device absent".
func TestSignalKilledProbeIsStateUnknown(t *testing.T) {
	// A sleep killed by SIGKILL from outside: runCmd's own deadline kill IS
	// a SIGKILL, so this is already covered by the timed-out probe above —
	// the two paths produce the same *ExitError{Signaled}. This test pins
	// the DeviceExists mapping directly.
	fakeBinDir(t, "ip", "exec sleep 30")

	r := &Runner{}
	start := time.Now()
	ok, err := r.DeviceExists("wg0")
	if elapsed := time.Since(start); elapsed > 15*time.Second {
		t.Fatalf("probe took %v — the WaitDelay cut is not working", elapsed)
	}
	if ok {
		t.Fatal("a killed probe must not report the device as present")
	}
	if err == nil {
		t.Fatal("a killed probe must report unknown state, not 'device absent'")
	}
}
