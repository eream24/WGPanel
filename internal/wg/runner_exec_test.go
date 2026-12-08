package wg

import (
	"bytes"
	"errors"
	"io/fs"
	"os/exec"
	"strings"
	"syscall"
	"testing"
	"time"

	"wgpanel/internal/proc"
)

// fakeForkEAGAIN is the error a failed clone/fork produces in the parent
// (exactly what the user saw: "fork/exec /usr/bin/awg-quick: resource
// temporarily unavailable").
func fakeForkEAGAIN(path string) error {
	return &fs.PathError{Op: "fork/exec", Path: path, Err: syscall.EAGAIN}
}

// TestRunCmdRetriesForkEAGAIN: a transient fork/exec EAGAIN (task-limit hit
// while the child never started) is retried; the third attempt succeeds.
func TestRunCmdRetriesForkEAGAIN(t *testing.T) {
	saved := startWaitFn
	defer func() { startWaitFn = saved }()

	calls := 0
	startWaitFn = func(cmd *exec.Cmd) error {
		calls++
		if calls <= 2 {
			return fakeForkEAGAIN(cmd.Path)
		}
		return saved(cmd)
	}

	var out bytes.Buffer
	if err := runCmd(toShort, &out, nil, "/bin/echo", "hello"); err != nil {
		t.Fatalf("runCmd after EAGAIN burst: %v", err)
	}
	if calls != 3 {
		t.Fatalf("attempts = %d, want 3", calls)
	}
	if got := strings.TrimSpace(out.String()); got != "hello" {
		t.Fatalf("output = %q", got)
	}
}

// TestRunCmdGivesUpAfterBackoff: a PERSISTENT EAGAIN is not an infinite loop —
// it gives up after len(execBackoff)+1 attempts and surfaces the fork error.
func TestRunCmdGivesUpAfterBackoff(t *testing.T) {
	saved := startWaitFn
	defer func() { startWaitFn = saved }()

	calls := 0
	startWaitFn = func(cmd *exec.Cmd) error {
		calls++
		return fakeForkEAGAIN(cmd.Path)
	}

	err := runCmd(toShort, nil, nil, "/bin/true")
	if !proc.IsForkEAGAIN(err) {
		t.Fatalf("err must be the fork/exec EAGAIN, got %v", err)
	}
	if want := len(execBackoff) + 1; calls != want {
		t.Fatalf("attempts = %d, want %d", calls, want)
	}
}

// TestRunCmdDoesNotRetryRealFailures: a command that RAN and exited non-zero
// must NEVER be retried — retrying would repeat a real mistake (e.g. a
// second awg-quick up on a live interface).
func TestRunCmdDoesNotRetryRealFailures(t *testing.T) {
	saved := startWaitFn
	defer func() { startWaitFn = saved }()

	calls := 0
	startWaitFn = func(cmd *exec.Cmd) error {
		calls++
		return saved(cmd) // real start → exits non-zero
	}

	var combined bytes.Buffer
	err := runCmd(toShort, &combined, &combined, "/bin/sh", "-c", "echo boom >&2; exit 3")
	if err == nil {
		t.Fatal("expected the command failure")
	}
	if calls != 1 {
		t.Fatalf("attempts = %d, want 1 (real failures are never retried)", calls)
	}
	if !strings.Contains(err.Error(), "exit status 3") {
		t.Fatalf("error must carry the exit status, got: %v", err)
	}
	if !strings.Contains(combined.String(), "boom") {
		t.Fatalf("combined output must carry stderr, got: %q", combined.String())
	}
}

// TestRunErrorMessagePreserved keeps the exact shape users and the dashboard
// banner have always seen ("awg-quick up /etc/wireguard/wg0.conf: ...").
func TestRunErrorMessagePreserved(t *testing.T) {
	err := run(toShort, "awg-quick", "up", "/etc/wireguard/wg0.conf")
	if err == nil {
		t.Skip("awg-quick unexpectedly present — assert only in clean sandboxes")
	}
	if !strings.HasPrefix(err.Error(), "awg-quick up /etc/wireguard/wg0.conf: ") {
		t.Fatalf("error must start with the command, got: %v", err)
	}
}

// TestDeviceExistsTriState: non-zero exit = device absent (nil error);
// an exec that could not start must be an ERROR, never "device missing".
func TestDeviceExistsTriState(t *testing.T) {
	if _, err := exec.LookPath("ip"); err != nil {
		t.Skip("no ip binary in PATH")
	}
	r := NewRunner("", false, false) // NOT mock

	exists, err := r.DeviceExists("lo")
	if err != nil {
		t.Fatalf("loopback check: %v", err)
	}
	if !exists {
		t.Fatal("lo must exist")
	}

	exists, err = r.DeviceExists("wgpanel-nonexistent-xyz")
	if err != nil {
		t.Fatalf("absent device must be (false, nil), got err %v", err)
	}
	if exists {
		t.Fatal("wgpanel-nonexistent-xyz must not exist")
	}
}

// TestDeviceExistsMock keeps the mock contract (used by the whole test suite).
func TestDeviceExistsMock(t *testing.T) {
	r := NewRunner("", true, true)
	exists, err := r.DeviceExists("wg0")
	if err != nil || exists {
		t.Fatalf("fresh mock device: exists=%v err=%v", exists, err)
	}
	r.MockSeedPeer("wg0", "PK", false)
	exists, err = r.DeviceExists("wg0")
	if err != nil || !exists {
		t.Fatalf("seeded mock device: exists=%v err=%v", exists, err)
	}
	r.MockRemoveDevice("wg0")
	exists, err = r.DeviceExists("wg0")
	if err != nil || exists {
		t.Fatalf("removed mock device: exists=%v err=%v", exists, err)
	}
}

// TestIsTimeout ensures the timeout sentinel stays detectable for the
// DeviceExists/ShowDump error paths.
func TestIsTimeout(t *testing.T) {
	if !isTimeout(&timeoutError{timeout: 5 * time.Second}) {
		t.Fatal("timeoutError must be detected")
	}
	if isTimeout(errors.New("other")) || isTimeout(nil) {
		t.Fatal("non-timeout errors must not match")
	}
}
