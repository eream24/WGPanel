package proc

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"os/exec"
	"strings"
	"syscall"
	"testing"
	"time"
)

// ---- classification ----

func TestIsForkEAGAIN(t *testing.T) {
	mkFork := func(err error) error {
		return &fs.PathError{Op: "fork/exec", Path: "/usr/bin/awg-quick", Err: err}
	}

	cases := []struct {
		err  error
		want bool
	}{
		{nil, false},
		{mkFork(syscall.EAGAIN), true},
		{fmt.Errorf("awg-quick up /etc/wireguard/wg0.conf: %w", mkFork(syscall.EAGAIN)), true},
		{mkFork(syscall.EACCES), false},
		{&fs.PathError{Op: "open", Path: "/x", Err: syscall.EAGAIN}, false},
		{&exec.ExitError{}, false},   // command RAN — never fork/exec EAGAIN
		{errors.New("plain"), false}, // plain error
		{syscall.EAGAIN, false},      // raw errno without fork/exec context
	}
	for i, c := range cases {
		if got := IsForkEAGAIN(c.err); got != c.want {
			t.Errorf("case %d: got %v want %v", i, got, c.want)
		}
	}
}

func TestDiagnoseFork(t *testing.T) {
	s := DiagnoseFork()
	if s == "" || !strings.Contains(s, "threads=") || !strings.Contains(s, "rlimit_nproc=") {
		t.Fatalf("diagnose line incomplete: %q", s)
	}
}

// ---- reaper ----

func procState(pid int) string {
	data, err := os.ReadFile(fmt.Sprintf("/proc/%d/stat", pid))
	if err != nil {
		return "gone"
	}
	idx := strings.LastIndexByte(string(data), ')')
	if idx >= 0 && idx+2 < len(data) {
		return string(data[idx+2])
	}
	return "?"
}

func waitForState(t *testing.T, pid int, want string) {
	t.Helper()
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		if s := procState(pid); s == want || s == "gone" {
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatalf("pid %d never reached state %q (now %q)", pid, want, procState(pid))
}

func waitGone(t *testing.T, pid int) {
	t.Helper()
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		if _, err := os.Stat(fmt.Sprintf("/proc/%d", pid)); os.IsNotExist(err) {
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatalf("pid %d still exists after reap", pid)
}

func startDisposable(t *testing.T) *exec.Cmd {
	t.Helper()
	sh, err := exec.LookPath("sh")
	if err != nil {
		t.Skip("no shell available")
	}
	cmd := exec.Command(sh, "-c", "exit 0")
	if err := cmd.Start(); err != nil {
		t.Skipf("cannot start child: %v", err)
	}
	return cmd
}

// TestReaperCollectsOrphanZombie simulates exactly what happens to the panel
// (PID 1) when awg-quick's userspace daemon or a PostUp process outlives its
// parent: an exited, never-waited child (zombie). The reaper must collect it.
func TestReaperCollectsOrphanZombie(t *testing.T) {
	cmd := startDisposable(t)
	pid := cmd.Process.Pid
	waitForState(t, pid, "Z")

	before := ReapedOrphans()
	reapOnce()
	if got := ReapedOrphans(); got <= before {
		t.Fatalf("reaped counter did not advance: %d -> %d", before, got)
	}
	waitGone(t, pid)
}

// TestReaperSkipsRegisteredZombie: a zombie the panel is about to Wait itself
// (proc.Start/proc.Wait) must NEVER be collected by the reaper — otherwise
// os/exec would lose the exit status.
func TestReaperSkipsRegisteredZombie(t *testing.T) {
	cmd := startDisposable(t)
	pid := cmd.Process.Pid
	register(pid)
	if s := procState(pid); s != "Z" {
		waitForState(t, pid, "Z")
	}

	before := ReapedOrphans()
	reapOnce()
	if got := ReapedOrphans(); got != before {
		t.Fatalf("registered zombie must not be reaped (counter %d -> %d)", before, got)
	}
	if s := procState(pid); s != "Z" {
		t.Fatalf("registered zombie must still be waitable, state=%q", s)
	}

	// its own Wait collects it cleanly (exit status intact)
	if err := cmd.Wait(); err != nil {
		t.Fatalf("own Wait after reaper pass: %v", err)
	}
	unregister(pid)
}

// TestReaperDoesNotStealLiveChild: while our own child is still running and
// registered, a reaper pass must complete harmlessly (peek sees si_code==0 —
// never touches the live child).
func TestReaperDoesNotStealLiveChild(t *testing.T) {
	sh, err := exec.LookPath("sh")
	if err != nil {
		t.Skip("no shell")
	}
	cmd := exec.Command(sh, "-c", "sleep 1")
	if err := Start(cmd); err != nil {
		t.Skipf("cannot start: %v", err)
	}
	defer func() {
		_ = Wait(cmd)
	}()
	reapOnce() // must not block on the running child, must not steal it
	if s := procState(cmd.Process.Pid); s == "gone" {
		t.Fatal("live child disappeared during reaper pass")
	}
}

// TestRegistryRoundtrip keeps the bookkeeping honest.
func TestRegistryRoundtrip(t *testing.T) {
	sh, err := exec.LookPath("sh")
	if err != nil {
		t.Skip("no shell")
	}
	cmd := exec.Command(sh, "-c", "exit 0")
	if err := Start(cmd); err != nil {
		t.Fatalf("Start: %v", err)
	}
	pid := cmd.Process.Pid
	if !isRegistered(pid) {
		t.Fatal("proc.Start must register")
	}
	if err := Wait(cmd); err != nil {
		t.Fatalf("Wait: %v", err)
	}
	if isRegistered(pid) {
		t.Fatal("proc.Wait must unregister")
	}
}
