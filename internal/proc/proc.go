// Package proc is the container PID-1 hygiene and child-process layer.
//
// The shipped container starts the panel as PID 1 (Dockerfile ENTRYPOINT,
// no init/tini in between). Every child that outlives its parent is
// re-parented to PID 1 — in practice: the userspace amneziawg-go daemon that
// awg-quick leaves in the background, or any stray process a PostUp hook
// starts. Go never reaps children it did not start itself, so such processes
// linger as zombies FOREVER. Zombies still count against RLIMIT_NPROC and the
// cgroup pids limit — enough of them and EVERY fork/exec starts failing with
// "resource temporarily unavailable", which is exactly the
//
//	config apply failed ... fork/exec /usr/bin/awg-quick: resource temporarily unavailable
//
// class of failure. The reaper collects those orphans so the task budget
// never erodes.
//
// The package also classifies fork/exec EAGAIN so callers can retry
// transient failures, and logs a one-line environment snapshot (threads,
// RLIMIT_NPROC, cgroup pids.max) for the first occurrence.
package proc

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"os/exec"
	"sync"
	"sync/atomic"
	"syscall"
)

// Logger is the minimal logging interface (compatible with the panel's slog shim).
type Logger interface {
	Printf(format string, args ...any)
}

// ---- in-flight registry ----
//
// Children this process started through Start/Wait and is about to collect
// itself. The reaper uses the registry to prove that a zombie is NOT one of
// its own exec.Cmd children still waiting to be collected: those are left
// strictly to their own Wait, so reaping can never race with os/exec and
// steal an exit status.

var inFlight sync.Map // pid -> struct{}

// spawnMu orders process CREATION against the reaper's scan.
//
// Registering a PID only after cmd.Start() returned left a window — the whole
// fork+exec, plus any scheduling delay — in which a very short command
// (`ip link show`, `awg show dump`) could already be a zombie child of the panel
// that the reaper saw as "unregistered" and collected, so the command's own
// Wait() failed with "waitid: no child processes". Measured: 0.3% of commands
// with one worker, 6% with four. Start() now holds the read lock from before the
// fork until the PID is registered, and the reaper holds the write lock for its
// whole scan+reap, so it can never observe a child that is mid-creation.
var spawnMu sync.RWMutex

func register(pid int)   { inFlight.Store(pid, struct{}{}) }
func unregister(pid int) { inFlight.Delete(pid) }

func isRegistered(pid int) bool {
	_, ok := inFlight.Load(pid)
	return ok
}

// Start starts cmd and marks its PID as in-flight. Always pair with Wait.
func Start(cmd *exec.Cmd) error {
	spawnMu.RLock()
	defer spawnMu.RUnlock()
	if err := cmd.Start(); err != nil {
		return err
	}
	if cmd.Process != nil {
		register(cmd.Process.Pid)
	}
	return nil
}

// Wait waits for cmd and unmarks it. Pair only with a successful Start.
func Wait(cmd *exec.Cmd) error {
	err := cmd.Wait()
	if cmd.Process != nil {
		unregister(cmd.Process.Pid)
	}
	return err
}

// StartWait is Start+Wait in one call (the shape exec.Cmd.Run has, but with
// the registry bookkeeping around it so the reaper never touches the child).
func StartWait(cmd *exec.Cmd) error {
	if err := Start(cmd); err != nil {
		return err
	}
	return Wait(cmd)
}

// ---- fork/exec EAGAIN classification ----

// IsForkEAGAIN reports whether err is a failed fork/exec because the process
// could not create a child ("resource temporarily unavailable" = EAGAIN from
// clone/fork: task limit, cgroup pids limit or momentary memory pressure).
// A command that RAN and exited non-zero is NOT fork/exec EAGAIN — callers
// must not conflate the two.
func IsForkEAGAIN(err error) bool {
	if err == nil {
		return false
	}
	var pe *fs.PathError
	if errors.As(err, &pe) && (pe.Op == "fork/exec" || pe.Op == "fork") {
		return errors.Is(pe.Err, syscall.EAGAIN)
	}
	return false
}

// ---- reaped orphan counter ----

var reapedOrphans int64

// ReapedOrphans reports how many orphaned zombie children the reaper has
// collected since process start (0 when the reaper never ran).
func ReapedOrphans() int64 { return atomic.LoadInt64(&reapedOrphans) }

// ---- reaper plumbing (platform hook) ----

var (
	reaperOnce sync.Once
	reaperLog  Logger
)

// StartReaper launches the orphan reaper in the background. Calling it twice
// is a no-op. On non-Linux platforms it is a stub (the shipped image is
// Linux-only).
func StartReaper(log Logger) {
	reaperOnce.Do(func() {
		reaperLog = log
		startReaper()
		if log != nil {
			log.Printf("pid1 reaper active: orphaned zombie children will be collected automatically (panel runs as PID %d)", os.Getpid())
		}
	})
}

// DiagnoseFork returns a one-line snapshot for fork/exec EAGAIN forensics:
// thread count, RLIMIT_NPROC, the cgroup pids limit and the reaper counter.
func DiagnoseFork() string {
	soft, hard := nprocLimit()
	return fmt.Sprintf("threads=%d rlimit_nproc=%d/%d cgroup_pids_max=%s orphan_zombies_reaped=%d",
		threadCount(), soft, hard, cgroupPidsMax(), ReapedOrphans())
}
