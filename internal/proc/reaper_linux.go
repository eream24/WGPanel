//go:build linux

// Linux reaper implementation.
//
// Correctness over shortcuts: the loop never blindly calls waitpid(-1) —
// that would race with os/exec and can steal the exit status of a child the
// panel is about to Wait itself (run() would then report a bogus failure).
// And waitid(WNOWAIT) is not portable in practice — some kernels collect the
// zombie despite the peek. Instead the loop lists our children via /proc,
// skips every registered PID (those belong to proc.Start/proc.Wait), and
// collects only confirmed zombie children with wait4(pid, WNOHANG). A
// registered zombie stays untouched until its own Wait collects it.
package proc

import (
	"fmt"
	"os"
	"os/signal"
	"strconv"
	"strings"
	"sync/atomic"
	"syscall"
	"time"
)

func startReaper() {
	sig := make(chan os.Signal, 1)
	signal.Notify(sig, syscall.SIGCHLD)
	go func() {
		t := time.NewTicker(3 * time.Second) // SIGCHLD can coalesce; ticker is the safety net
		defer t.Stop()
		for {
			select {
			case <-sig:
			case <-t.C:
			}
			reapOnce()
		}
	}()
}

// reapOnce collects every currently-reapable orphaned zombie child, one pass.
func reapOnce() {
	// Exclusive against proc.Start: see spawnMu in proc.go.
	spawnMu.Lock()
	defer spawnMu.Unlock()
	self := os.Getpid()
	for _, pid := range zombieChildren(self) {
		if isRegistered(pid) {
			// One of our own exec.Cmd children (between proc.Start and
			// proc.Wait, or not yet exited). NEVER collect it — its own Wait
			// owns the exit status.
			continue
		}
		var ws syscall.WaitStatus
		wpid, err := syscall.Wait4(pid, &ws, syscall.WNOHANG, nil)
		if err != nil || wpid != pid {
			continue // vanished meanwhile / not a child anymore — harmless
		}
		atomic.AddInt64(&reapedOrphans, 1)
		if reaperLog != nil {
			reaperLog.Printf("reaped orphaned child pid=%d (%s) — it was re-parented to the panel (PID 1) and its parent never collected it",
				pid, waitStatusString(ws))
		}
	}
}

// zombieChildren lists the PIDs of our children that are zombies right now.
// It scans /proc inside the container's PID namespace (a small directory) —
// deliberately NOT wait4(-1), which cannot distinguish our own in-flight
// children from orphans.
func zombieChildren(self int) []int {
	entries, err := os.ReadDir("/proc")
	if err != nil {
		return nil
	}
	var out []int
	for _, e := range entries {
		pid, err := strconv.Atoi(e.Name())
		if err != nil || pid == self {
			continue
		}
		state, ppid, ok := procStat(pid)
		if !ok || ppid != self {
			continue
		}
		if state == 'Z' {
			out = append(out, pid)
		}
	}
	return out
}

// procStat parses the state char and the parent PID from /proc/<pid>/stat.
// The comm field may contain spaces and parentheses, so everything after the
// LAST ')' is the field area: [0]=state, [1]=ppid.
func procStat(pid int) (state byte, ppid int, ok bool) {
	data, err := os.ReadFile(fmt.Sprintf("/proc/%d/stat", pid))
	if err != nil {
		return 0, 0, false
	}
	idx := strings.LastIndexByte(string(data), ')')
	if idx < 0 || idx+2 >= len(data) {
		return 0, 0, false
	}
	fields := strings.Fields(string(data[idx+2:]))
	if len(fields) < 2 {
		return 0, 0, false
	}
	ppid, err = strconv.Atoi(fields[1])
	if err != nil {
		return 0, 0, false
	}
	return fields[0][0], ppid, true
}

// ---- diagnostics ----

func threadCount() int {
	data, err := os.ReadFile("/proc/self/status")
	if err != nil {
		return -1
	}
	for _, line := range strings.Split(string(data), "\n") {
		if strings.HasPrefix(line, "Threads:") {
			n, err := strconv.Atoi(strings.TrimSpace(strings.TrimPrefix(line, "Threads:")))
			if err == nil {
				return n
			}
		}
	}
	return -1
}

// RLIMIT_NPROC is 7 on Linux; Go's syscall package does not export the
// constant on all architectures it supports.
const rlimitNproc = 7

func waitStatusString(ws syscall.WaitStatus) string {
	switch {
	case ws.Exited():
		return fmt.Sprintf("exit status %d", ws.ExitStatus())
	case ws.Signaled():
		return fmt.Sprintf("killed by signal %s", ws.Signal())
	default:
		return "unknown state"
	}
}

func nprocLimit() (soft, hard int64) {
	var lim syscall.Rlimit
	if err := syscall.Getrlimit(rlimitNproc, &lim); err != nil {
		return -1, -1
	}
	// RLIMIT_INFINITY (uint64 max) overflows a signed int64 — clamp to -1 ("unlimited").
	const uMax = ^uint64(0)
	if uint64(lim.Cur) == uMax {
		soft = -1
	} else {
		soft = int64(lim.Cur)
	}
	if uint64(lim.Max) == uMax {
		hard = -1
	} else {
		hard = int64(lim.Max)
	}
	return soft, hard
}

func cgroupPidsMax() string {
	for _, p := range []string{
		"/sys/fs/cgroup/pids.max",        // cgroup v2
		"/sys/fs/cgroup/pids/pids.max",   // cgroup v1
		"/sys/fs/cgroup/pids/pids.limit", // alternate name on some distros
	} {
		if data, err := os.ReadFile(p); err == nil {
			return strings.TrimSpace(string(data))
		}
	}
	return "unknown"
}
