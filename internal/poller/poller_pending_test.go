package poller

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"wgpanel/internal/apply"
	"wgpanel/internal/store"
	"wgpanel/internal/wg"
)

// recorder captures the poller log so the self-healing tests can assert on
// the retry/recovery messages.
type recorder struct{ lines []string }

func (r *recorder) Printf(format string, args ...any) {
	r.lines = append(r.lines, fmt.Sprintf(format, args...))
}

func (r *recorder) joined() string { return strings.Join(r.lines, "\n") }

// fakeToolchain installs the fake ip/tc/awg/awg-quick scripts the tests need.
// quickScriptFmt is an Sprintf format that receives the state file path (%s)
// so the awg-quick script can change behavior between spawns.
func fakeToolchain(t *testing.T, dir, quickScriptFmt string) string {
	t.Helper()
	bin := filepath.Join(dir, "bin")
	if err := os.MkdirAll(bin, 0o755); err != nil {
		t.Fatal(err)
	}
	mk := func(name, script string) {
		if err := os.WriteFile(filepath.Join(bin, name), []byte(script), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	mk("ip", "#!/bin/sh\nexit 1\n") // device absent (exit 1) — QuickUp path
	mk("tc", "#!/bin/sh\necho 'qdisc noqueue'\nexit 0\n")
	mk("awg", "#!/bin/sh\nif [ \"$1\" = \"--version\" ]; then echo 'amneziawg-tools v3.1.20260812'; exit 0; fi\nexit 1\n")
	state := filepath.Join(dir, "quick-state")
	mk("awg-quick", fmt.Sprintf(quickScriptFmt, state, state))
	t.Setenv("PATH", bin+string(os.PathListSeparator)+os.Getenv("PATH"))
	return state
}

// TestPollerRetriesFailedApply is the end-to-end self-healing test with REAL
// child processes (fake binaries on PATH): a manual apply (the web action
// path) fails because the fake awg-quick exits non-zero; the poller must park
// the interface and retry automatically; once the fake awg-quick succeeds,
// the failure clears and the recovery is logged. Repeated identical failures
// must not spam the log.
func TestPollerRetriesFailedApply(t *testing.T) {
	savedRetry := pendingRetryEvery
	pendingRetryEvery = 0 // tests drive the ticks directly; no waiting
	defer func() { pendingRetryEvery = savedRetry }()

	dir := t.TempDir()
	st, err := store.Open(filepath.Join(dir, "panel.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()

	ifc := &store.Interface{Name: "wg0", Device: "wg0", ListenPort: 7745,
		PrivateKey: "p", PublicKey: "p", Address: "10.7.0.1/24",
		IPv4CIDR: "10.7.0.0/24", Enabled: 1}
	ifc.ID, err = st.CreateInterface(ifc)
	if err != nil {
		t.Fatal(err)
	}

	// awg-quick fails on the first THREE spawns, then succeeds forever.
	_ = fakeToolchain(t, dir, `#!/bin/sh
n=$(cat %s 2>/dev/null || echo 0)
n=$((n+1))
echo $n > %s
if [ $n -le 3 ]; then exit 1; fi
exit 0
`)

	log := &recorder{}
	runner := wg.NewRunner(dir, true, false) // REAL exec, AWG toolchain names
	ap := &apply.Applier{Store: st, Runner: runner, Log: log}
	pl := New(st, runner, ap, 15*time.Second, log)

	ifc2, err := st.GetInterface(ifc.ID)
	if err != nil {
		t.Fatal(err)
	}

	// ---- the web-action path: apply fails, interface parked ----
	if err := ap.ReconcileInterface(ifc2); err == nil {
		t.Fatal("first reconcile must fail (fake awg-quick exits 1)")
	}

	// ---- tick 1: failure is retried and logged once ----
	pl.tick(time.Now())
	if n := strings.Count(log.joined(), "apply retry: wg0 failed:"); n != 1 {
		t.Fatalf("failure must be logged exactly once, got %d:\n%s", n, log.joined())
	}

	// ---- tick 2: identical failure — no log spam ----
	pl.tick(time.Now())
	if n := strings.Count(log.joined(), "apply retry: wg0 failed:"); n != 1 {
		t.Fatalf("repeated identical failure must not spam (%d lines)", n)
	}

	// ---- tick 3: the fake awg-quick now succeeds (4th spawn) ----
	pl.tick(time.Now())
	if !strings.Contains(log.joined(), "apply retry: wg0 recovered") {
		t.Fatalf("recovery must be logged:\n%s", log.joined())
	}

	// ---- tick 4: no new recovery line (already healthy) ----
	log.lines = nil
	pl.tick(time.Now())
	if strings.Contains(strings.Join(log.lines, "\n"), "recovered") {
		t.Fatal("healthy interface must not produce recovery lines")
	}
}

// TestPollerRetriesAfterExecFailure drives the fork/exec-shaped variant: the
// fake awg-quick keeps failing until the "environment" recovers; the poller
// must converge, not stagnate — the core fix for the v1.4 incident.
func TestPollerRetriesAfterExecFailure(t *testing.T) {
	savedRetry := pendingRetryEvery
	pendingRetryEvery = 0
	defer func() { pendingRetryEvery = savedRetry }()

	dir := t.TempDir()
	st, err := store.Open(filepath.Join(dir, "panel.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()

	ifc := &store.Interface{Name: "wg0", Device: "wg0", ListenPort: 7745,
		PrivateKey: "p", PublicKey: "p", Address: "10.7.0.1/24",
		IPv4CIDR: "10.7.0.0/24", Enabled: 1}
	ifc.ID, err = st.CreateInterface(ifc)
	if err != nil {
		t.Fatal(err)
	}

	// awg-quick fails while the state file says "fail".
	state := fakeToolchain(t, dir, `#!/bin/sh
if [ "$(cat %s 2>/dev/null)" = "fail" ]; then exit 1; fi
exit 0
`)

	log := &recorder{}
	runner := wg.NewRunner(dir, true, false)
	ap := &apply.Applier{Store: st, Runner: runner, Log: log}
	pl := New(st, runner, ap, 15*time.Second, log)

	ifc2, err := st.GetInterface(ifc.ID)
	if err != nil {
		t.Fatal(err)
	}

	if err := os.WriteFile(state, []byte("fail"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := ap.ReconcileInterface(ifc2); err == nil {
		t.Fatal("reconcile must fail while the fake toolchain is broken")
	}

	pl.tick(time.Now())
	if n := strings.Count(log.joined(), "apply retry: wg0 failed:"); n != 1 {
		t.Fatalf("failure must be logged once:\n%s", log.joined())
	}

	if err := os.WriteFile(state, []byte("ok"), 0o644); err != nil {
		t.Fatal(err)
	}
	pl.tick(time.Now())
	if !strings.Contains(log.joined(), "apply retry: wg0 recovered") {
		t.Fatalf("must recover once the environment works again:\n%s", log.joined())
	}
}
