package apply

import (
	"fmt"
	"os"
	"path/filepath"
	"sync"
	"testing"

	"wgpanel/internal/store"
	"wgpanel/internal/wg"
)

func TestEnsureQuickAlias(t *testing.T) {
	data := t.TempDir() // stands in for the panel data dir (/etc/wireguard)
	dir := t.TempDir()  // stands in for the quick search dir (/etc/amnezia/amneziawg)
	confPath := filepath.Join(data, "wg0.conf")
	if err := os.WriteFile(confPath, []byte("[Interface]\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	// 1. creates the symlink
	changed, err := ensureQuickAlias(dir, "wg0", confPath)
	if err != nil || !changed {
		t.Fatalf("create: changed=%v err=%v", changed, err)
	}
	target, err := os.Readlink(filepath.Join(dir, "wg0.conf"))
	if err != nil || target != confPath {
		t.Fatalf("readlink=%q err=%v", target, err)
	}

	// 2. idempotent — no churn on every reconcile
	changed, err = ensureQuickAlias(dir, "wg0", confPath)
	if err != nil || changed {
		t.Fatalf("second call: changed=%v err=%v", changed, err)
	}

	// 3. re-points a stale symlink
	stale := filepath.Join(data, "old.conf")
	if err := os.WriteFile(stale, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(filepath.Join(dir, "wg0.conf")); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(stale, filepath.Join(dir, "wg0.conf")); err != nil {
		t.Fatal(err)
	}
	changed, err = ensureQuickAlias(dir, "wg0", confPath)
	if err != nil || !changed {
		t.Fatalf("re-point: changed=%v err=%v", changed, err)
	}

	// 4. replaces a hand-copied regular file
	if err := os.Remove(filepath.Join(dir, "wg0.conf")); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "wg0.conf"), []byte("hand edit"), 0o600); err != nil {
		t.Fatal(err)
	}
	changed, err = ensureQuickAlias(dir, "wg0", confPath)
	if err != nil || !changed {
		t.Fatalf("replace regular file: changed=%v err=%v", changed, err)
	}
	fi, err := os.Lstat(filepath.Join(dir, "wg0.conf"))
	if err != nil || fi.Mode()&os.ModeSymlink == 0 {
		t.Fatalf("not a symlink after replace: %v %v", fi, err)
	}

	// 5. plain-wg layout (data dir == search dir) is a no-op
	changed, err = ensureQuickAlias(data, "wg0", confPath)
	if err != nil || changed {
		t.Fatalf("same dir: changed=%v err=%v", changed, err)
	}
}

func TestQuickSearchDir(t *testing.T) {
	if d := wg.NewRunner("", true, true).QuickSearchDir(); d != "/etc/amnezia/amneziawg" {
		t.Fatalf("awg search dir = %q", d)
	}
	if d := wg.NewRunner("", false, true).QuickSearchDir(); d != "/etc/wireguard" {
		t.Fatalf("wg search dir = %q", d)
	}
}

// TestTcStatusLifecycle verifies the in-memory status store behind the
// per-user "limit failed" UI badge.
func TestTcStatusLifecycle(t *testing.T) {
	a := &Applier{Store: nil, Runner: wg.NewRunner("", true, true)} // Store unused by the status path

	if a.TCStatus("wg0") != nil {
		t.Fatal("fresh applier must report no tc failures")
	}

	st := map[string]string{"10.7.0.5": "tc class 1:1001: bad rule"}
	if !a.setTCStatus("wg0", st) {
		t.Fatal("first failure must count as a change")
	}
	if a.setTCStatus("wg0", st) {
		t.Fatal("identical retry must NOT count as a change (event log stays quiet)")
	}
	got := a.TCStatus("wg0")
	if len(got) != 1 || got["10.7.0.5"] == "" {
		t.Fatalf("status roundtrip failed: %+v", got)
	}
	// the returned map must be a copy — mutating it must not corrupt state
	got["10.7.0.5"] = "tampered"
	if a.TCStatus("wg0")["10.7.0.5"] == "tampered" {
		t.Fatal("TCStatus must return a copy")
	}

	// a different device is independent
	if a.TCStatus("wg1") != nil {
		t.Fatal("failure must be scoped to its device")
	}

	// recovery clears the status
	if !a.setTCStatus("wg0", nil) {
		t.Fatal("recovery must count as a change")
	}
	if a.TCStatus("wg0") != nil {
		t.Fatal("status must be cleared after recovery")
	}

	// tree-wide failure rides on the empty key
	if !a.setTCStatus("wg0", map[string]string{"": "tc not found"}) {
		t.Fatal("tree failure must count as a change")
	}
	if a.TCStatus("wg0")[""] == "" {
		t.Fatal("tree failure must be exposed under the empty key")
	}
}

// TestApplySpeedLimitsStatusAndEvent drives the real tc path with a fake tc
// binary: failure must surface in TCStatus (UI badge) and in the event log
// exactly once, recovery must clear it.
func TestApplySpeedLimitsStatusAndEvent(t *testing.T) {
	dir := t.TempDir()
	st, err := store.Open(filepath.Join(dir, "panel.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()

	// fake tc that always fails
	bin := filepath.Join(dir, "bin")
	if err := os.MkdirAll(bin, 0o755); err != nil {
		t.Fatal(err)
	}
	tc := filepath.Join(bin, "tc")
	if err := os.WriteFile(tc, []byte("#!/bin/sh\nexit 1\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", bin+string(os.PathListSeparator)+os.Getenv("PATH"))

	ifc := &store.Interface{Name: "wg0", Device: "wg0", ListenPort: 7745,
		PrivateKey: "p", PublicKey: "p", Address: "10.7.0.1/24",
		IPv4CIDR: "10.7.0.0/24", Enabled: 1}
	ifc.ID, err = st.CreateInterface(ifc)
	if err != nil {
		t.Fatal(err)
	}
	peers := []store.Peer{
		{Name: "alice", PublicKey: "PA", AllowedIPs: "10.7.0.2/32", IPv4Address: "10.7.0.2", Enabled: 1, SpeedMbps: 10},
		{Name: "bob", PublicKey: "PB", AllowedIPs: "10.7.0.3/32", IPv4Address: "10.7.0.3", Enabled: 1, SpeedMbps: 0},
	}

	r := wg.NewRunner(dir, false, false) // NOT mock: the fake tc runs
	a := &Applier{Store: st, Runner: r}
	a.applySpeedLimits(ifc, peers)

	got := a.TCStatus("wg0")
	if got == nil || got[""] == "" {
		t.Fatalf("tree failure must appear under the empty key, got %+v", got)
	}

	events, _ := st.RecentEvents(10)
	n := 0
	for _, e := range events {
		if e.Type == "tc.fail" {
			n++
		}
	}
	if n != 1 {
		t.Fatalf("tc.fail events = %d, want 1 (repeat failures must not spam)", n)
	}

	// repeat reconcile with the SAME failure: no new event
	a.applySpeedLimits(ifc, peers)
	events, _ = st.RecentEvents(10)
	n = 0
	for _, e := range events {
		if e.Type == "tc.fail" {
			n++
		}
	}
	if n != 1 {
		t.Fatalf("tc.fail events after retry = %d, want 1", n)
	}

	// recovery: fake tc now succeeds
	if err := os.WriteFile(tc, []byte("#!/bin/sh\nexit 0\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	a.applySpeedLimits(ifc, peers)
	if s := a.TCStatus("wg0"); s != nil {
		t.Fatalf("status must be cleared after recovery, got %+v", s)
	}
	events, _ = st.RecentEvents(10)
	n = 0
	for _, e := range events {
		if e.Type == "tc.fail" {
			n++
		}
	}
	if n != 1 {
		t.Fatalf("recovery must not add events, tc.fail = %d, want 1", n)
	}
}

// TestApplierConcurrentReconcile must pass under -race: the poller and web
// handlers reconcile interfaces concurrently, so every rebuild path has to
// be serialized by Applier.mu (and Runner's own tc state by tcMu).
func TestApplierConcurrentReconcile(t *testing.T) {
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
	for i, name := range []string{"a", "b", "c"} {
		if _, err := st.CreatePeer(&store.Peer{InterfaceID: ifc.ID, Name: name,
			PublicKey: "PK" + name, AllowedIPs: fmt.Sprintf("10.7.0.%d/32", i+2),
			IPv4Address: fmt.Sprintf("10.7.0.%d", i+2), Enabled: 1,
			SpeedMbps: (i + 1) * 5, LastRxRaw: -1, LastTxRaw: -1}); err != nil {
			t.Fatal(err)
		}
	}

	r := wg.NewRunner(dir, true, true) // mock kernel: exercises the locking, not the binaries
	a := &Applier{Store: st, Runner: r, Log: quietApplyLogger{}}

	var wgS sync.WaitGroup
	for g := 0; g < 8; g++ {
		wgS.Add(1)
		go func() {
			defer wgS.Done()
			for i := 0; i < 25; i++ {
				ifc2, err := st.GetInterface(ifc.ID)
				if err != nil {
					t.Errorf("get interface: %v", err)
					return
				}
				if err := a.ReconcileInterface(ifc2); err != nil {
					t.Errorf("reconcile: %v", err)
					return
				}
				_ = a.TCStatus("wg0")
			}
		}()
	}
	wgS.Wait()
}

type quietApplyLogger struct{}

func (quietApplyLogger) Printf(string, ...any) {}
