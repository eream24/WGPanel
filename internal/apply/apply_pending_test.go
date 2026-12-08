package apply

import (
	"errors"
	"path/filepath"
	"testing"
	"time"

	"wgpanel/internal/store"
)

// TestPendingRetryLifecycle drives the self-healing queue directly:
// failures park an interface, PendingRetry rate-limits, success clears.
func TestPendingRetryLifecycle(t *testing.T) {
	st, err := store.Open(filepath.Join(t.TempDir(), "panel.db"))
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

	a := &Applier{Store: st} // Runner unused by the pending path

	if got := a.PendingRetry(0); got != nil {
		t.Fatalf("fresh applier must have nothing pending, got %v", got)
	}

	boom := errors.New("fork/exec /usr/bin/awg-quick: resource temporarily unavailable")

	// failure parks the interface
	a.markPending(ifc.ID, boom)
	got := a.PendingRetry(0)
	if len(got) != 1 || got[0].ID != ifc.ID {
		t.Fatalf("PendingRetry(0) = %+v, want the failed interface", got)
	}
	// rate limit: within minEvery it must NOT be returned again
	if got := a.PendingRetry(time.Hour); got != nil {
		t.Fatalf("PendingRetry(hour) must rate-limit, got %+v", got)
	}
	// after the window it is offered again
	a.pendingMu.Lock()
	a.pendingAt[ifc.ID] = time.Now().Add(-2 * time.Hour)
	a.pendingMu.Unlock()
	got = a.PendingRetry(time.Hour)
	if len(got) != 1 {
		t.Fatalf("PendingRetry after window = %+v, want the interface", got)
	}
	// success clears it
	a.markPending(ifc.ID, nil)
	if got := a.PendingRetry(0); got != nil {
		t.Fatalf("success must clear pending, got %+v", got)
	}

	// a deleted interface is dropped from the queue, never returned
	a.markPending(ifc.ID, boom)
	if err := st.DeleteInterface(ifc.ID); err != nil {
		t.Fatal(err)
	}
	if got := a.PendingRetry(0); got != nil {
		t.Fatalf("deleted interface must be dropped, got %+v", got)
	}
}
