package poller

import (
	"path/filepath"
	"testing"
	"time"

	"wgpanel/internal/apply"
	"wgpanel/internal/store"
	"wgpanel/internal/wg"
)

type testLogger struct{}

func (testLogger) Printf(string, ...any) {}

func setup(t *testing.T) (*store.Store, *wg.Runner, *Poller, string) {
	t.Helper()
	dir := t.TempDir()
	st, err := store.Open(filepath.Join(dir, "panel.db"))
	if err != nil {
		t.Fatalf("open: %v", err)
	}
	t.Cleanup(func() { st.Close() })
	runner := wg.NewRunner(dir, true, true)
	ap := &apply.Applier{Store: st, Runner: runner}
	pl := New(st, runner, ap, 15*time.Second, testLogger{})
	return st, runner, pl, dir
}

func TestDeltaAccumulationAndReset(t *testing.T) {
	st, runner, pl, _ := setup(t)

	ifc := &store.Interface{
		Name: "wg0", Device: "wg0", ListenPort: 7745,
		PrivateKey: "P", PublicKey: "P",
		Address: "10.7.0.1/24", IPv4CIDR: "10.7.0.0/24", Enabled: 1,
	}
	ifcID, _ := st.CreateInterface(ifc)

	priv, _ := wg.GeneratePrivateKey()
	pub, _ := wg.PublicKeyFromPrivate(priv)
	p := &store.Peer{
		InterfaceID: ifcID, Name: "alice",
		PublicKey: pub, AllowedIPs: "10.7.0.2/32", IPv4Address: "10.7.0.2",
		Enabled: 1, LastRxRaw: -1, LastTxRaw: -1,
	}
	pid, _ := st.CreatePeer(p)

	runner.MockSeedPeer("wg0", pub, false)
	runner.MockSetCounters("wg0", pub, 1000, 500)

	// first tick: baseline only, nothing counted
	pl.FinalPoll()
	got, _ := st.GetPeer(pid)
	if got.RxTotal != 0 || got.TxTotal != 0 || got.LastRxRaw != 1000 {
		t.Fatalf("baseline wrong: rx=%d tx=%d raw=%d", got.RxTotal, got.TxTotal, got.LastRxRaw)
	}

	// traffic grows
	runner.MockSetCounters("wg0", pub, 1500, 900)
	pl.FinalPoll()
	got, _ = st.GetPeer(pid)
	if got.RxTotal != 500 || got.TxTotal != 400 {
		t.Fatalf("delta wrong: rx=%d tx=%d", got.RxTotal, got.TxTotal)
	}

	// kernel counters reset (interface restart) → full current value counts
	runner.MockSetCounters("wg0", pub, 200, 100)
	pl.FinalPoll()
	got, _ = st.GetPeer(pid)
	if got.RxTotal != 700 || got.TxTotal != 500 {
		t.Fatalf("reset detection wrong: rx=%d tx=%d", got.RxTotal, got.TxTotal)
	}

	// daily rollup must reflect the deltas
	ym := time.Now().Format("2006-01")
	used, _ := st.MonthUsage(pid, ym)
	if used != 1200 {
		t.Fatalf("month usage = %d, want 1200", used)
	}
}

func TestMissingPeerInvalidatesBaseline(t *testing.T) {
	st, runner, pl, _ := setup(t)
	ifc := &store.Interface{
		Name: "wg0", Device: "wg0", ListenPort: 7745,
		PrivateKey: "P", PublicKey: "P",
		Address: "10.7.0.1/24", IPv4CIDR: "10.7.0.0/24", Enabled: 1,
	}
	ifcID, _ := st.CreateInterface(ifc)
	priv, _ := wg.GeneratePrivateKey()
	pub, _ := wg.PublicKeyFromPrivate(priv)
	p := &store.Peer{
		InterfaceID: ifcID, Name: "bob",
		PublicKey: pub, AllowedIPs: "10.7.0.2/32", IPv4Address: "10.7.0.2",
		Enabled: 1, LastRxRaw: -1, LastTxRaw: -1,
	}
	pid, _ := st.CreatePeer(p)

	runner.MockSeedPeer("wg0", pub, false)
	runner.MockSetCounters("wg0", pub, 1000, 0)
	pl.FinalPoll()

	// peer removed from interface (disable + syncconf)
	runner.MockSetCounters("wg0", pub, 0, 0)
	// simulate removal: drop from mock device
	runner.MockRemovePeer("wg0", pub)
	pl.FinalPoll()
	got, _ := st.GetPeer(pid)
	if got.LastRxRaw != -1 || got.SpeedRx != 0 {
		t.Fatalf("baseline not invalidated: %+v", got)
	}

	// peer returns with fresh counters → baselines again, nothing counted
	runner.MockSeedPeer("wg0", pub, false)
	runner.MockSetCounters("wg0", pub, 300, 100)
	pl.FinalPoll()
	got, _ = st.GetPeer(pid)
	if got.RxTotal != 0 || got.LastRxRaw != 300 {
		t.Fatalf("re-baseline wrong: rx=%d raw=%d", got.RxTotal, got.LastRxRaw)
	}
}

func TestQuotaAutoDisable(t *testing.T) {
	st, runner, pl, _ := setup(t)
	ifc := &store.Interface{
		Name: "wg0", Device: "wg0", ListenPort: 7745,
		PrivateKey: "P", PublicKey: "P",
		Address: "10.7.0.1/24", IPv4CIDR: "10.7.0.0/24", Enabled: 1,
	}
	ifcID, _ := st.CreateInterface(ifc)
	priv, _ := wg.GeneratePrivateKey()
	pub, _ := wg.PublicKeyFromPrivate(priv)
	p := &store.Peer{
		InterfaceID: ifcID, Name: "quota-user",
		PublicKey: pub, AllowedIPs: "10.7.0.2/32", IPv4Address: "10.7.0.2",
		Enabled:    1,
		QuotaBytes: 200,
		LastRxRaw:  -1, LastTxRaw: -1,
	}
	pid, _ := st.CreatePeer(p)
	runner.MockSeedPeer("wg0", pub, false)
	runner.MockSetCounters("wg0", pub, 900, 200)
	pl.FinalPoll() // baseline only: nothing counted yet
	// baseline stored, month usage still 0 → not disabled yet
	if got, _ := st.GetPeer(pid); got.Enabled != 1 {
		t.Fatal("must not disable on baseline tick")
	}

	// exceed quota: 300 more bytes counted → 1100 total >= 1000 quota
	runner.MockSetCounters("wg0", pub, 1200, 200)
	pl.FinalPoll()
	got, _ := st.GetPeer(pid)
	if got.Enabled != 0 {
		t.Fatal("quota exceeded must auto-disable the peer")
	}
	// event logged
	evs, _ := st.RecentEvents(5)
	found := false
	for _, e := range evs {
		if e.Type == "peer.disable.auto" && e.PeerID == pid {
			found = true
		}
	}
	if !found {
		t.Fatal("auto-disable event missing")
	}
}

func TestExpiryAutoDisable(t *testing.T) {
	st, runner, pl, _ := setup(t)
	ifc := &store.Interface{
		Name: "wg0", Device: "wg0", ListenPort: 7745,
		PrivateKey: "P", PublicKey: "P",
		Address: "10.7.0.1/24", IPv4CIDR: "10.7.0.0/24", Enabled: 1,
	}
	ifcID, _ := st.CreateInterface(ifc)
	priv, _ := wg.GeneratePrivateKey()
	pub, _ := wg.PublicKeyFromPrivate(priv)
	p := &store.Peer{
		InterfaceID: ifcID, Name: "expired-user",
		PublicKey: pub, AllowedIPs: "10.7.0.2/32", IPv4Address: "10.7.0.2",
		Enabled:   1,
		ExpiresAt: "2020-01-01T00:00:00Z",
		LastRxRaw: -1, LastTxRaw: -1,
	}
	pid, _ := st.CreatePeer(p)
	runner.MockSeedPeer("wg0", pub, false)
	pl.FinalPoll()
	got, _ := st.GetPeer(pid)
	if got.Enabled != 0 {
		t.Fatal("expired peer must be auto-disabled")
	}
}

func TestQuotaAutoReenableNextMonth(t *testing.T) {
	st, runner, pl, _ := setup(t)
	ifc := &store.Interface{
		Name: "wg0", Device: "wg0", ListenPort: 7745,
		PrivateKey: "P", PublicKey: "P",
		Address: "10.7.0.1/24", IPv4CIDR: "10.7.0.0/24", Enabled: 1,
	}
	ifcID, _ := st.CreateInterface(ifc)

	mk := func(name, ip string) (int64, string) {
		priv, _ := wg.GeneratePrivateKey()
		pub, _ := wg.PublicKeyFromPrivate(priv)
		id, err := st.CreatePeer(&store.Peer{
			InterfaceID: ifcID, Name: name,
			PublicKey: pub, AllowedIPs: ip + "/32", IPv4Address: ip,
			Enabled: 0, QuotaBytes: 1000, LastRxRaw: -1, LastTxRaw: -1,
		})
		if err != nil {
			t.Fatalf("create %s: %v", name, err)
		}
		return id, pub
	}
	quotaID, quotaPub := mk("quota-off", "10.7.0.2")
	manualID, _ := mk("manual-off", "10.7.0.3")
	runner.MockSeedPeer("wg0", quotaPub, false) // brings the mock device up

	// quota-off was disabled by the quota in an earlier month; manual-off has no marker
	if err := st.SetSetting(quotaMarkKey(quotaID), "2000-01"); err != nil {
		t.Fatal(err)
	}
	pl.FinalPoll()

	if got, _ := st.GetPeer(quotaID); got.Enabled != 1 {
		t.Fatal("quota-disabled peer must be re-enabled in a new month")
	}
	if got, _ := st.GetPeer(manualID); got.Enabled != 0 {
		t.Fatal("manually disabled peer must stay disabled")
	}
	if v, _ := st.GetSetting(quotaMarkKey(quotaID), ""); v != "" {
		t.Fatal("quota marker must be cleared after re-enable")
	}
}
