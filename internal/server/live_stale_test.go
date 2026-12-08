package server

import (
	"path/filepath"
	"testing"
	"time"

	"wgpanel/internal/store"
	"wgpanel/internal/wg"
)

type liveTestLogger struct{}

func (liveTestLogger) Printf(string, ...any) {}

// forceRefresh backdates the snapshot timestamp so liveDumps takes a new
// sample while KEEPING the previous snapshot (what the TTL expiry does in
// production — s.live = nil would also drop `prev`, which is the state under
// test).
func forceRefresh(s *Server) {
	s.live.ts = time.Now().Add(-liveTTL)
}

// TestLiveDumpsStalenessWindow is the regression test for the v1.4 "connected
// peer shows orange for hours" bug: while dumps fail, the previous snapshot
// may only be served for liveStaleAfter; after that the callers fall back to
// the database instead of the panel claiming hours-old data is live. The
// moment dumps work again, fresh data flows within one liveTTL.
func TestLiveDumpsStalenessWindow(t *testing.T) {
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
	priv, _ := wg.GeneratePrivateKey()
	pub, _ := wg.PublicKeyFromPrivate(priv)
	peer := &store.Peer{InterfaceID: ifc.ID, Name: "alice", PublicKey: pub,
		AllowedIPs: "10.7.0.2/32", IPv4Address: "10.7.0.2", Enabled: 1}
	if _, err := st.CreatePeer(peer); err != nil {
		t.Fatal(err)
	}

	runner := wg.NewRunner("", true, true) // mock kernel
	s := &Server{Store: st, Runner: runner, Log: liveTestLogger{}}

	// 1. device absent → dump fails → no data at all (never fabricated)
	if got := s.liveDumps(); len(got) != 0 {
		t.Fatalf("first failing dump must return no data, got %v", got)
	}

	// 2. device appears → dump succeeds → data cached
	runner.MockSeedPeer("wg0", pub, false)
	runner.MockSetCounters("wg0", pub, 1000, 500)
	forceRefresh(s)
	got := s.liveDumps()
	if len(got["wg0"]) != 1 {
		t.Fatalf("successful dump must return the peer, got %v", got)
	}

	// 3. device vanishes (dump failures) — WITHIN the stale window the last
	// good snapshot is still served (slightly old beats blank)
	runner.MockRemoveDevice("wg0")
	forceRefresh(s)
	got = s.liveDumps()
	if len(got["wg0"]) != 1 {
		t.Fatalf("within the stale window the last good snapshot must be served, got %v", got)
	}

	// 4. past the stale window the aged data is NOT served anymore — the
	// panel stops claiming freshness it does not have
	forceRefresh(s)
	s.liveGood["wg0"] = time.Now().Add(-2 * liveStaleAfter)
	got = s.liveDumps()
	if len(got) != 0 {
		t.Fatalf("aged-out snapshot must be dropped, got %v", got)
	}
	// and liveHandshake falls back to the database value
	if hs := s.liveHandshake("wg0", pub, 12345); hs != 12345 {
		t.Fatalf("liveHandshake must fall back to the DB value, got %d", hs)
	}

	// 5. dump works again → fresh data within one cycle
	runner.MockSeedPeer("wg0", pub, false)
	runner.MockSetCounters("wg0", pub, 2000, 900)
	forceRefresh(s)
	got = s.liveDumps()
	if len(got["wg0"]) != 1 || got["wg0"][pub].RxBytes != 2000 {
		t.Fatalf("recovery must serve fresh data, got %v", got)
	}
}
