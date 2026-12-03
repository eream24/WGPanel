package store

import (
	"database/sql"
	"path/filepath"
	"testing"
	"time"

	_ "modernc.org/sqlite"
)

func openTest(t *testing.T) *Store {
	t.Helper()
	dir := t.TempDir()
	s, err := Open(filepath.Join(dir, "panel.db"))
	if err != nil {
		t.Fatalf("open: %v", err)
	}
	t.Cleanup(func() { s.Close() })
	return s
}

func TestInterfaceCRUD(t *testing.T) {
	s := openTest(t)
	ifc := &Interface{
		Name: "wg0", Device: "wg0", ListenPort: 7745,
		PrivateKey: "PRIV", PublicKey: "PUB",
		Address: "10.7.0.1/24", IPv4CIDR: "10.7.0.0/24",
		IsAWG: 1, Enabled: 1,
	}
	id, err := s.CreateInterface(ifc)
	if err != nil {
		t.Fatal(err)
	}
	got, err := s.GetInterface(id)
	if err != nil || got == nil {
		t.Fatalf("get: %v", err)
	}
	if got.Device != "wg0" || got.ListenPort != 7745 {
		t.Fatalf("roundtrip wrong: %+v", got)
	}
	got.PostUp = "/postup.sh"
	if err := s.UpdateInterface(got); err != nil {
		t.Fatal(err)
	}
	got2, _ := s.GetInterface(id)
	if got2.PostUp != "/postup.sh" {
		t.Fatal("update lost")
	}
}

func TestPeerAllocationAndCRUD(t *testing.T) {
	s := openTest(t)
	ifc := &Interface{
		Name: "wg0", Device: "wg0", ListenPort: 7745,
		PrivateKey: "P", PublicKey: "P",
		Address: "10.7.0.1/24", IPv4CIDR: "10.7.0.0/24", Enabled: 1,
	}
	id, _ := s.CreateInterface(ifc)

	ip, err := s.NextFreeIPv4(id, "10.7.0.0/24", "10.7.0.1/24")
	if err != nil || ip != "10.7.0.2/32" {
		t.Fatalf("first allocation = %s, %v", ip, err)
	}
	p := &Peer{
		InterfaceID: id, Name: "alice",
		PublicKey: "PKA", AllowedIPs: ip, IPv4Address: "10.7.0.2",
		Enabled: 1, LastRxRaw: -1, LastTxRaw: -1,
	}
	pid, err := s.CreatePeer(p)
	if err != nil {
		t.Fatal(err)
	}
	ip2, err := s.NextFreeIPv4(id, "10.7.0.0/24", "10.7.0.1/24")
	if err != nil || ip2 != "10.7.0.3/32" {
		t.Fatalf("second allocation = %s, %v", ip2, err)
	}

	if err := s.SetPeerEnabled(pid, false); err != nil {
		t.Fatal(err)
	}
	got, _ := s.GetPeer(pid)
	if got.Enabled != 0 {
		t.Fatal("disable failed")
	}
	if err := s.ResetPeerStats(pid); err != nil {
		t.Fatal(err)
	}
	if err := s.DeletePeer(pid); err != nil {
		t.Fatal(err)
	}
	if _, err := s.GetPeer(pid); err != ErrNotFound {
		t.Fatalf("want ErrNotFound, got %v", err)
	}
}

func TestTrafficAccounting(t *testing.T) {
	s := openTest(t)
	ifc := &Interface{Name: "i", Device: "d", ListenPort: 1, PrivateKey: "p", PublicKey: "p", Address: "10.7.0.1/24", IPv4CIDR: "10.7.0.0/24", Enabled: 1}
	id, _ := s.CreateInterface(ifc)
	p := &Peer{InterfaceID: id, Name: "x", PublicKey: "PX", AllowedIPs: "10.7.0.2/32", Enabled: 1}
	pid, _ := s.CreatePeer(p)

	now := time.Now()
	today := now.Format("2006-01-02")
	ym := now.Format("2006-01")

	if err := s.UpsertTraffic(pid, today, 1000, 500); err != nil {
		t.Fatal(err)
	}
	if err := s.UpsertTraffic(pid, today, 2000, 500); err != nil {
		t.Fatal(err)
	}
	used, err := s.MonthUsage(pid, ym)
	if err != nil {
		t.Fatal(err)
	}
	if used != 4000 {
		t.Fatalf("month usage = %d, want 4000", used)
	}

	// accumulated totals must be maintained by the poller's UPDATE path
	if _, err := s.DB.Exec(`UPDATE peers SET rx_total = rx_total + ?, tx_total = tx_total + ? WHERE id=?`, 3000, 1000, pid); err != nil {
		t.Fatal(err)
	}
	rx, tx, err := s.TotalsByInterface(id)
	if err != nil || rx != 3000 || tx != 1000 {
		t.Fatalf("totals = %d/%d, %v", rx, tx, err)
	}

	since := now.AddDate(0, 0, -6).Format("2006-01-02")
	pts, err := s.DailySeriesByInterface(id, since)
	if err != nil {
		t.Fatal(err)
	}
	filled := FillDays(pts, 7, now)
	if len(filled) != 7 {
		t.Fatalf("fill days = %d, want 7", len(filled))
	}
}

func TestAdminsAndSessions(t *testing.T) {
	s := openTest(t)
	n, _ := s.CountAdmins()
	if n != 0 {
		t.Fatal("fresh DB must have no admins")
	}
	id, err := s.CreateAdmin("admin", "hash")
	if err != nil {
		t.Fatal(err)
	}
	a, err := s.GetAdminByUsername("admin")
	if err != nil || a.ID != id {
		t.Fatal("get by username failed")
	}
	a2, err := s.GetAdminByID(id)
	if err != nil || a2.Username != "admin" {
		t.Fatal("get by id failed")
	}

	tok := "tok-1"
	if err := s.CreateSession(tok, id, "csrf-1", time.Hour); err != nil {
		t.Fatal(err)
	}
	sess, err := s.GetSession(tok)
	if err != nil || sess.CSRF != "csrf-1" {
		t.Fatal("session roundtrip failed")
	}
	if err := s.DeleteSession(tok); err != nil {
		t.Fatal(err)
	}
	if _, err := s.GetSession(tok); err == nil {
		t.Fatal("deleted session still exists")
	}
}

func TestBackup(t *testing.T) {
	s := openTest(t)
	dir := t.TempDir()
	dst := filepath.Join(dir, "backup.db")
	if err := s.BackupTo(dst); err != nil {
		t.Fatalf("backup: %v", err)
	}
	s2, err := Open(dst)
	if err != nil {
		t.Fatalf("open backup: %v", err)
	}
	defer s2.Close()
	if n, _ := s2.CountAdmins(); n != 0 {
		t.Fatal("backup content mismatch")
	}
}

func TestEvents(t *testing.T) {
	s := openTest(t)
	s.InsertEvent("peer.create", 5, "alice")
	s.InsertEvent("import.done", 0, "done")
	evs, err := s.RecentEvents(10)
	if err != nil {
		t.Fatal(err)
	}
	if len(evs) != 2 || evs[0].Type != "import.done" {
		t.Fatalf("events wrong: %+v", evs)
	}
}

// TestMigrationCrashSafety reproduces the states a crash during migration can
// leave behind and requires that the panel still starts on all of them.
func TestMigrationCrashSafety(t *testing.T) {
	// Case 1 (the real-world bug): the OLD two-statement migrate ran
	// ALTER TABLE, then crashed BEFORE stamping user_version. The column
	// exists but the version is still 1 — the next start must not die on
	// "duplicate column name speed_mbps".
	t.Run("column present, version stale", func(t *testing.T) {
		path := filepath.Join(t.TempDir(), "panel.db")
		db, err := sql.Open("sqlite", "file:"+path)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := db.Exec(schema); err != nil {
			t.Fatal(err)
		}
		if _, err := db.Exec(`ALTER TABLE peers ADD COLUMN speed_mbps INTEGER NOT NULL DEFAULT 0`); err != nil {
			t.Fatal(err)
		}
		db.Close()

		s, err := Open(path)
		if err != nil {
			t.Fatalf("open on half-migrated db must succeed: %v", err)
		}
		defer s.Close()
		assertMigrated(t, s)
	})

	// Case 2: user_version stamped but the column is missing (would only be
	// possible with a rollback-style crash). The applied() guard must detect
	// the missing change and apply it.
	t.Run("version stamped, column missing", func(t *testing.T) {
		path := filepath.Join(t.TempDir(), "panel.db")
		db, err := sql.Open("sqlite", "file:"+path)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := db.Exec(schema); err != nil {
			t.Fatal(err)
		}
		if _, err := db.Exec(`PRAGMA user_version = 2`); err != nil {
			t.Fatal(err)
		}
		db.Close()

		s, err := Open(path)
		if err != nil {
			t.Fatalf("open: %v", err)
		}
		defer s.Close()
		assertMigrated(t, s)
	})

	// Case 3: fresh database — one clean pass to v4.
	t.Run("fresh", func(t *testing.T) {
		s := openTest(t)
		assertMigrated(t, s)
	})
}

func assertMigrated(t *testing.T, s *Store) {
	t.Helper()
	var v int
	if err := s.DB.QueryRow("PRAGMA user_version").Scan(&v); err != nil || v != 4 {
		t.Fatalf("user_version = %d (%v), want 4", v, err)
	}
	var n int
	if err := s.DB.QueryRow(`SELECT COUNT(*) FROM peers WHERE speed_mbps = 0`).Scan(&n); err != nil {
		t.Fatalf("speed_mbps column not usable: %v", err)
	}
	// v3 additions must be present and usable
	if err := s.DB.QueryRow(`SELECT COUNT(*) FROM interfaces WHERE hpk = '' AND cpad = '' AND rand_trailers = 0`).Scan(&n); err != nil {
		t.Fatalf("AWG 3 columns not usable: %v", err)
	}
	if err := s.DB.QueryRow(`SELECT COUNT(*) FROM one_time_links`).Scan(&n); err != nil {
		t.Fatalf("one_time_links table not usable: %v", err)
	}
	// v4 additions must be present and usable
	if err := s.DB.QueryRow(`SELECT COUNT(*) FROM peers WHERE rekey_after_time = '' AND keepalive_range = ''`).Scan(&n); err != nil {
		t.Fatalf("AWG 3 client-option columns not usable: %v", err)
	}
}

// TestListPeersNumericOrder: tunnel IPs must sort NUMERICALLY (10.7.0.2
// before 10.7.0.10) — the text column's string order is wrong.
func TestListPeersNumericOrder(t *testing.T) {
	s := openTest(t)
	ifc := &Interface{Name: "wg0", Device: "wg0", ListenPort: 7745,
		PrivateKey: "p", PublicKey: "p", Address: "10.7.0.1/24",
		IPv4CIDR: "10.7.0.0/24", Enabled: 1}
	id, err := s.CreateInterface(ifc)
	if err != nil {
		t.Fatal(err)
	}
	ips := []string{"10.7.0.10", "10.7.0.2", "10.7.0.100", "10.7.0.9"}
	for i, ip := range ips {
		if _, err := s.CreatePeer(&Peer{InterfaceID: id, Name: "u" + ip,
			PublicKey: "PK" + ip, AllowedIPs: ip + "/32", IPv4Address: ip,
			Enabled: 1, LastRxRaw: -1, LastTxRaw: -1}); err != nil {
			t.Fatal(err)
		}
		_ = i
	}
	peers, err := s.ListPeers(id)
	if err != nil {
		t.Fatal(err)
	}
	want := []string{"10.7.0.2", "10.7.0.9", "10.7.0.10", "10.7.0.100"}
	if len(peers) != len(want) {
		t.Fatalf("got %d peers, want %d", len(peers), len(want))
	}
	for i, p := range peers {
		if p.IPv4Address != want[i] {
			t.Fatalf("position %d = %s, want %s (string order bug)", i, p.IPv4Address, want[i])
		}
	}
}
