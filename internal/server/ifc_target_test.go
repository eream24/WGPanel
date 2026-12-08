package server

import (
	"net/http"
	"net/url"
	"strings"
	"testing"
	"time"

	"wgpanel/internal/store"
	"wgpanel/internal/wg"
)

// Regression tests for v1.4.2:
//   1. the add-user form must target the interface tab it was opened from
//      (hidden "ifc" field). Before, every POST fell back to the FIRST
//      interface, so wg1 could never receive a user from the dashboard.
//   2. enabled peers without a fresh handshake render the GRAY "offline"
//      dot — the old "idle" class kept an amber dot forever.

func seedSecondInterface(t *testing.T, st *store.Store) *store.Interface {
	t.Helper()
	ifc := &store.Interface{
		Name: "wg1", Device: "wg1", ListenPort: 7746,
		PrivateKey: "Q", PublicKey: "Q",
		Address: "10.8.0.1/24", IPv4CIDR: "10.8.0.0/24",
		IsAWG: 1, Jc: 7, Jmin: 10, Jmax: 1000, S1: 128, S2: 56,
		H1: "1", H2: "2", H3: "3", H4: "4",
		Enabled: 1,
	}
	id, err := st.CreateInterface(ifc)
	if err != nil {
		t.Fatal(err)
	}
	ifc.ID = id
	return ifc
}

func TestPeerCreateTargetsFormInterface(t *testing.T) {
	ts, st := newTestServer(t)
	wg1 := seedSecondInterface(t, st)
	client, csrf := login(t, ts, "admin", "testpass123")

	// (1) the dashboard form posts the hidden ifc field of the CURRENT tab
	res, err := client.PostForm(ts.URL+"/peers/create", url.Values{
		"csrf": {csrf}, "ifc": {testItoa(wg1.ID)}, "back": {"/?ifc=" + testItoa(wg1.ID)},
		"name": {"carol"},
	})
	if err != nil {
		t.Fatal(err)
	}
	res.Body.Close()
	if res.StatusCode != 302 {
		t.Fatalf("create on wg1: status = %d", res.StatusCode)
	}
	if q := locQ(t, res); q.Get("err") != "" {
		t.Fatalf("create on wg1 returned error: %s", q.Get("err"))
	}
	peers1, _ := st.ListPeers(wg1.ID)
	if len(peers1) != 1 || peers1[0].Name != "carol" {
		t.Fatalf("carol must land on wg1, got %+v", peers1)
	}
	peers0, _ := st.ListPeers(1)
	if len(peers0) != 0 {
		t.Fatalf("wg0 must stay empty, got %+v", peers0)
	}

	// (2) a post WITHOUT the ifc field (old bookmark / API style) still
	// targets the first interface — the documented fallback
	res2, err := client.PostForm(ts.URL+"/peers/create", url.Values{
		"csrf": {csrf}, "back": {"/"}, "name": {"dave"},
	})
	if err != nil {
		t.Fatal(err)
	}
	res2.Body.Close()
	peers0b, _ := st.ListPeers(1)
	if len(peers0b) != 1 || peers0b[0].Name != "dave" {
		t.Fatalf("dave must fall back to wg0, got %+v", peers0b)
	}
}

func TestBuildPeerViewsOfflineDotIsGray(t *testing.T) {
	ts, st := newTestServer(t)
	client, csrf := login(t, ts, "admin", "testpass123")

	for _, name := range []string{"fresh", "stale", "newbie"} {
		res, err := client.PostForm(ts.URL+"/peers/create", url.Values{
			"csrf": {csrf}, "name": {name},
		})
		if err != nil {
			t.Fatal(err)
		}
		res.Body.Close()
	}
	peers, _ := st.ListPeers(1)
	if len(peers) != 3 {
		t.Fatalf("want 3 peers, got %d", len(peers))
	}

	now := time.Now().Unix()
	const threshold = 180
	live := map[string]wg.PeerDump{}
	for _, p := range peers {
		switch p.Name {
		case "fresh":
			live[p.PublicKey] = wg.PeerDump{PublicKey: p.PublicKey, LastHandshake: now - 20}
		case "stale":
			// connected hours ago — OFFLINE, not amber-idle
			live[p.PublicKey] = wg.PeerDump{PublicKey: p.PublicKey, LastHandshake: now - 7200}
		case "newbie":
			// never handshaked — gray too
			live[p.PublicKey] = wg.PeerDump{PublicKey: p.PublicKey, LastHandshake: 0}
		}
	}
	views := buildPeerViews(st, peers, "2030-01", threshold, live)
	got := map[string]string{}
	for _, v := range views {
		got[v.Name] = v.OnlineClass
	}
	if got["fresh"] != "online" {
		t.Fatalf("fresh handshake must be online, got %q", got["fresh"])
	}
	if got["stale"] != "offline" {
		t.Fatalf("stale handshake must be gray offline, got %q", got["stale"])
	}
	if got["newbie"] != "offline" {
		t.Fatalf("never-handshaked must be gray offline, got %q", got["newbie"])
	}
	if strings.Contains(strings.Join([]string{got["fresh"], got["stale"], got["newbie"]}, ","), "idle") {
		t.Fatal("the amber idle class must no longer be produced")
	}
	_ = http.StatusOK // keep net/http import stable if assertions change
}
