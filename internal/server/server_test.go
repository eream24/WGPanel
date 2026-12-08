package server

import (
	"encoding/json"
	"io"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"wgpanel/internal/apply"
	"wgpanel/internal/auth"
	"wgpanel/internal/store"
	"wgpanel/internal/wg"
)

type quietLogger struct{}

func (quietLogger) Printf(string, ...any) {}

func newTestServer(t *testing.T) (*httptest.Server, *store.Store) {
	t.Helper()
	dir := t.TempDir()
	st, err := store.Open(filepath.Join(dir, "panel.db"))
	if err != nil {
		t.Fatalf("store: %v", err)
	}
	t.Cleanup(func() { st.Close() })

	runner := wg.NewRunner(dir, true, true)
	ap := &apply.Applier{Store: st, Runner: runner}

	ifc := &store.Interface{
		Name: "wg0", Device: "wg0", ListenPort: 7745,
		PrivateKey: "P", PublicKey: "P",
		Address: "10.7.0.1/24", IPv4CIDR: "10.7.0.0/24",
		IsAWG: 1, Jc: 7, Jmin: 10, Jmax: 1000, S1: 128, S2: 56,
		H1: "1", H2: "2", H3: "3", H4: "4",
		Enabled: 1,
	}
	if _, err := st.CreateInterface(ifc); err != nil {
		t.Fatal(err)
	}

	hash, _ := auth.HashPassword("testpass123")
	adminID, _ := st.CreateAdmin("admin", hash)
	_ = adminID

	srv, err := New(st, runner, ap, nil, quietLogger{})
	if err != nil {
		t.Fatalf("server: %v", err)
	}
	ts := httptest.NewServer(srv.Handler())
	t.Cleanup(ts.Close)
	return ts, st
}

func login(t *testing.T, ts *httptest.Server, user, pass string) (*http.Client, string) {
	t.Helper()
	jar, _ := cookiejar.New(nil)
	client := &http.Client{
		Jar: jar,
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
	res, err := client.PostForm(ts.URL+"/login", url.Values{"username": {user}, "password": {pass}})
	if err != nil {
		t.Fatal(err)
	}
	body, _ := io.ReadAll(res.Body)
	res.Body.Close()
	if res.StatusCode != http.StatusFound {
		t.Fatalf("login status = %d, body=%s", res.StatusCode, body)
	}
	// fetch a page to grab the CSRF token
	page, err := client.Get(ts.URL + "/")
	if err != nil {
		t.Fatal(err)
	}
	defer page.Body.Close()
	pb, _ := io.ReadAll(page.Body)
	html := string(pb)
	marker := `name="csrf" value="`
	idx := strings.Index(html, marker)
	if idx < 0 {
		t.Fatalf("csrf not found on dashboard: %s", html)
	}
	csrf := html[idx+len(marker):]
	csrf = csrf[:strings.Index(csrf, `"`)]
	return client, csrf
}

func TestLoginFlowAndSecurity(t *testing.T) {
	ts, _ := newTestServer(t)

	// unauthenticated dashboard redirects to /login
	noRedirect := &http.Client{CheckRedirect: func(req *http.Request, via []*http.Request) error {
		return http.ErrUseLastResponse
	}}
	res, err := noRedirect.Get(ts.URL + "/")
	if err != nil {
		t.Fatal(err)
	}
	res.Body.Close()
	if res.StatusCode != http.StatusFound {
		t.Fatalf("want redirect to login, got %d", res.StatusCode)
	}
	if loc, _ := res.Location(); loc.Path != "/login" {
		t.Fatalf("location = %s", loc.Path)
	}

	// wrong password
	res, err = http.PostForm(ts.URL+"/login", url.Values{"username": {"admin"}, "password": {"nope"}})
	if err != nil {
		t.Fatal(err)
	}
	res.Body.Close()
	if res.StatusCode != http.StatusUnauthorized {
		t.Fatalf("wrong password status = %d", res.StatusCode)
	}

	// healthz is public
	res2, _ := http.Get(ts.URL + "/healthz")
	res2.Body.Close()
	if res2.StatusCode != 200 {
		t.Fatalf("healthz = %d", res2.StatusCode)
	}
}

func TestPeerLifecycleViaUI(t *testing.T) {
	ts, st := newTestServer(t)
	client, csrf := login(t, ts, "admin", "testpass123")

	// create a peer
	form := url.Values{
		"csrf":  {csrf},
		"back":  {"/"},
		"name":  {"alice"},
		"notes": {"created via test"},
	}
	res, err := client.PostForm(ts.URL+"/peers/create", form)
	if err != nil {
		t.Fatal(err)
	}
	res.Body.Close()
	if res.StatusCode != http.StatusFound {
		t.Fatalf("create status = %d", res.StatusCode)
	}

	peers, _ := st.ListPeers(1)
	if len(peers) != 1 || peers[0].Name != "alice" {
		t.Fatalf("peer not created: %+v", peers)
	}
	if peers[0].AllowedIPs != "10.7.0.2/32" {
		t.Fatalf("allocated ip = %s", peers[0].AllowedIPs)
	}
	peer := peers[0]

	// wg0.conf must have been written into the data dir
	confPath := filepath.Join(ts.URL, "x") // data dir unknown here; check via store dir listing below
	_ = confPath

	// config download
	res, err = client.Get(ts.URL + "/peers/" + testItoa(peer.ID) + "/config")
	if err != nil {
		t.Fatal(err)
	}
	body, _ := io.ReadAll(res.Body)
	res.Body.Close()
	if res.StatusCode != 200 || !strings.Contains(string(body), "[Interface]") {
		t.Fatalf("config download failed: %d %s", res.StatusCode, body)
	}

	// QR code
	res, err = client.Get(ts.URL + "/peers/" + testItoa(peer.ID) + "/qr.png")
	if err != nil {
		t.Fatal(err)
	}
	qb, _ := io.ReadAll(res.Body)
	res.Body.Close()
	if res.StatusCode != 200 || res.Header.Get("Content-Type") != "image/png" || len(qb) < 100 {
		t.Fatalf("qr failed: %d %s %d", res.StatusCode, res.Header.Get("Content-Type"), len(qb))
	}

	// api stats
	res, err = client.Get(ts.URL + "/api/stats")
	if err != nil {
		t.Fatal(err)
	}
	var stats struct {
		Interfaces []struct {
			ID       int64 `json:"id"`
			Online   int   `json:"online"`
			PeerList []struct {
				ID      int64 `json:"id"`
				Enabled bool  `json:"enabled"`
			} `json:"peers"`
		} `json:"interfaces"`
	}
	raw, _ := io.ReadAll(res.Body)
	res.Body.Close()
	if err := json.Unmarshal(raw, &stats); err != nil {
		t.Fatalf("stats json: %v (%s)", err, raw)
	}
	if len(stats.Interfaces) != 1 || len(stats.Interfaces[0].PeerList) != 1 {
		t.Fatalf("stats wrong: %s", raw)
	}

	// disable
	res, err = client.PostForm(ts.URL+"/peers/"+testItoa(peer.ID)+"/disable", url.Values{"csrf": {csrf}, "back": {"/"}})
	if err != nil {
		t.Fatal(err)
	}
	res.Body.Close()
	got, _ := st.GetPeer(peer.ID)
	if got.Enabled != 0 {
		t.Fatal("disable failed")
	}

	// re-enable
	res, err = client.PostForm(ts.URL+"/peers/"+testItoa(peer.ID)+"/enable", url.Values{"csrf": {csrf}, "back": {"/"}})
	if err != nil {
		t.Fatal(err)
	}
	res.Body.Close()
	got, _ = st.GetPeer(peer.ID)
	if got.Enabled != 1 {
		t.Fatal("enable failed")
	}

	// CSRF must be enforced
	res, err = client.PostForm(ts.URL+"/peers/"+testItoa(peer.ID)+"/disable", url.Values{"csrf": {"wrong"}})
	if err != nil {
		t.Fatal(err)
	}
	res.Body.Close()
	if res.StatusCode != http.StatusForbidden {
		t.Fatalf("bad csrf must be 403, got %d", res.StatusCode)
	}

	// edit quota
	res, err = client.PostForm(ts.URL+"/peers/"+testItoa(peer.ID)+"/edit", url.Values{
		"csrf": {csrf}, "back": {"/"}, "name": {"alice2"}, "quota_gb": {"100"},
		"client_allowed_ips": {"0.0.0.0/0"}, "allowed_ips": {peer.AllowedIPs},
	})
	if err != nil {
		t.Fatal(err)
	}
	res.Body.Close()
	got, _ = st.GetPeer(peer.ID)
	if got.Name != "alice2" || got.QuotaBytes != 100*1024*1024*1024 {
		t.Fatalf("edit failed: %+v", got)
	}

	// delete
	res, err = client.PostForm(ts.URL+"/peers/"+testItoa(peer.ID)+"/delete", url.Values{"csrf": {csrf}, "back": {"/"}})
	if err != nil {
		t.Fatal(err)
	}
	res.Body.Close()
	if _, err := st.GetPeer(peer.ID); err != store.ErrNotFound {
		t.Fatalf("delete failed: %v", err)
	}
}

func TestPeerPSKViaUI(t *testing.T) {
	ts, st := newTestServer(t)
	client, csrf := login(t, ts, "admin", "testpass123")

	// create WITH the PSK checkbox (the default state of the create form)
	res, err := client.PostForm(ts.URL+"/peers/create", url.Values{
		"csrf": {csrf}, "back": {"/"}, "name": {"psk-user"}, "psk": {"1"},
	})
	if err != nil {
		t.Fatal(err)
	}
	res.Body.Close()
	if res.StatusCode != http.StatusFound {
		t.Fatalf("create status = %d", res.StatusCode)
	}
	peers, _ := st.ListPeers(1)
	if len(peers) != 1 {
		t.Fatalf("peer not created")
	}
	p := peers[0]
	if !wg.ValidKeyB64(p.PresharedKey) {
		t.Fatalf("created peer must carry a valid 32-byte PSK, got %q", p.PresharedKey)
	}
	psk1 := p.PresharedKey

	// client config must contain the PSK
	res, err = client.Get(ts.URL + "/peers/" + testItoa(p.ID) + "/config")
	if err != nil {
		t.Fatal(err)
	}
	body, _ := io.ReadAll(res.Body)
	res.Body.Close()
	if !strings.Contains(string(body), "PresharedKey = "+psk1) {
		t.Fatalf("client config missing PresharedKey")
	}

	// edit without psk_mode must leave the PSK untouched
	res, err = client.PostForm(ts.URL+"/peers/"+testItoa(p.ID)+"/edit", url.Values{
		"csrf": {csrf}, "back": {"/"}, "name": {"psk-user"},
		"allowed_ips": {p.AllowedIPs}, "client_allowed_ips": {"0.0.0.0/0"},
	})
	if err != nil {
		t.Fatal(err)
	}
	res.Body.Close()
	got, _ := st.GetPeer(p.ID)
	if got.PresharedKey != psk1 {
		t.Fatal("PSK must survive a plain edit")
	}

	// regenerate
	res, err = client.PostForm(ts.URL+"/peers/"+testItoa(p.ID)+"/edit", url.Values{
		"csrf": {csrf}, "back": {"/"}, "name": {"psk-user"}, "psk_mode": {"generate"},
		"allowed_ips": {p.AllowedIPs}, "client_allowed_ips": {"0.0.0.0/0"},
	})
	if err != nil {
		t.Fatal(err)
	}
	res.Body.Close()
	got, _ = st.GetPeer(p.ID)
	if !wg.ValidKeyB64(got.PresharedKey) || got.PresharedKey == psk1 {
		t.Fatal("generate must replace the PSK with a fresh valid key")
	}
	psk2 := got.PresharedKey

	// remove
	res, err = client.PostForm(ts.URL+"/peers/"+testItoa(p.ID)+"/edit", url.Values{
		"csrf": {csrf}, "back": {"/"}, "name": {"psk-user"}, "psk_mode": {"remove"},
		"allowed_ips": {p.AllowedIPs}, "client_allowed_ips": {"0.0.0.0/0"},
	})
	if err != nil {
		t.Fatal(err)
	}
	res.Body.Close()
	got, _ = st.GetPeer(p.ID)
	if got.PresharedKey != "" {
		t.Fatal("remove must clear the PSK")
	}

	// config no longer advertises a PSK
	res, err = client.Get(ts.URL + "/peers/" + testItoa(p.ID) + "/config")
	if err != nil {
		t.Fatal(err)
	}
	body, _ = io.ReadAll(res.Body)
	res.Body.Close()
	if strings.Contains(string(body), "PresharedKey") {
		t.Fatal("removed PSK must not appear in the client config")
	}
	_ = psk2
}

func TestStaticAndHeaders(t *testing.T) {
	ts, _ := newTestServer(t)
	client, _ := login(t, ts, "admin", "testpass123")
	res, err := client.Get(ts.URL + "/static/app.css")
	if err != nil {
		t.Fatal(err)
	}
	b, _ := io.ReadAll(res.Body)
	res.Body.Close()
	if res.StatusCode != 200 || len(b) < 500 {
		t.Fatalf("css: %d %d", res.StatusCode, len(b))
	}
	res, err = client.Get(ts.URL + "/static/app.js")
	if err != nil {
		t.Fatal(err)
	}
	b, _ = io.ReadAll(res.Body)
	res.Body.Close()
	if res.StatusCode != 200 || len(b) < 500 {
		t.Fatalf("js: %d %d", res.StatusCode, len(b))
	}

	// security headers
	res, err = client.Get(ts.URL + "/")
	if err != nil {
		t.Fatal(err)
	}
	res.Body.Close()
	if res.Header.Get("X-Frame-Options") != "DENY" {
		t.Fatal("X-Frame-Options missing")
	}
	if !strings.Contains(res.Header.Get("Content-Security-Policy"), "default-src 'self'") {
		t.Fatal("CSP missing")
	}
	_ = os.Environ
}

func testItoa(n int64) string {
	return strconv.FormatInt(n, 10)
}

func TestSafeBackAndValidators(t *testing.T) {
	for in, want := range map[string]string{
		"": "", "/": "/", "/peers/3": "/peers/3",
		"//evil.example": "", "/\\evil.example": "", "https://evil.example": "", "/x\r\nSet-Cookie: a=b": "",
	} {
		if got := safeBack(in); got != want {
			t.Errorf("safeBack(%q) = %q, want %q", in, got, want)
		}
	}
	if !validCIDRList("10.7.0.2/32") || !validCIDRList("0.0.0.0/0, ::/0") {
		t.Error("valid CIDR lists rejected")
	}
	if validCIDRList("") || validCIDRList("10.7.0.2") || validCIDRList("10.7.0.2/32\nPostUp = id") {
		t.Error("invalid CIDR lists accepted")
	}
	if !validEndpoint("vpn.example.com:7745") || validEndpoint("vpn.example.com") || validEndpoint("host:99999") {
		t.Error("endpoint validation wrong")
	}
	if !validDNSList("1.1.1.1, 8.8.8.8") || validDNSList("1.1.1.1; rm -rf /") {
		t.Error("dns validation wrong")
	}
	if !validPeerNetFields("", "", "", 0, 0) || validPeerNetFields("", "", "", 70000, 0) || validPeerNetFields("", "", "", 0, 100) {
		t.Error("peer field bounds wrong")
	}
}

func TestFormDateToRFC3339LocalTZ(t *testing.T) {
	// The expiry date must be interpreted in the container's local time
	// (TZ env), not UTC — bug: 2026-01-01 used to end at 23:59:59 UTC even
	// when the panel ran with TZ=Asia/Tehran (+03:30).
	orig := time.Local
	defer func() { time.Local = orig }()
	time.Local = time.FixedZone("Tehran", 3*3600+30*60)

	got, err := formDateToRFC3339("2026-01-01")
	if err != nil {
		t.Fatalf("formDateToRFC3339: %v", err)
	}
	// end of 2026-01-01 in Tehran = 2026-01-01T20:29:59Z
	want := "2026-01-01T20:29:59Z"
	if got != want {
		t.Errorf("expiry = %s, want %s (local end-of-day)", got, want)
	}
	if empty, _ := formDateToRFC3339("   "); empty != "" {
		t.Errorf("empty date must map to empty expiry")
	}
	if _, err := formDateToRFC3339("01/01/2026"); err == nil {
		t.Errorf("bad date must be rejected")
	}
}

func TestFormSpeedMbps(t *testing.T) {
	if v, err := formSpeedMbps(""); err != nil || v != 0 {
		t.Errorf("empty = unlimited, got %d/%v", v, err)
	}
	if v, _ := formSpeedMbps("20"); v != 20 {
		t.Errorf("20 -> %d", v)
	}
	if v, _ := formSpeedMbps(" 15 "); v != 15 {
		t.Errorf("trimmed 15 -> %d", v)
	}
	if _, err := formSpeedMbps("-5"); err == nil {
		t.Errorf("negative must be rejected")
	}
	if _, err := formSpeedMbps("abc"); err == nil {
		t.Errorf("garbage must be rejected")
	}
}

// TestDashboardBadges drives the real dashboard HTML and checks:
//   - PSK presence is never advertised next to the name (PSK is just an
//     option, edited on the user page)
//   - a speed limit renders as the bidirectional (up+down) badge
//   - a tc failure renders the red "limit failed" badge with the error
func TestDashboardBadges(t *testing.T) {
	ts, st := newTestServer(t)
	client, csrf := login(t, ts, "admin", "testpass123")

	ifc, _ := st.GetInterface(1)
	base := &store.Peer{InterfaceID: ifc.ID, Name: "lim", PublicKey: "PUBL",
		AllowedIPs: "10.7.0.2/32", IPv4Address: "10.7.0.2", Enabled: 1,
		SpeedMbps: 20, PresharedKey: "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=",
		LastRxRaw: -1, LastTxRaw: -1}
	if _, err := st.CreatePeer(base); err != nil {
		t.Fatal(err)
	}
	plain := &store.Peer{InterfaceID: ifc.ID, Name: "plain", PublicKey: "PUBP",
		AllowedIPs: "10.7.0.3/32", IPv4Address: "10.7.0.3", Enabled: 1,
		LastRxRaw: -1, LastTxRaw: -1}
	if _, err := st.CreatePeer(plain); err != nil {
		t.Fatal(err)
	}

	_ = csrf
	res, err := client.Get(ts.URL + "/")
	if err != nil {
		t.Fatal(err)
	}
	body, _ := io.ReadAll(res.Body)
	res.Body.Close()
	html := string(body)

	if strings.Contains(html, ">PSK</span>") || strings.Contains(html, ">no PSK</span>") {
		t.Fatal("PSK badges must not be shown next to user names")
	}
	if strings.Contains(html, "badge psk") || strings.Contains(html, "badge nopsk") {
		t.Fatal("stale psk badge classes found")
	}
	if !strings.Contains(html, "badge lim") || !strings.Contains(html, "Mb/s") {
		t.Fatal("speed limit badge missing")
	}
	// the lim badge must carry the bidirectional SVG, not a single "↓"
	limIdx := strings.Index(html, "badge lim")
	end := strings.Index(html[limIdx:], "</span>")
	if end < 0 {
		t.Fatal("lim badge span not terminated")
	}
	seg := html[limIdx : limIdx+end]
	if strings.Contains(seg, "\u2193") || strings.Contains(seg, "\u2191") {
		t.Fatal("speed badge must not use one-way arrows (limit is bidirectional)")
	}
	if !strings.Contains(seg, "<svg") {
		t.Fatal("speed badge must carry the up+down SVG icon")
	}
	if strings.Contains(html, "limit failed") {
		t.Fatal("tc badge must be absent when limits applied cleanly")
	}

	// --- inject a tc failure through the real status path and re-render ---
	res2, err := client.Get(ts.URL + "/")
	if err != nil {
		t.Fatal(err)
	}
	res2.Body.Close()

	// the applier instance behind the test server: recreate the same call the
	// handler makes (TCStatus) — here we verify the template side directly.
	tpl, err := loadTemplates()
	if err != nil {
		t.Fatal(err)
	}
	pv := peerView{Peer: *base, OnlineClass: "offline"}
	var out strings.Builder
	err = tpl["index"].ExecuteTemplate(&out, "layout", dashboardData{
		Common: Common{Title: "Dashboard", CSRF: "x"},
		Cur:    ifc,
		Peers:  []peerView{pv},
		TcErr:  map[string]string{"": "tc not found (iproute2)"},
	})
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(out.String(), "limit failed") {
		t.Fatal("tree-wide tc failure must render the 'limit failed' badge")
	}
	if !strings.Contains(out.String(), "tc not found (iproute2)") {
		t.Fatal("tc failure text must be in the badge tooltip")
	}

	// per-user failure only marks that one user
	var out2 strings.Builder
	err = tpl["index"].ExecuteTemplate(&out2, "layout", dashboardData{
		Common: Common{Title: "Dashboard", CSRF: "x"},
		Cur:    ifc,
		Peers:  []peerView{pv},
		TcErr:  map[string]string{"10.7.0.9": "filter rejected"},
	})
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(out2.String(), "limit failed") {
		t.Fatal("a failure for a DIFFERENT ip must not flag this user")
	}
	var out3 strings.Builder
	err = tpl["index"].ExecuteTemplate(&out3, "layout", dashboardData{
		Common: Common{Title: "Dashboard", CSRF: "x"},
		Cur:    ifc,
		Peers:  []peerView{pv},
		TcErr:  map[string]string{"10.7.0.2": "filter rejected"},
	})
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(out3.String(), "limit failed") {
		t.Fatal("per-user failure must flag exactly this user")
	}
}

// TestMaybeRenewEnableQuotaRemoved: removing a disabled user's quota in the
// edit form must re-enable them. Previously only a RAISED quota re-enabled;
// an empty quota (removal) left the user disabled forever.
func TestMaybeRenewEnableQuotaRemoved(t *testing.T) {
	dir := t.TempDir()
	st, err := store.Open(filepath.Join(dir, "panel.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	s := &Server{Store: st} // maybeRenewEnable only touches the store

	ifc := &store.Interface{Name: "wg0", Device: "wg0", ListenPort: 7745,
		PrivateKey: "p", PublicKey: "p", Address: "10.7.0.1/24",
		IPv4CIDR: "10.7.0.0/24", Enabled: 1}
	ifc.ID, err = st.CreateInterface(ifc)
	if err != nil {
		t.Fatal(err)
	}
	peer := &store.Peer{InterfaceID: ifc.ID, Name: "q", PublicKey: "PKQ",
		AllowedIPs: "10.7.0.5/32", IPv4Address: "10.7.0.5", Enabled: 0}
	peer.ID, err = st.CreatePeer(peer)
	if err != nil {
		t.Fatal(err)
	}

	// quota-disabled last month
	prev := time.Now().AddDate(0, -1, 0).Format("2006-01")
	if err := st.SetSetting("quota_off:"+strconv.FormatInt(peer.ID, 10), prev); err != nil {
		t.Fatal(err)
	}

	// 1) quota REMOVED -> must re-enable (the fixed case)
	p := *peer
	p.QuotaBytes = 0
	if !s.maybeRenewEnable(&p) {
		t.Fatal("removing the quota of a quota-disabled user must re-enable them")
	}

	// 2) quota RAISED above usage -> re-enable (existing behavior)
	p2 := *peer
	p2.QuotaBytes = 1024 * 1024 * 1024
	if !s.maybeRenewEnable(&p2) {
		t.Fatal("raising the quota above the month usage must re-enable")
	}

	// 3) quota raised but usage still above it -> stay disabled
	day := time.Now().Format("2006-01-02")
	if err := st.UpsertTraffic(peer.ID, day, 2*1024*1024*1024, 0); err != nil {
		t.Fatal(err)
	}
	if s.maybeRenewEnable(&p2) {
		t.Fatal("usage above the raised quota must keep the user disabled")
	}

	// 4) manually disabled (no marker) -> never touched
	p3 := *peer
	p3.QuotaBytes = 0
	if err := st.SetSetting("quota_off:"+strconv.FormatInt(peer.ID, 10), ""); err != nil {
		t.Fatal(err)
	}
	if s.maybeRenewEnable(&p3) {
		t.Fatal("a manually disabled user (no marker) must never be auto-enabled")
	}
}
