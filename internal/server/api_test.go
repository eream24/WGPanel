package server

import (
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strconv"
	"strings"
	"testing"

	"wgpanel/internal/store"
	"wgpanel/internal/wg"
)

// ---- helpers ----

// apiReq performs a request with HTTP Basic auth (the wg-easy API method).
func apiReq(t *testing.T, ts *httptest.Server, method, path, user, pass string, body string) (*http.Response, string) {
	t.Helper()
	var req *http.Request
	var err error
	if body != "" {
		req, err = http.NewRequest(method, ts.URL+path, strings.NewReader(body))
	} else {
		req, err = http.NewRequest(method, ts.URL+path, nil)
	}
	if err != nil {
		t.Fatal(err)
	}
	if user != "" {
		req.SetBasicAuth(user, pass)
	}
	res, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	b, _ := io.ReadAll(res.Body)
	res.Body.Close()
	return res, string(b)
}

// ---- wg-easy compatible API ----

func TestWGEasyAPIFlow(t *testing.T) {
	ts, st := newTestServer(t)

	// anonymous access must be 401 on every endpoint
	res, _ := apiReq(t, ts, "GET", "/api/client", "", "", "")
	if res.StatusCode != http.StatusUnauthorized {
		t.Fatalf("anonymous /api/client = %d, want 401", res.StatusCode)
	}
	res, _ = apiReq(t, ts, "GET", "/api/session", "", "", "")
	if res.StatusCode != http.StatusUnauthorized {
		t.Fatalf("anonymous /api/session = %d, want 401", res.StatusCode)
	}

	// wrong password → 401 (and the response is the H3-style error shape)
	res, body := apiReq(t, ts, "GET", "/api/client", "admin", "WRONG", "")
	if res.StatusCode != http.StatusUnauthorized {
		t.Fatalf("wrong password = %d, want 401", res.StatusCode)
	}
	if !strings.Contains(body, "\"statusMessage\"") {
		t.Fatalf("error body must be wg-easy shaped: %s", body)
	}

	// session info via Basic auth
	res, body = apiReq(t, ts, "GET", "/api/session", "admin", "testpass123", "")
	if res.StatusCode != 200 {
		t.Fatalf("GET /api/session = %d: %s", res.StatusCode, body)
	}
	if !strings.Contains(body, "\"username\":\"admin\"") {
		t.Fatalf("session body wrong: %s", body)
	}

	// information endpoint (wg-easy field names)
	res, body = apiReq(t, ts, "GET", "/api/information", "admin", "testpass123", "")
	if res.StatusCode != 200 || !strings.Contains(body, "\"isAwg\":true") {
		t.Fatalf("information wrong: %d %s", res.StatusCode, body)
	}

	// create: {name, expiresAt} → {success, clientId}
	res, body = apiReq(t, ts, "POST", "/api/client", "admin", "testpass123",
		`{"name":"apiuser","expiresAt":null}`)
	if res.StatusCode != 200 || !strings.Contains(body, "\"success\":true") || !strings.Contains(body, "\"clientId\"") {
		t.Fatalf("create wrong: %d %s", res.StatusCode, body)
	}
	var created struct {
		ClientID int64 `json:"clientId"`
	}
	_ = json.Unmarshal([]byte(body), &created)
	p, err := st.GetPeer(created.ClientID)
	if err != nil || p == nil {
		t.Fatalf("peer not created: %v", err)
	}
	if p.PresharedKey == "" || len(p.PrivateKey) < 40 {
		t.Fatal("API-created client must have a private key and a PSK (like wg-easy)")
	}

	// list: wg-easy field names + live dump values (mock: fresh handshake)
	res, body = apiReq(t, ts, "GET", "/api/client", "admin", "testpass123", "")
	if res.StatusCode != 200 {
		t.Fatalf("list = %d: %s", res.StatusCode, body)
	}
	var list []map[string]any
	if err := json.Unmarshal([]byte(body), &list); err != nil {
		t.Fatalf("list JSON: %v (%s)", err, body)
	}
	if len(list) != 1 {
		t.Fatalf("want 1 client, got %d", len(list))
	}
	c0 := list[0]
	for _, k := range []string{"id", "name", "enabled", "ipv4Address", "publicKey", "latestHandshakeAt", "transferRx", "transferTx", "online", "lastHandshake"} {
		if _, ok := c0[k]; !ok {
			t.Fatalf("client JSON missing field %q: %s", k, body)
		}
	}
	// privateKey/preSharedKey must NEVER be in the public list (wg-easy omits them)
	for _, banned := range []string{"privateKey", "preSharedKey"} {
		if _, ok := c0[banned]; ok {
			t.Fatalf("public client JSON must not contain %q", banned)
		}
	}

	// single get
	res, body = apiReq(t, ts, "GET", "/api/client/"+testItoa(created.ClientID), "admin", "testpass123", "")
	if res.StatusCode != 200 || !strings.Contains(body, "apiuser") {
		t.Fatalf("get one wrong: %d %s", res.StatusCode, body)
	}

	// update: rename via wg-easy field name
	res, body = apiReq(t, ts, "POST", "/api/client/"+testItoa(created.ClientID), "admin", "testpass123",
		`{"name":"renamed-user"}`)
	if res.StatusCode != 200 || !strings.Contains(body, "\"success\":true") {
		t.Fatalf("update wrong: %d %s", res.StatusCode, body)
	}
	p2, _ := st.GetPeer(created.ClientID)
	if p2.Name != "renamed-user" {
		t.Fatalf("rename did not persist: %s", p2.Name)
	}

	// disable + enable
	res, _ = apiReq(t, ts, "POST", "/api/client/"+testItoa(created.ClientID)+"/disable", "admin", "testpass123", "")
	if res.StatusCode != 200 {
		t.Fatalf("disable = %d", res.StatusCode)
	}
	p2, _ = st.GetPeer(created.ClientID)
	if p2.Enabled != 0 {
		t.Fatal("disable did not persist")
	}
	res, _ = apiReq(t, ts, "POST", "/api/client/"+testItoa(created.ClientID)+"/enable", "admin", "testpass123", "")
	if res.StatusCode != 200 {
		t.Fatalf("enable = %d", res.StatusCode)
	}

	// enabling an expired client must fail with 422 (wg-easy behavior)
	if err := st.UpdatePeerEditable(&store.Peer{ID: created.ClientID, Name: p2.Name,
		IPv4Address: p2.IPv4Address, IPv6Address: p2.IPv6Address,
		AllowedIPs: p2.AllowedIPs, ExpiresAt: "2000-01-01T00:00:00Z"}); err != nil {
		t.Fatal(err)
	}
	res, body = apiReq(t, ts, "POST", "/api/client/"+testItoa(created.ClientID)+"/enable", "admin", "testpass123", "")
	if res.StatusCode != http.StatusUnprocessableEntity || !strings.Contains(body, "expired") {
		t.Fatalf("expired enable = %d (%s), want 422", res.StatusCode, body)
	}

	// configuration download
	res, body = apiReq(t, ts, "GET", "/api/client/"+testItoa(created.ClientID)+"/configuration", "admin", "testpass123", "")
	if res.StatusCode != 200 || !strings.Contains(body, "[Interface]") || !strings.Contains(body, "[Peer]") {
		t.Fatalf("config wrong: %d %s", res.StatusCode, body)
	}
	if cd := res.Header.Get("Content-Disposition"); !strings.Contains(cd, "renamed-user") {
		t.Fatalf("config Content-Disposition wrong: %q", cd)
	}

	// QR as SVG
	res, body = apiReq(t, ts, "GET", "/api/client/"+testItoa(created.ClientID)+"/qrcode.svg", "admin", "testpass123", "")
	if res.StatusCode != 200 || !strings.HasPrefix(body, "<svg") {
		t.Fatalf("qr.svg wrong: %d %s", res.StatusCode, body[:min(len(body), 80)])
	}

	// one-time link: issue → download → expiry
	res, body = apiReq(t, ts, "POST", "/api/client/"+testItoa(created.ClientID)+"/generateOneTimeLink", "admin", "testpass123", "")
	if res.StatusCode != 200 || !strings.Contains(body, "/cnf/") {
		t.Fatalf("otl wrong: %d %s", res.StatusCode, body)
	}
	var otl struct {
		OneTimeLink string `json:"oneTimeLink"`
	}
	_ = json.Unmarshal([]byte(body), &otl)
	res, body = apiReq(t, ts, "GET", otl.OneTimeLink, "", "", "")
	if res.StatusCode != 200 || !strings.Contains(body, "[Interface]") {
		t.Fatalf("otl config wrong: %d %s", res.StatusCode, body)
	}
	// the link is ONE-TIME: a second download must be refused (wg-easy
	// invalidates it after the first use; the old handler left it valid
	// for the whole 3-minute lifetime)
	res, _ = apiReq(t, ts, "GET", otl.OneTimeLink, "", "", "")
	if res.StatusCode != http.StatusNotFound {
		t.Fatalf("second download of a one-time link = %d, want 404", res.StatusCode)
	}
	// a made-up token is 404
	res, _ = apiReq(t, ts, "GET", "/cnf/deadbeef", "", "", "")
	if res.StatusCode != http.StatusNotFound {
		t.Fatalf("bogus otl = %d, want 404", res.StatusCode)
	}
	// an expired token is 404 too
	_ = st.UpsertOneTimeLink(created.ClientID, "expiredtok", 1, 2)
	res, _ = apiReq(t, ts, "GET", "/cnf/expiredtok", "", "", "")
	if res.StatusCode != http.StatusNotFound {
		t.Fatalf("expired otl = %d, want 404", res.StatusCode)
	}

	// session login/logout via the API (cookie flow)
	res, body = apiReq(t, ts, "POST", "/api/session", "", "", `{"username":"admin","password":"testpass123"}`)
	if res.StatusCode != 200 || !strings.Contains(body, "\"status\":\"success\"") {
		t.Fatalf("api login wrong: %d %s", res.StatusCode, body)
	}
	var cookies []string
	for _, c := range res.Cookies() {
		if c.Name == sessionCookie {
			cookies = append(cookies, c.Name+"="+c.Value)
		}
	}
	if len(cookies) == 0 {
		t.Fatal("api login did not set the session cookie")
	}
	req, _ := http.NewRequest("GET", ts.URL+"/api/session", nil)
	req.Header.Set("Cookie", cookies[0])
	res2, _ := http.DefaultClient.Do(req)
	if res2.StatusCode != 200 {
		t.Fatalf("cookie-authenticated /api/session = %d", res2.StatusCode)
	}
	res2.Body.Close()
	res, _ = apiReq(t, ts, "DELETE", "/api/session", "admin", "testpass123", "")
	if res.StatusCode != 200 {
		t.Fatalf("logout = %d", res.StatusCode)
	}

	// delete
	res, _ = apiReq(t, ts, "DELETE", "/api/client/"+testItoa(created.ClientID), "admin", "testpass123", "")
	if res.StatusCode != 200 {
		t.Fatalf("delete = %d", res.StatusCode)
	}
	if p3, _ := st.GetPeer(created.ClientID); p3 != nil {
		t.Fatal("delete did not persist")
	}
}

// ---- B2: imported wg-easy users stay editable ----

func TestImportedUserWithoutIPv6Editable(t *testing.T) {
	ts, st := newTestServer(t)
	client, csrf := login(t, ts, "admin", "testpass123")

	// simulate the wg-easy import: ipv6_address is ALWAYS filled there, even
	// with DISABLE_IPV6=true — but our interface has NO IPv6 and the peer's
	// AllowedIPs carry only the v4 (exactly the reported breakage).
	ifc, _ := st.GetInterface(1)
	ifc.AddressV6 = ""
	if err := st.UpdateInterface(ifc); err != nil {
		t.Fatal(err)
	}
	bob := &store.Peer{InterfaceID: 1, Name: "bob",
		PublicKey: "PK-imported-1", AllowedIPs: "10.7.0.2/32",
		IPv4Address: "10.7.0.2", IPv6Address: "fd42:42:42::1", // wg-easy's always-filled column
		Enabled: 1, LastRxRaw: -1, LastTxRaw: -1}
	bobID, err := st.CreatePeer(bob)
	if err != nil {
		t.Fatal(err)
	}

	res, err := client.PostForm(ts.URL+"/peers/"+testItoa(bobID)+"/edit", url.Values{
		"csrf": {csrf}, "back": {"/"},
		"name": {"bob-renamed"}, "quota_gb": {"50"},
		"allowed_ips":        {"10.7.0.2/32"},
		"client_allowed_ips": {"0.0.0.0/0"},
	})
	if err != nil {
		t.Fatal(err)
	}
	res.Body.Close()
	q := locQ(t, res)
	if q.Get("ok") != "updated" {
		t.Fatalf("imported user must be editable without an IPv6 AllowedIPs entry: ok=%q err=%q", q.Get("ok"), q.Get("err"))
	}
	p, _ := st.GetPeer(bobID)
	if p.Name != "bob-renamed" || p.QuotaBytes != 50<<30 {
		t.Fatal("imported user edit did not persist")
	}

	// BUT on an interface that HAS IPv6, the peer's own v6 must stay required
	ifc.AddressV6 = "fd00::1/64"
	if err := st.UpdateInterface(ifc); err != nil {
		t.Fatal(err)
	}
	res, err = client.PostForm(ts.URL+"/peers/"+testItoa(bobID)+"/edit", url.Values{
		"csrf": {csrf}, "back": {"/"},
		"name": {"bob"}, "allowed_ips": {"10.7.0.2/32"},
		"client_allowed_ips": {"0.0.0.0/0"},
	})
	if err != nil {
		t.Fatal(err)
	}
	res.Body.Close()
	if msg := locQ(t, res).Get("err"); !strings.Contains(msg, "fd42:42:42::1") {
		t.Fatalf("with IPv6 on the interface the own-v6 rule must still hold, got err=%q", msg)
	}
}

// ---- B3: another peer's default route must not block every edit ----

func TestOtherPeerDefaultRouteDoesNotBlockEdits(t *testing.T) {
	ts, st := newTestServer(t)
	client, csrf := login(t, ts, "admin", "testpass123")

	// bob grabbed the default route
	bob := &store.Peer{InterfaceID: 1, Name: "bob",
		PublicKey: "PK-bob-def", AllowedIPs: "10.7.0.3/32, 0.0.0.0/0",
		IPv4Address: "10.7.0.3", Enabled: 1, LastRxRaw: -1, LastTxRaw: -1}
	bobID, _ := st.CreatePeer(bob)
	// alice is a normal user
	alice := &store.Peer{InterfaceID: 1, Name: "alice",
		PublicKey: "PK-alice-1", AllowedIPs: "10.7.0.2/32",
		IPv4Address: "10.7.0.2", Enabled: 1, LastRxRaw: -1, LastTxRaw: -1}
	aliceID, _ := st.CreatePeer(alice)

	// editing ALICE must succeed (with a warning about bob), not fail with
	// "conflicts with user bob"
	res, err := client.PostForm(ts.URL+"/peers/"+testItoa(aliceID)+"/edit", url.Values{
		"csrf": {csrf}, "back": {"/"},
		"name": {"alice2"}, "allowed_ips": {"10.7.0.2/32"},
		"client_allowed_ips": {"0.0.0.0/0"},
	})
	if err != nil {
		t.Fatal(err)
	}
	res.Body.Close()
	q := locQ(t, res)
	if q.Get("ok") != "updated" {
		t.Fatalf("edit beside a /0 peer must succeed: ok=%q err=%q", q.Get("ok"), q.Get("err"))
	}
	if !strings.Contains(q.Get("warn"), "bob") {
		t.Fatalf("edit must warn about the default-route peer, warn=%q", q.Get("warn"))
	}

	// claiming bob's exact address is still a hard error
	res, err = client.PostForm(ts.URL+"/peers/"+testItoa(aliceID)+"/edit", url.Values{
		"csrf": {csrf}, "back": {"/"},
		"name": {"alice2"}, "allowed_ips": {"10.7.0.2/32, 10.7.0.3/32"},
		"client_allowed_ips": {"0.0.0.0/0"},
	})
	if err != nil {
		t.Fatal(err)
	}
	res.Body.Close()
	if msg := locQ(t, res).Get("err"); !strings.Contains(msg, "bob") {
		t.Fatalf("claiming bob's address must be refused, got err=%q", msg)
	}

	// editing BOB himself still works and warns about his own /0
	res, err = client.PostForm(ts.URL+"/peers/"+testItoa(bobID)+"/edit", url.Values{
		"csrf": {csrf}, "back": {"/"},
		"name": {"bob"}, "allowed_ips": {"10.7.0.3/32, 0.0.0.0/0"},
		"client_allowed_ips": {"0.0.0.0/0"},
	})
	if err != nil {
		t.Fatal(err)
	}
	res.Body.Close()
	q = locQ(t, res)
	if q.Get("ok") != "updated" || !strings.Contains(q.Get("warn"), "ALL traffic") {
		t.Fatalf("editing the /0 peer must save with the /0 warning: ok=%q warn=%q err=%q", q.Get("ok"), q.Get("warn"), q.Get("err"))
	}
}

// ---- fresh AWG interface: AmneziaWG 3.1 profile by default ----

func TestFreshInterfaceGetsAWG3Profile(t *testing.T) {
	ts, st := newTestServer(t)
	client, csrf := login(t, ts, "admin", "testpass123")

	res, err := client.PostForm(ts.URL+"/interfaces/create", url.Values{
		"csrf": {csrf},
		"name": {"awg1"}, "device": {"awg1"}, "listen_port": {"7746"},
		"ipv4_cidr": {"10.7.1.0/24"}, "is_awg": {"on"},
	})
	if err != nil {
		t.Fatal(err)
	}
	res.Body.Close()
	if locQ(t, res).Get("ok") != "saved" {
		t.Fatalf("interface create failed: %s", locQ(t, res).Get("err"))
	}
	ifcs, _ := st.ListInterfaces()
	var created *store.Interface
	for i := range ifcs {
		if ifcs[i].Device == "awg1" {
			created = &ifcs[i]
		}
	}
	if created == nil {
		t.Fatal("interface not created")
	}
	if created.Hpk == "" || len(created.Hpk) != 44 || !strings.HasSuffix(created.Hpk, "=") {
		t.Fatalf("fresh AWG interface must carry an awg-genkey HeaderProtectionKey, got %q", created.Hpk)
	}
	if created.Cpad != "32-128" {
		t.Fatalf("ContentPaddingAddition default wrong: %q", created.Cpad)
	}
	if created.H1 != "1" || created.H2 != "2" || created.H3 != "3" || created.H4 != "4" {
		t.Fatalf("3.1 profile pins H1..H4 to 1..4, got %q %q %q %q", created.H1, created.H2, created.H3, created.H4)
	}
	if created.S1 < 12 || created.S2 < 12 || created.S3 < 12 || created.S4 < 12 {
		t.Fatalf("HPK requires S1..S4 >= 12, got %d/%d/%d/%d", created.S1, created.S2, created.S3, created.S4)
	}

	// client config of a user on this interface carries the third-line keys
	peer := &store.Peer{InterfaceID: created.ID, Name: "u1",
		PublicKey: "PK-awg1", AllowedIPs: "10.7.1.2/32", IPv4Address: "10.7.1.2",
		Cpad: "8-24", Enabled: 1, LastRxRaw: -1, LastTxRaw: -1}
	pid, _ := st.CreatePeer(peer)
	p, _ := st.GetPeer(pid)
	ifc, _ := st.GetInterface(created.ID)
	// a standalone Server instance over the same store/runner renders the
	// client config directly (mock runner = AWG 3 capable)
	srv := &Server{Store: st, Runner: runnerMock}
	conf := srv.ClientConfig(ifc, p, "vpn.example.com:51820")
	if !strings.Contains(conf, "HeaderProtectionKey = "+created.Hpk) {
		t.Fatal("client config must carry the HeaderProtectionKey")
	}
	if !strings.Contains(conf, "ContentPaddingAddition = 8-24") {
		t.Fatal("per-user ContentPaddingAddition override must win over the interface value")
	}
	// a user WITHOUT an override inherits the interface value
	peer2 := &store.Peer{InterfaceID: created.ID, Name: "u2",
		PublicKey: "PK-awg1b", AllowedIPs: "10.7.1.3/32", IPv4Address: "10.7.1.3",
		Enabled: 1, LastRxRaw: -1, LastTxRaw: -1}
	pid2, _ := st.CreatePeer(peer2)
	p2, _ := st.GetPeer(pid2)
	conf2 := srv.ClientConfig(ifc, p2, "vpn.example.com:51820")
	if !strings.Contains(conf2, "ContentPaddingAddition = 32-128") {
		t.Fatalf("interface cpad must be inherited when the user has no override, conf:\n%s", conf2)
	}
}

// TestAPIClientIPv4AddressChange pins the field-reported bug: changing
// ipv4Address through the wg-easy API always failed with a misleading 422
// because the OLD address was read from p.IPv4Address AFTER it had already
// been overwritten with the new one.
func TestAPIClientIPv4AddressChange(t *testing.T) {
	ts, st := newTestServer(t)
	res, body := apiReq(t, ts, "POST", "/api/client", "admin", "testpass123", `{"name":"ipchange"}`)
	if res.StatusCode != 200 {
		t.Fatalf("create = %d: %s", res.StatusCode, body)
	}
	var created struct {
		ClientID int64 `json:"clientId"`
	}
	_ = json.Unmarshal([]byte(body), &created)

	res, body = apiReq(t, ts, "POST", "/api/client/"+testItoa(created.ClientID),
		"admin", "testpass123", `{"ipv4Address":"10.7.0.50"}`)
	if res.StatusCode != 200 {
		t.Fatalf("ipv4Address change = %d: %s", res.StatusCode, body)
	}
	p, _ := st.GetPeer(created.ClientID)
	if p.IPv4Address != "10.7.0.50" {
		t.Fatalf("address not changed: %q", p.IPv4Address)
	}
	if !strings.Contains(p.AllowedIPs, "10.7.0.50/32") {
		t.Fatalf("server-side AllowedIPs not updated: %q", p.AllowedIPs)
	}

	// wg-easy's serverAllowedIps holds ONLY the extra routes; the client's
	// own /32 is implicit and must not appear in the API field.
	res, body = apiReq(t, ts, "GET", "/api/client/"+testItoa(created.ClientID), "admin", "testpass123", "")
	if res.StatusCode != 200 {
		t.Fatalf("get = %d: %s", res.StatusCode, body)
	}
	var c struct {
		ServerAllowedIps []string `json:"serverAllowedIps"`
	}
	if err := json.Unmarshal([]byte(body), &c); err != nil {
		t.Fatal(err)
	}
	for _, e := range c.ServerAllowedIps {
		if strings.HasPrefix(e, "10.7.0.50/") {
			t.Fatalf("serverAllowedIps must omit the user's own /32, got %v", c.ServerAllowedIps)
		}
	}

	// round-trip: an API client sends only the extra route, the panel adds
	// the user's own /32 back before storing the kernel list.
	res, body = apiReq(t, ts, "POST", "/api/client/"+testItoa(created.ClientID),
		"admin", "testpass123", `{"serverAllowedIps":["10.99.0.0/16"]}`)
	if res.StatusCode != 200 {
		t.Fatalf("serverAllowedIps update = %d: %s", res.StatusCode, body)
	}
	p, _ = st.GetPeer(created.ClientID)
	if !strings.Contains(p.AllowedIPs, "10.7.0.50/32") || !strings.Contains(p.AllowedIPs, "10.99.0.0/16") {
		t.Fatalf("serverAllowedIps round-trip lost the own address: %q", p.AllowedIPs)
	}
	res, body = apiReq(t, ts, "GET", "/api/client/"+testItoa(created.ClientID), "admin", "testpass123", "")
	c.ServerAllowedIps = nil
	_ = json.Unmarshal([]byte(body), &c)
	if len(c.ServerAllowedIps) != 1 || c.ServerAllowedIps[0] != "10.99.0.0/16" {
		t.Fatalf("serverAllowedIps after round-trip = %v, want [10.99.0.0/16]", c.ServerAllowedIps)
	}
}

// TestAPICookieCSRFProtection pins the CSRF hole: a cookie-authenticated
// state-changing API request must not succeed on the cookie alone. A
// cross-site page can send a "simple" POST with the session cookie (and two
// ports on one IP are same-site), so the API now requires a matching Origin
// or a custom header a cross-origin page cannot set. Basic auth stays exempt.
func TestAPICookieCSRFProtection(t *testing.T) {
	ts, _ := newTestServer(t)
	res, body := apiReq(t, ts, "POST", "/api/client", "admin", "testpass123", `{"name":"csrfuser"}`)
	if res.StatusCode != 200 {
		t.Fatalf("create = %d: %s", res.StatusCode, body)
	}
	var created struct {
		ClientID int64 `json:"clientId"`
	}
	_ = json.Unmarshal([]byte(body), &created)

	// API login -> session cookie
	res, _ = apiReq(t, ts, "POST", "/api/session", "", "", `{"username":"admin","password":"testpass123"}`)
	var cookie string
	for _, c := range res.Cookies() {
		if c.Name == sessionCookie {
			cookie = c.Name + "=" + c.Value
		}
	}
	if cookie == "" {
		t.Fatal("api login did not set the session cookie")
	}
	do := func(origin, header string) int {
		t.Helper()
		req, err := http.NewRequest("POST", ts.URL+"/api/client/"+testItoa(created.ClientID)+"/disable", nil)
		if err != nil {
			t.Fatal(err)
		}
		req.Header.Set("Cookie", cookie)
		if origin != "" {
			req.Header.Set("Origin", origin)
		}
		if header != "" {
			req.Header.Set("X-WGPanel-CSRF", header)
		}
		r, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		r.Body.Close()
		return r.StatusCode
	}

	// (1) cookie only, no Origin/header — the cross-site simple-POST shape
	if code := do("", ""); code != http.StatusForbidden {
		t.Fatalf("cookie-only POST = %d, want 403", code)
	}
	// (2) foreign Origin even with the header
	if code := do("http://attacker.example", "1"); code != http.StatusForbidden {
		t.Fatalf("foreign-origin POST = %d, want 403", code)
	}
	// (3) same-origin Origin is enough (a same-origin form/fetch)
	sameOrigin := ts.URL // http://127.0.0.1:PORT
	if code := do(sameOrigin, ""); code != http.StatusOK {
		t.Fatalf("same-origin POST = %d, want 200", code)
	}
	// re-enable via Basic auth (exempt from the CSRF check)
	res, _ = apiReq(t, ts, "POST", "/api/client/"+testItoa(created.ClientID)+"/enable", "admin", "testpass123", "")
	if res.StatusCode != 200 {
		t.Fatalf("basic-auth enable = %d", res.StatusCode)
	}
	// (4) cookie + custom header (no Origin) is the script path
	if code := do("", "1"); code != http.StatusOK {
		t.Fatalf("cookie + X-WGPanel-CSRF POST = %d, want 200", code)
	}
}

// TestClientConfigPerPeerAWG3ClientOptions verifies that the five randomized
// timers and a PersistentKeepalive range are written into the USER's config
// only (never into the server conf), and that the range replaces the integer
// keepalive instead of producing two lines.
func TestClientConfigPerPeerAWG3ClientOptions(t *testing.T) {
	_, st := newTestServer(t)
	ifc, _ := st.GetInterface(1)
	p := &store.Peer{InterfaceID: 1, Name: "awg3user", PublicKey: "PK-awg3u",
		AllowedIPs: "10.7.0.9/32", IPv4Address: "10.7.0.9", Enabled: 1,
		LastRxRaw: -1, LastTxRaw: -1, Keepalive: 25, KeepaliveRange: "22-30",
		RekeyAfterTime: "60-120", RekeyTimeout: "4-6", RejectAfterTime: "170-180",
		KeepaliveTimeout: "20-30", MaxHsAttempts: "3-5"}
	id, err := st.CreatePeer(p)
	if err != nil {
		t.Fatal(err)
	}
	p, _ = st.GetPeer(id)
	srv := &Server{Store: st, Runner: runnerMock}
	conf := srv.ClientConfig(ifc, p, "vpn.example.com:51820")
	for _, want := range []string{
		"RekeyAfterTime = 60-120", "RekeyTimeout = 4-6", "RejectAfterTime = 170-180",
		"KeepaliveTimeout = 20-30", "MaxHandshakeAttempts = 3-5", "PersistentKeepalive = 22-30",
	} {
		if !strings.Contains(conf, want) {
			t.Fatalf("client config missing %q:\n%s", want, conf)
		}
	}
	if strings.Contains(conf, "PersistentKeepalive = 25") {
		t.Fatalf("the range must replace the integer keepalive:\n%s", conf)
	}

	// a user WITHOUT the options gets none of them and keeps the integer
	p2 := &store.Peer{InterfaceID: 1, Name: "plain", PublicKey: "PK-awg3p",
		AllowedIPs: "10.7.0.10/32", IPv4Address: "10.7.0.10", Enabled: 1,
		LastRxRaw: -1, LastTxRaw: -1, Keepalive: 25}
	id2, _ := st.CreatePeer(p2)
	p2, _ = st.GetPeer(id2)
	conf2 := srv.ClientConfig(ifc, p2, "vpn.example.com:51820")
	for _, banned := range []string{"RekeyAfterTime", "RekeyTimeout", "RejectAfterTime", "KeepaliveTimeout", "MaxHandshakeAttempts"} {
		if strings.Contains(conf2, banned) {
			t.Fatalf("plain user must not get %s:\n%s", banned, conf2)
		}
	}
	if !strings.Contains(conf2, "PersistentKeepalive = 25") {
		t.Fatalf("plain user must keep the integer keepalive:\n%s", conf2)
	}
}

// TestSettingsBreakConfirmation verifies the second confirmation for changes
// that invalidate every client config (S/H/HeaderProtectionKey/RandomTrailers
// or switching WireGuard <-> AmneziaWG) on an interface that has users.
func TestSettingsBreakConfirmation(t *testing.T) {
	ts, st := newTestServer(t)
	client, csrf := login(t, ts, "admin", "testpass123")
	_, err := st.CreatePeer(&store.Peer{InterfaceID: 1, Name: "u1", PublicKey: "PK-conf1",
		AllowedIPs: "10.7.0.9/32", IPv4Address: "10.7.0.9", Enabled: 1, LastRxRaw: -1, LastTxRaw: -1})
	if err != nil {
		t.Fatal(err)
	}
	ifc, _ := st.GetInterface(1)
	form := url.Values{
		"csrf": {csrf}, "back": {"/settings"},
		"name": {ifc.Name}, "device": {ifc.Device}, "listen_port": {strconv.Itoa(ifc.ListenPort)},
		"address": {ifc.Address}, "address_v6": {ifc.AddressV6}, "ipv4_cidr": {ifc.IPv4CIDR},
		"mtu": {"1280"}, "enabled": {"on"}, "is_awg": {"on"},
		"jc": {strconv.Itoa(ifc.Jc)}, "jmin": {strconv.Itoa(ifc.Jmin)}, "jmax": {strconv.Itoa(ifc.Jmax)},
		"s1": {strconv.Itoa(ifc.S1 + 1)}, "s2": {strconv.Itoa(ifc.S2)},
		"s3": {strconv.Itoa(ifc.S3)}, "s4": {strconv.Itoa(ifc.S4)},
		"h1": {ifc.H1}, "h2": {ifc.H2}, "h3": {ifc.H3}, "h4": {ifc.H4},
		"i1": {ifc.I1}, "i2": {ifc.I2}, "i3": {ifc.I3}, "i4": {ifc.I4}, "i5": {ifc.I5},
		"hpk": {ifc.Hpk}, "cpad": {ifc.Cpad},
		"rekey_after_time": {ifc.RekeyAfterTime}, "rekey_timeout": {ifc.RekeyTimeout},
		"reject_after_time": {ifc.RejectAfterTime}, "keepalive_timeout": {ifc.KeepaliveTimeout},
		"max_hs_attempts": {ifc.MaxHsAttempts},
	}
	res, err := client.PostForm(ts.URL+"/settings/interface/1", form)
	if err != nil {
		t.Fatal(err)
	}
	res.Body.Close()
	q := locQ(t, res)
	if !strings.Contains(q.Get("err"), "disconnects every user") {
		t.Fatalf("breaking change without confirmation must be refused, got ok=%q err=%q", q.Get("ok"), q.Get("err"))
	}

	// the same change with the explicit confirmation saves
	form.Set("confirm_client_break", "on")
	res, err = client.PostForm(ts.URL+"/settings/interface/1", form)
	if err != nil {
		t.Fatal(err)
	}
	res.Body.Close()
	q = locQ(t, res)
	if q.Get("ok") != "saved" {
		t.Fatalf("confirmed breaking change must save, got ok=%q err=%q", q.Get("ok"), q.Get("err"))
	}
}

func min(a, b int) int {
	if a < b {
		return a
	}
	return b
}

// runnerMock is a mock AWG runner for direct Server construction in tests
// (ClientConfig etc. only need Store + Runner).
var runnerMock = wg.NewRunner("", true, true)
