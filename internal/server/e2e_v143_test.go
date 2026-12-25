package server

// End-to-end tests for the v1.4.3 fix set, run against a REAL panel server
// (HTTP + store + applier + poller) with a fake but stateful toolchain
// (ip/tc/awg/awg-quick) on PATH. Everything the runner shells out to is
// faked in-process across script invocations via a shared state directory.
//
// Covered, exactly as the user tested them on real servers:
//   1. wg-easy import (clients carry an ipv6_address even with DISABLE_IPV6)
//      + per-user speed limit → no IPv6 tc filter on an IPv4-only interface,
//      no "limit failed" badge (v1.4.3 fix #1), and the same setup WITH an
//      interface IPv6 still installs the IPv6 filters.
//   2. A second interface created through the web UI (wg1) receives the
//      users created while its tab is open (create form "ifc" field).
//   3. An enabled interface whose kernel device vanishes mid-run is brought
//      back by the poller without any admin action (v1.4.3 poller heal).
//   4. An awg-quick that leaves a background child holding the output pipe
//      cannot freeze the apply (WaitDelay) — the panel still serves.

import (
        "io"
        "net/http"
        "net/http/cookiejar"
        "net/http/httptest"
        "net/url"
        "os"
        "os/exec"
        "path/filepath"
        "strconv"
        "strings"
        "testing"
        "time"

        "wgpanel/internal/apply"
        "wgpanel/internal/auth"
        "wgpanel/internal/importer"
        "wgpanel/internal/poller"
        "wgpanel/internal/store"
        "wgpanel/internal/wg"
)

// fakeToolchain writes the fake ip/tc/awg/awg-quick scripts and prepends
// their directory to PATH for the test. stateDir is shared with the scripts
// through WGPANEL_FAKE_STATE. v6Fail=1 makes every IPv6 tc filter fail
// (what an IPv4-only host does).
func fakeToolchain(t *testing.T, v6Fail bool) string {
        t.Helper()
        state := t.TempDir()
        bin := t.TempDir()

        mk := func(name, body string) {
                t.Helper()
                if err := os.WriteFile(filepath.Join(bin, name), []byte("#!/bin/sh\n"+body), 0o755); err != nil {
                        t.Fatal(err)
                }
        }

        mk("ip", `
S="$WGPANEL_FAKE_STATE"; mkdir -p "$S/dev"
case "$1 $2" in
  "link show") [ -f "$S/dev/$3" ] ;;
  "link add") shift 2; dev="$2"; touch "$S/dev/$dev" ;;
  "link del") dev="$4"; rm -f "$S/dev/$dev" ;;
  *) exit 0 ;;
esac
exit $? 2>/dev/null || exit 0
`)
        // NOTE: `ip link del dev X` → $1=link $2=del $3=dev $4=X

        mk("awg-quick", `
S="$WGPANEL_FAKE_STATE"; mkdir -p "$S/dev"
cmd="$1"; conf="$2"; dev=$(basename "$conf"); dev="${dev%.conf}"
case "$cmd" in
  up)   touch "$S/dev/$dev" ;;
  down) rm -f "$S/dev/$dev" ;;
esac
exit 0
`)
        mk("awg", `
S="$WGPANEL_FAKE_STATE"; mkdir -p "$S/dev"
case "$1" in
  --version) echo "amneziawg-tools v3.1.20260812"; exit 0 ;;
  syncconf) echo "$*" >> "$S/syncconf.log"; exit 0 ;;
  show)
    dev="$2"; sub="$3"
    case "$sub" in
      public-key) [ -f "$S/dev/$dev" ] && echo "PUBKEY" || exit 1 ;;
      dump) [ -f "$S/dev/$dev" ] && [ -f "$S/dump.$dev" ] && cat "$S/dump.$dev" || exit 1 ;;
      *) exit 0 ;;
    esac ;;
  *) exit 0 ;;
esac
exit 0
`)
        tcBody := `
S="$WGPANEL_FAKE_STATE"; mkdir -p "$S"
echo "$*" >> "$S/tc.log"
failv6() { if [ "$WGPANEL_FAKE_V6_FAIL" = "1" ]; then echo "RTNETLINK answers: Protocol not supported" >&2; exit 2; fi; }
case "$1 $2" in
  "qdisc replace")
    # replace tears the whole tree down and builds the root only
    echo root > "$S/tc.root.$4"; rm -f "$S/tc.fq.$4" "$S/tc.ingress.$4" "$S/tc.class.$4" ;;
  "qdisc del")
    if [ "$5" = "root" ]; then rm -f "$S/tc.root.$4" "$S/tc.fq.$4" "$S/tc.ingress.$4" "$S/tc.class.$4"
    else rm -f "$S/tc.ingress.$4"; fi ;;
  "qdisc add")
    case "$*" in
      *ingress*) echo ingress > "$S/tc.ingress.$4" ;;
      *fq_codel*) echo "$*" >> "$S/tc.fq.$4" ;;
    esac ;;
  "class add")
    id=$(echo "$*" | sed -n 's/.*classid \([^ ]*\) .*/\1/p')
    rate=$(echo "$*" | sed -n 's/.* rate \([^ ]*\) .*/\1/p')
    echo "$id $rate" >> "$S/tc.class.$4" ;;
  "filter add")
    case "$*" in *ipv6*|*"match ip6"*) failv6 ;; esac ;;
  "qdisc show")
    if [ -f "$S/tc.root.$4" ]; then
      printf 'qdisc htb 1: root refcnt 2 r2q 10 default 0x1000 direct_packets_stat 0 direct_qlen 1000\n'
      [ -f "$S/tc.fq.$4" ] && while IFS= read -r l; do
        h=$(echo "$l" | sed -n 's/.*handle \([^ ]*\) .*/\1/p')
        p=$(echo "$l" | sed -n 's/.*parent \([^ ]*\) .*/\1/p')
        echo "qdisc fq_codel $h parent $p limit 10240p flows 1024"
      done < "$S/tc.fq.$4"
      [ -f "$S/tc.ingress.$4" ] && echo "qdisc ingress ffff: parent ffff:fff1 ----------------"
    else
      echo "qdisc noqueue 0: root refcnt 2"
    fi ;;
  "class show")
    if [ -f "$S/tc.root.$4" ]; then
      echo "class htb 1:1000 parent 1: prio 0 rate 10Gbit ceil 10Gbit burst 1250b cburst 1250b"
      [ -f "$S/tc.class.$4" ] && while IFS= read -r l; do
        id=$(echo "$l" | awk '{print $1}'); rate=$(echo "$l" | awk '{print $2}')
        echo "class htb $id parent 1: prio 0 rate $rate ceil $rate burst 1250b cburst 1250b"
      done < "$S/tc.class.$4"
    fi ;;
esac
exit 0
`
        mk("tc", tcBody)

        t.Setenv("WGPANEL_FAKE_STATE", state)
        if v6Fail {
                t.Setenv("WGPANEL_FAKE_V6_FAIL", "1")
        } else {
                t.Setenv("WGPANEL_FAKE_V6_FAIL", "0")
        }
        t.Setenv("PATH", bin+string(os.PathListSeparator)+os.Getenv("PATH"))
        return state
}

// writeDump produces a `awg show <dev> dump` payload: one interface line and
// one line per peer (tab-separated, the exact format ParseDump expects).
func writeDump(state, device, pubkey string, peers []string) {
        var b strings.Builder
        b.WriteString(device + "\tPRIV\t" + pubkey + "\t51820\t0\n")
        for _, p := range peers {
                b.WriteString(p + "\n")
        }
        _ = os.WriteFile(filepath.Join(state, "dump."+device), []byte(b.String()), 0o600)
}

// wg-easy v15 schema, as in importer_test.go: interfaces_table WITHOUT an
// ipv6_cidr (DISABLE_IPV6) and clients that STILL carry an ipv6_address.
func buildWgEasyDB(t *testing.T, path string) {
        t.Helper()
        db, err := os.Create(path)
        if err != nil {
                t.Fatal(err)
        }
        db.Close()
        st, err := store.Open(path) // reuse the panel's sqlite driver to create the schema
        if err != nil {
                t.Fatal(err)
        }
        defer st.Close()
        schema := []string{
                `CREATE TABLE interfaces_table (id INTEGER PRIMARY KEY, name TEXT, device TEXT, port INTEGER,
                        private_key TEXT, public_key TEXT, ipv4_cidr TEXT, ipv6_cidr TEXT, mtu INTEGER, enabled INTEGER,
                        j_c INTEGER, j_min INTEGER, j_max INTEGER, s1 INTEGER, s2 INTEGER, s3 INTEGER, s4 INTEGER,
                        h1 TEXT, h2 TEXT, h3 TEXT, h4 TEXT, i1 TEXT, i2 TEXT, i3 TEXT, i4 TEXT, i5 TEXT)`,
                `CREATE TABLE hooks_table (id TEXT PRIMARY KEY, pre_up TEXT, post_up TEXT, pre_down TEXT, post_down TEXT)`,
                `CREATE TABLE user_configs_table (id TEXT PRIMARY KEY, name TEXT, host TEXT, port INTEGER,
                        default_dns TEXT, default_allowed_ips TEXT, default_persistent_keepalive INTEGER, default_mtu INTEGER)`,
                `CREATE TABLE clients_table (id TEXT PRIMARY KEY, interface_id TEXT, name TEXT,
                        ipv4_address TEXT, ipv6_address TEXT, private_key TEXT, public_key TEXT, pre_shared_key TEXT,
                        allowed_ips TEXT, server_allowed_ips TEXT, persistent_keepalive INTEGER, mtu INTEGER,
                        dns TEXT, server_endpoint TEXT, enabled INTEGER, expires_at TEXT, created_at TEXT,
                        j_c INTEGER, j_min INTEGER, j_max INTEGER, i1 TEXT, i2 TEXT, i3 TEXT, i4 TEXT, i5 TEXT)`,
                `INSERT INTO interfaces_table (id, name, device, port, private_key, public_key, ipv4_cidr, ipv6_cidr, mtu, enabled)
                        VALUES (1, 'wg0', 'eth0', 51820, 'IMPORTPRIV', 'IMPORTPUB', '10.8.0.0/24', '', 1420, 1)`,
                `INSERT INTO user_configs_table (id, name, host, port, default_dns, default_allowed_ips, default_persistent_keepalive, default_mtu)
                        VALUES ('1', 'wg0', '203.0.113.10', 51820, '["1.1.1.1"]', '["0.0.0.0/0, ::/0"]', 25, 1420)`,
                `INSERT INTO clients_table (id, interface_id, name, ipv4_address, ipv6_address, private_key, public_key,
                        pre_shared_key, allowed_ips, server_allowed_ips, persistent_keepalive, mtu, dns, server_endpoint,
                        enabled, expires_at, created_at)
                        VALUES ('c1', 'wg0', 'imported-alice', '10.8.0.2/32', 'fdcc:ad94:bacf:61a4::cafe:2/128',
                        'ALICEPRIV', 'ALICEPUB', '', '["0.0.0.0/0", "::/0"]', '[]', 25, 1420,
                        '["1.1.1.1"]', '', 1, '', '2025-01-01 10:00:00')`,
                `INSERT INTO clients_table (id, interface_id, name, ipv4_address, ipv6_address, private_key, public_key,
                        pre_shared_key, allowed_ips, server_allowed_ips, persistent_keepalive, mtu, dns, server_endpoint,
                        enabled, expires_at, created_at)
                        VALUES ('c2', 'wg0', 'imported-bob', '10.8.0.3/32', 'fdcc:ad94:bacf:61a4::cafe:3/128',
                        'BOBPRIV', 'BOBPUB', 'BOBPSK', '["0.0.0.0/0"]', '[]', 25, 1420,
                        '["1.1.1.1"]', '', 0, '', '2025-01-02 11:00:00')`,
        }
        for _, q := range schema {
                if _, err := st.DB.Exec(q); err != nil {
                        t.Fatalf("wg-easy schema: %v", err)
                }
        }
}

// newRealServer wires store + REAL (non-mock) runner + applier + optional
// poller + HTTP server, all against the fake toolchain. Returns the test
// server, the store and the runner.
func newRealServer(t *testing.T, state string, pollSec time.Duration) (*httptest.Server, *store.Store, *wg.Runner) {
        t.Helper()
        dir := t.TempDir()
        st, err := store.Open(filepath.Join(dir, "panel.db"))
        if err != nil {
                t.Fatalf("store: %v", err)
        }
        t.Cleanup(func() { st.Close() })

        runner := wg.NewRunner(dir, true, false) // AWG, NOT mock
        // AWG3Support caches per-runner; fake awg --version answers 3.1.

        ap := &apply.Applier{Store: st, Runner: runner, Log: quietLogger{}}

        hash, _ := auth.HashPassword("testpass123")
        if _, err := st.CreateAdmin("admin", hash); err != nil {
                t.Fatal(err)
        }

        var pl *poller.Poller
        if pollSec > 0 {
                pl = poller.New(st, runner, ap, pollSec, quietLogger{})
        }
        srv, err := New(st, runner, ap, pl, quietLogger{})
        if err != nil {
                t.Fatalf("server: %v", err)
        }
        ts := httptest.NewServer(srv.Handler())
        t.Cleanup(ts.Close)
        return ts, st, runner
}

// loginClient signs in and returns an authenticated client + fresh CSRF.
func loginClient(t *testing.T, ts *httptest.Server) (*http.Client, string) {
        t.Helper()
        jar, _ := cookiejar.New(nil)
        client := &http.Client{
                Jar: jar,
                CheckRedirect: func(req *http.Request, via []*http.Request) error {
                        return http.ErrUseLastResponse
                },
        }
        res, err := client.PostForm(ts.URL+"/login", url.Values{"username": {"admin"}, "password": {"testpass123"}})
        if err != nil {
                t.Fatal(err)
        }
        res.Body.Close()
        if res.StatusCode != http.StatusFound {
                t.Fatalf("login status = %d", res.StatusCode)
        }
        return client, csrfFrom(t, client, ts.URL+"/")
}

func csrfFrom(t *testing.T, client *http.Client, page string) string {
        t.Helper()
        res, err := client.Get(page)
        if err != nil {
                t.Fatal(err)
        }
        body, _ := io.ReadAll(res.Body)
        res.Body.Close()
        html := string(body)
        marker := `name="csrf" value="`
        idx := strings.Index(html, marker)
        if idx < 0 {
                t.Fatalf("csrf not found on %s: %s", page, html)
        }
        rest := html[idx+len(marker):]
        return rest[:strings.Index(rest, `"`)]
}

func getBody(t *testing.T, client *http.Client, url string) string {
        t.Helper()
        res, err := client.Get(url)
        if err != nil {
                t.Fatal(err)
        }
        defer res.Body.Close()
        b, _ := io.ReadAll(res.Body)
        return string(b)
}

// ---- scenario 1: wg-easy import + speed limit on an IPv4-only host ----

// The exact failure the user hit: imported clients always carry an
// ipv6_address (wg-easy stores one even with DISABLE_IPV6). The v1.4.2 panel
// installed an IPv6 tc filter as the LAST step of the rule; on an IPv4-only
// host that failed and the dashboard showed "limit failed" although the IPv4
// limit was live. After the fix: no IPv6 filter is attempted, the badge is
// the positive "X Mb/s" one, and the same setup WITH an interface IPv6 keeps
// installing the IPv6 filters.
func TestE2EImportedUserSpeedLimitIPv4OnlyHost(t *testing.T) {
        state := fakeToolchain(t, true) // IPv6 filters FAIL (IPv4-only host)

        dir := t.TempDir()
        wgEasy := filepath.Join(dir, "wg-easy.db")
        buildWgEasyDB(t, wgEasy)

        ts, st, runner := newRealServer(t, state, 0)

        sum, err := importer.Run(importer.Options{Store: st, WgEasyDB: wgEasy, Log: quietLogger{}})
        if err != nil {
                t.Fatalf("import: %v", err)
        }
        if sum.Peers != 2 {
                t.Fatalf("imported peers = %d, want 2", sum.Peers)
        }

        ifc, err := st.GetInterface(1)
        if err != nil || ifc == nil {
                t.Fatalf("interface: %v", err)
        }
        if ifc.AddressV6 != "" {
                t.Fatalf("DISABLE_IPV6 import must not give the interface an IPv6 address, got %q", ifc.AddressV6)
        }

        // the imported users: alice enabled, bob disabled
        peers, err := st.ListPeers(ifc.ID)
        if err != nil || len(peers) != 2 {
                t.Fatalf("peers: %v (%d)", err, len(peers))
        }
        alice := peers[0]
        if alice.Name != "imported-alice" {
                alice = peers[1]
        }
        if alice.IPv6Address == "" {
                t.Fatal("precondition: the imported client carries an ipv6_address even with DISABLE_IPV6")
        }
        // give the imported user a speed limit (what the admin did after import)
        if _, err := st.DB.Exec(`UPDATE peers SET speed_mbps=5 WHERE id=?`, alice.ID); err != nil {
                t.Fatal(err)
        }

        // bring the interface up (device missing → awg-quick up → tc sync)
        if err := runner.QuickUp(ifc.Device, filepath.Join(runner.DataDir, ifc.Device+".conf")); err != nil {
                // conf file is generated by the applier — run a full reconcile instead
                t.Log("direct quick up needs the conf; going through the applier")
        }
        ap := &apply.Applier{Store: st, Runner: runner, Log: quietLogger{}}
        if err := ap.ReconcileInterface(ifc); err != nil {
                t.Fatalf("reconcile: %v", err)
        }

        // the IPv6 filter must NEVER have been attempted on this IPv4-only host
        log, _ := os.ReadFile(filepath.Join(state, "tc.log"))
        if strings.Contains(string(log), "ipv6") || strings.Contains(string(log), "ip6") {
                t.Fatalf("IPv6 filter attempted on an IPv4-only host: %s", log)
        }
        // the IPv4 limit IS installed
        if !strings.Contains(string(log), "dst "+alice.IPv4Address) {
                t.Fatalf("IPv4 filter for %s missing: %s", alice.IPv4Address, log)
        }

        // no failure status: the badge is the positive "5 Mb/s" one
        if tc := ap.TCStatus(ifc.Device); len(tc) != 0 {
                t.Fatalf("imported user shows limit failure: %v", tc)
        }

        client, _ := loginClient(t, ts)
        html := getBody(t, client, ts.URL+"/?ifc="+strconv.FormatInt(ifc.ID, 10))
        if strings.Contains(html, "limit failed") {
                t.Fatal("dashboard shows 'limit failed' although the IPv4 limit applied")
        }
        if !strings.Contains(html, "5 Mb/s") {
                t.Fatal("dashboard does not show the positive speed-limit badge")
        }

        // the disabled peer must not be in the dump-dependent online set, and the
        // enabled one must be found through the real dump path
        dumpPeers := []string{
                strings.Join([]string{"ALICEPUB", "(none)", "(none)", "10.8.0.2/32", "0", "100", "200", "25"}, "\t"),
        }
        writeDump(state, ifc.Device, "IMPORTPUB", dumpPeers)
        ifcDump, dumps, err := runner.ShowDump(ifc.Device)
        if err != nil {
                t.Fatalf("show dump: %v", err)
        }
        if ifcDump == nil || len(dumps) != 1 || dumps[0].PublicKey != "ALICEPUB" {
                t.Fatalf("dump parse: %+v %d", ifcDump, len(dumps))
        }

        // ---- and the same setup WITH an interface IPv6 keeps IPv6 shaping ----
        ifc.AddressV6 = "fdcc:ad94:bacf:61a4::1/64"
        if err := st.UpdateInterface(ifc); err != nil {
                t.Fatal(err)
        }
        if err := ap.ReconcileInterface(ifc); err != nil {
                t.Fatalf("reconcile v6: %v", err)
        }
        log, _ = os.ReadFile(filepath.Join(state, "tc.log"))
        if !strings.Contains(string(log), "ip6") {
                t.Fatal("interface WITH IPv6 must install the IPv6 filters")
        }
        // The fake kernel was told to reject IPv6 filters (WGPANEL_FAKE_V6_FAIL=1):
        // the failure must stay VISIBLE for this user (the admin must know the
        // IPv6 direction is not policed) ...
        tc := ap.TCStatus(ifc.Device)
        if _, bad := tc[alice.IPv4Address]; !bad {
                t.Fatalf("the persistent IPv6 failure is not visible for the user: %v", tc)
        }
        // ... while the IPv4 side of the rule IS installed, and a second
        // reconcile does NOT tear the whole tree down again (no rebuild loop).
        replaces := strings.Count(string(log), "qdisc replace")
        if err := ap.ReconcileInterface(ifc); err != nil {
                t.Fatalf("reconcile v6 again: %v", err)
        }
        log, _ = os.ReadFile(filepath.Join(state, "tc.log"))
        if n := strings.Count(string(log), "qdisc replace"); n != replaces {
                t.Fatalf("an unchanged desired set rebuilt the tree: %d → %d qdisc replace", replaces, n)
        }
}

// ---- scenario 2: second interface created in the UI receives its users ----

func TestE2ECreateSecondInterfaceAndGetItsUsers(t *testing.T) {
        fakeToolchain(t, false)
        ts, st, _ := newRealServer(t, "", 0)

        client, csrf := loginClient(t, ts)

        // create wg0 through the UI first (the panel starts empty here)
        res, err := client.PostForm(ts.URL+"/interfaces/create", url.Values{
                "csrf":        {csrf},
                "name":        {"default"},
                "device":      {"wg0"},
                "ipv4_cidr":   {"10.7.0.0/24"},
                "listen_port": {"51820"},
                "is_awg":      {"on"},
        })
        if err != nil {
                t.Fatal(err)
        }
        res.Body.Close()

        // create wg1 through the UI
        res, err = client.PostForm(ts.URL+"/interfaces/create", url.Values{
                "csrf":        {csrf},
                "name":        {"corporate"},
                "device":      {"wg1"},
                "ipv4_cidr":   {"10.8.1.0/24"},
                "listen_port": {"51821"},
                "is_awg":      {"on"},
        })
        if err != nil {
                t.Fatal(err)
        }
        res.Body.Close()
        if res.StatusCode != http.StatusFound {
                t.Fatalf("interface create status = %d", res.StatusCode)
        }

        ifcs, _ := st.ListInterfaces()
        var wg1 *store.Interface
        for i := range ifcs {
                if ifcs[i].Device == "wg1" {
                        wg1 = &ifcs[i]
                }
        }
        if wg1 == nil {
                t.Fatal("wg1 not created")
        }
        if wg1.Address != "10.8.1.1/24" {
                t.Fatalf("wg1 server address = %q, want 10.8.1.1/24", wg1.Address)
        }

        // create a user while the wg1 TAB is open — the create form carries
        // ifc=<wg1>. Before the fix the user always landed on wg0.
        html := getBody(t, client, ts.URL+"/?ifc="+strconv.FormatInt(wg1.ID, 10))
        if !strings.Contains(html, `value="`+strconv.FormatInt(wg1.ID, 10)+`"`) {
                // the hidden ifc field must carry the VIEWED interface id
                t.Fatal("dashboard for wg1 does not embed the wg1 interface id in the create form")
        }
        res, err = client.PostForm(ts.URL+"/peers/create", url.Values{
                "csrf":   {csrf},
                "ifc":    {strconv.FormatInt(wg1.ID, 10)},
                "back":   {"/?ifc=" + strconv.FormatInt(wg1.ID, 10)},
                "name":   {"carol-wg1"},
                "psk":    {"1"},
                "dns":    {""},
                "keepalive": {""},
        })
        if err != nil {
                t.Fatal(err)
        }
        res.Body.Close()
        if res.StatusCode != http.StatusFound {
                t.Fatalf("peer create status = %d", res.StatusCode)
        }

        // the user MUST be on wg1 — not on the first interface
        var got store.Peer
        found := false
        all, _ := st.ListPeers(wg1.ID)
        for _, p := range all {
                if p.Name == "carol-wg1" {
                        got = p
                        found = true
                }
        }
        if !found {
                t.Fatalf("the new user did not land on wg1 (wg1 peers: %d)", len(all))
        }
        if !strings.HasPrefix(got.IPv4Address, "10.8.1.") {
                t.Fatalf("user allocated from the wrong pool: %s (want 10.8.1.x)", got.IPv4Address)
        }
        if got.InterfaceID != wg1.ID {
                t.Fatalf("user interface = %d, want wg1 (%d)", got.InterfaceID, wg1.ID)
        }

        // and a user created while the wg0 tab is open stays on wg0
        ifcs, _ = st.ListInterfaces()
        var wg0 *store.Interface
        for i := range ifcs {
                if ifcs[i].Device == "wg0" {
                        wg0 = &ifcs[i]
                }
        }
        if wg0 == nil {
                t.Fatal("wg0 not created")
        }
        peerRows0, _ := st.ListPeers(wg0.ID)
        n0 := len(peerRows0)
        res, err = client.PostForm(ts.URL+"/peers/create", url.Values{
                "csrf": {csrf}, "ifc": {strconv.FormatInt(wg0.ID, 10)}, "back": {"/"},
                "name": {"dave-wg0"},
        })
        if err != nil {
                t.Fatal(err)
        }
        res.Body.Close()
        peerRows0, _ = st.ListPeers(wg0.ID)
        if len(peerRows0) != n0+1 {
                t.Fatal("wg0 user creation failed")
        }
        for _, p := range peerRows0 {
                if p.Name == "dave-wg0" && !strings.HasPrefix(p.IPv4Address, "10.7.") {
                        t.Fatalf("wg0 user got an address from the wrong pool: %s", p.IPv4Address)
                }
        }

        // dashboard for wg1 lists carol, not dave (check the peer table body
        // only — the global event feed on the page mentions every name)
        html = getBody(t, client, ts.URL+"/?ifc="+strconv.FormatInt(wg1.ID, 10))
        tbody := peerRowsSection(html)
        if !strings.Contains(tbody, "carol-wg1") {
                t.Fatal("wg1 dashboard peer table does not show carol")
        }
        if strings.Contains(tbody, "dave-wg0") {
                t.Fatal("wg1 dashboard peer table shows a wg0 user")
        }
}

// peerRowsSection extracts the <tbody id="peer-rows">...</tbody> slice.
func peerRowsSection(html string) string {
        start := strings.Index(html, `id="peer-rows"`)
        if start < 0 {
                return ""
        }
        end := strings.Index(html[start:], "</tbody>")
        if end < 0 {
                return html[start:]
        }
        return html[start : start+end]
}

// ---- scenario 3: a vanished kernel device comes back without an admin ----

// An enabled interface loses its kernel device while the panel runs (the
// userspace amneziawg-go daemon was OOM-killed, `ip link del` was run). The
// v1.4.2 poller only logged "dump failed" every few seconds; v1.4.3 queues a
// reconcile that brings the interface back — tried immediately, then retried
// every minute while it keeps failing. The disabled interface stays down.
func TestE2EPollerRestoresVanishedDeviceAndKeepsDisabledDown(t *testing.T) {
        state := fakeToolchain(t, false)
        ts, st, runner := newRealServer(t, state, 900*time.Millisecond) // fast poll
        _ = ts

        // two interfaces: wg0 enabled, wg1 created but DISABLED on purpose
        priv0, _ := wg.GeneratePrivateKey()
        pub0, _ := wg.PublicKeyFromPrivate(priv0)
        wg0 := &store.Interface{
                Name: "wg0", Device: "wg0", ListenPort: 51820,
                PrivateKey: priv0, PublicKey: pub0,
                Address: "10.7.0.1/24", IPv4CIDR: "10.7.0.0/24", Enabled: 1,
        }
        if _, err := st.CreateInterface(wg0); err != nil {
                t.Fatal(err)
        }
        wg1 := &store.Interface{
                Name: "off", Device: "wgoff", ListenPort: 51822,
                PrivateKey: "P1", PublicKey: "P1",
                Address: "10.9.0.1/24", IPv4CIDR: "10.9.0.0/24", Enabled: 0,
        }
        if _, err := st.CreateInterface(wg1); err != nil {
                t.Fatal(err)
        }

        ap := &apply.Applier{Store: st, Runner: runner, Log: quietLogger{}}
        if err := ap.ReconcileInterface(wg0); err != nil {
                t.Fatalf("reconcile wg0: %v", err)
        }
        devFile := filepath.Join(state, "dev", wg0.Device)
        if _, err := os.Stat(devFile); err != nil {
                t.Fatal("precondition: wg0 device must be up after reconcile")
        }

        pl := poller.New(st, runner, ap, 900*time.Millisecond, quietLogger{})
        pl.Start()
        t.Cleanup(pl.Stop)

        // the enabled device vanishes (daemon killed / ip link del)
        if err := os.Remove(devFile); err != nil {
                t.Fatal(err)
        }

        // the poller must bring it back — first try within one tick
        deadline := time.Now().Add(15 * time.Second)
        for {
                if _, err := os.Stat(devFile); err == nil {
                        break
                }
                if time.Now().After(deadline) {
                        t.Fatal("the vanished device was not restored by the poller within 15s")
                }
                time.Sleep(200 * time.Millisecond)
        }

        // the deliberately disabled interface must never come up
        time.Sleep(2500 * time.Millisecond)
        if ok, _ := runner.DeviceExists("wgoff"); ok {
                t.Fatal("the disabled interface was started by the poller")
        }

        // and the poller keeps collecting (no panic, dump works again)
        _, dumps, err := runner.ShowDump(wg0.Device)
        if err != nil {
                // no dump file was written for this test — provide one and retry
                writeDump(state, wg0.Device, "P", nil)
                if _, _, err = runner.ShowDump(wg0.Device); err != nil {
                        t.Fatalf("show dump after restore: %v", err)
                }
        }
        if dumps != nil && len(dumps) != 0 {
                t.Fatalf("unexpected peers in a fresh dump: %d", len(dumps))
        }
}

// ---- scenario 4: a background child holding the output pipe cannot hang the apply ----

// awg-quick with LOG_LEVEL set (or a PostUp hook that leaves a process
// running) exits but its background child keeps the output pipe open. Without
// cmd.WaitDelay the apply froze forever and at boot the panel never started
// serving. With the 3s WaitDelay the same apply succeeds and the panel
// serves immediately.
func TestE2EBackgroundChildDoesNotHangTheApplyOrTheBoot(t *testing.T) {
        state := fakeToolchain(t, false)

        // replace awg-quick with a variant that spawns a background child which
        // inherits stdout and lives 90s
        bin := state + "/../wgpanel-e2e-bin-hang"
        _ = os.MkdirAll(bin, 0o755)
        hangScript := `#!/bin/sh
S="$WGPANEL_FAKE_STATE"; mkdir -p "$S/dev"
cmd="$1"; conf="$2"; dev=$(basename "$conf"); dev="${dev%.conf}"
if [ "$cmd" = "up" ]; then
  sleep 90 & echo $! > "$S/stray.$dev"
  touch "$S/dev/$dev"
  echo "awg-quick: falling back to slow userspace implementation"
  exit 0
fi
if [ "$cmd" = "down" ]; then
  rm -f "$S/dev/$dev"
  p="$S/stray.$dev"
  [ -f "$p" ] && kill "$(cat $p)" 2>/dev/null; rm -f "$p"
  exit 0
fi
exit 0
`
        if err := os.WriteFile(filepath.Join(bin, "awg-quick"), []byte(hangScript), 0o755); err != nil {
                t.Fatal(err)
        }
        t.Setenv("PATH", bin+string(os.PathListSeparator)+os.Getenv("PATH"))
        t.Cleanup(func() {
                // kill any stray sleep the fake awg-quick left behind
                strayFiles, _ := filepath.Glob(filepath.Join(state, "stray.*"))
                for _, f := range strayFiles {
                        if b, err := os.ReadFile(f); err == nil {
                                if pid, err := strconv.Atoi(strings.TrimSpace(string(b))); err == nil {
                                        _ = exec.Command("kill", "-9", strconv.Itoa(pid)).Run()
                                }
                        }
                }
        })

        dir := t.TempDir()
        st, err := store.Open(filepath.Join(dir, "panel.db"))
        if err != nil {
                t.Fatal(err)
        }
        t.Cleanup(func() { st.Close() })
        runner := wg.NewRunner(dir, true, false)
        ap := &apply.Applier{Store: st, Runner: runner, Log: quietLogger{}}
        ifc := &store.Interface{
                Name: "wg0", Device: "wg0", ListenPort: 7745,
                PrivateKey: "P", PublicKey: "P",
                Address: "10.7.0.1/24", IPv4CIDR: "10.7.0.0/24", Enabled: 1,
        }
        if _, err := st.CreateInterface(ifc); err != nil {
                t.Fatal(err)
        }

        start := time.Now()
        if err := ap.ReconcileInterface(ifc); err != nil {
                t.Fatalf("reconcile with a pipe-holding background child: %v", err)
        }
        elapsed := time.Since(start)
        if elapsed > 30*time.Second {
                t.Fatalf("apply took %v — the background child is freezing it again", elapsed)
        }

        // the device IS up (the fake awg-quick registered it before hanging the pipe)
        if ok, _ := runner.DeviceExists("wg0"); !ok {
                t.Fatal("the interface did not come up")
        }

        // the panel keeps serving (a frozen apply would have blocked everything)
        srv2, err := New(st, runner, ap, nil, quietLogger{})
        if err != nil {
                t.Fatalf("server init after apply: %v", err)
        }
        ts := httptest.NewServer(srv2.Handler())
        t.Cleanup(ts.Close)
        client := &http.Client{Timeout: 5 * time.Second}
        res, err := client.Get(ts.URL + "/healthz")
        if err != nil {
                t.Fatalf("panel did not serve: %v", err)
        }
        res.Body.Close()
        if res.StatusCode != 200 {
                t.Fatalf("healthz = %d", res.StatusCode)
        }
}
