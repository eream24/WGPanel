package server

import (
        "net/url"
        "strings"
        "testing"

        "net/http"

	"wgpanel/internal/store"
)

// locQ returns the query of the redirect target (Location header).
func locQ(t *testing.T, res *http.Response) url.Values {
    t.Helper()
    u, err := res.Location()
    if err != nil {
        t.Fatalf("no Location header: %v", err)
    }
    return u.Query()
}

func TestFormGBToBytesRejectsGarbage(t *testing.T) {
        for _, bad := range []string{"NaN", "Inf", "-Inf", "+Inf", "infinity", "1e30", "1e400", "abc", "-5", "1,5"} {
                if _, err := formGBToBytes(bad); err == nil {
                        t.Fatalf("quota %q must be rejected", bad)
                }
        }
        // "1e30" previously sailed through ParseFloat and the int64 conversion
        // produced -9223372036854775808 — the field-reported bug.
        if _, err := formGBToBytes("1e30"); err == nil {
                t.Fatal("1e30 must be rejected")
        }
        ok := map[string]int64{
                "":     0,                // empty = unlimited
                "0":    0,                // explicit unlimited
                "100":  100 << 30,        // 100 GiB
                "0.5":  512 << 20,        // 512 MiB
                "1e6":  int64(1e6) << 30, // the 1 PB cap boundary is accepted
        }
        for v, want := range ok {
                got, err := formGBToBytes(v)
                if err != nil || got != want {
                        t.Fatalf("quota %q = %d, %v (want %d)", v, got, err, want)
                }
        }
}

// TestPeerEditAllowedIPsValidation pins the cryptokey-routing safety net:
// a peer claiming another user's address must be refused (the kernel gives
// an ambiguous prefix to the LAST peer and the other user silently
// disconnects), a peer without its own address must be refused, and a /0
// default route must be a WARNING, not an error.
func TestPeerEditAllowedIPsValidation(t *testing.T) {
        ts, st := newTestServer(t)
        client, csrf := login(t, ts, "admin", "testpass123")

        for _, name := range []string{"alice", "bob"} {
                res, err := client.PostForm(ts.URL+"/peers/create", url.Values{
                        "csrf": {csrf}, "back": {"/"}, "name": {name},
                })
                if err != nil {
                        t.Fatal(err)
                }
                res.Body.Close()
        }
        peers, _ := st.ListPeers(1)
        if len(peers) != 2 {
                t.Fatalf("want 2 peers, got %d", len(peers))
        }
        var alice, bob store.Peer
        for _, p := range peers {
                if p.Name == "alice" {
                        alice = p
                } else {
                        bob = p
                }
        }
        if alice.IPv4Address == "" || bob.IPv4Address == "" {
                t.Fatalf("peers must have tunnel addresses: %+v %+v", alice, bob)
        }

        // (1) bob claims alice's address + a default route → REFUSED
        res, err := client.PostForm(ts.URL+"/peers/"+testItoa(bob.ID)+"/edit", url.Values{
                "csrf": {csrf}, "back": {"/"}, "name": {"bob"},
                "allowed_ips": {alice.IPv4Address + "/32, 0.0.0.0/0"},
                "client_allowed_ips": {"0.0.0.0/0"},
        })
        if err != nil {
                t.Fatal(err)
        }
        res.Body.Close()
        if res.StatusCode != 302 {
                t.Fatalf("edit status = %d", res.StatusCode)
        }
        loc := locQ(t, res)
        if msg := loc.Get("err"); !strings.Contains(msg, "conflicts with user") {
                t.Fatalf("want a naming conflict error, got err=%q", msg)
        }
        got, _ := st.GetPeer(bob.ID)
        if got.AllowedIPs != bob.AllowedIPs {
                t.Fatalf("refused edit must not change AllowedIPs: %s -> %s", bob.AllowedIPs, got.AllowedIPs)
        }

        // (2) bob drops his own address from the list → REFUSED
        res, err = client.PostForm(ts.URL+"/peers/"+testItoa(bob.ID)+"/edit", url.Values{
                "csrf": {csrf}, "back": {"/"}, "name": {"bob"},
                "allowed_ips":        {"10.99.0.9/32"},
                "client_allowed_ips": {"0.0.0.0/0"},
        })
        if err != nil {
                t.Fatal(err)
        }
        res.Body.Close()
        if msg := locQ(t, res).Get("err"); !strings.Contains(msg, "own address") {
                t.Fatalf("want own-address error, got err=%q", msg)
        }

        // (3) bob's own address + a default route → SAVED with a warning
        res, err = client.PostForm(ts.URL+"/peers/"+testItoa(bob.ID)+"/edit", url.Values{
                "csrf": {csrf}, "back": {"/"}, "name": {"bob"},
                "allowed_ips":        {bob.AllowedIPs + ", 0.0.0.0/0"},
                "client_allowed_ips": {"0.0.0.0/0"},
        })
        if err != nil {
                t.Fatal(err)
        }
        res.Body.Close()
        q := locQ(t, res)
        if q.Get("ok") != "updated" {
                t.Fatalf("valid edit must be saved, got %q / %q", q.Get("ok"), q.Get("err"))
        }
        if warn := q.Get("warn"); !strings.Contains(warn, "ALL traffic") {
                t.Fatalf("default route must produce a warning, got warn=%q", warn)
        }

        // (4) the interface's own address must be refused too
        res, err = client.PostForm(ts.URL+"/peers/"+testItoa(bob.ID)+"/edit", url.Values{
                "csrf": {csrf}, "back": {"/"}, "name": {"bob"},
                "allowed_ips":        {bob.AllowedIPs + ", 10.7.0.1/32"},
                "client_allowed_ips": {"0.0.0.0/0"},
        })
        if err != nil {
                t.Fatal(err)
        }
        res.Body.Close()
        if msg := locQ(t, res).Get("err"); !strings.Contains(msg, "interface address") {
                t.Fatalf("want interface-address conflict, got err=%q", msg)
        }
}

func TestAWGValidation(t *testing.T) {
        good := &store.Interface{IsAWG: 1, Jc: 7, Jmin: 10, Jmax: 1000, S1: 128, S2: 56,
                H1: "1", H2: "2", H3: "3", H4: "4"}
        if msgs := validateAWGInterface(good); len(msgs) != 0 {
                t.Fatalf("known-good params must validate, got %v", msgs)
        }

        cases := []struct {
                name string
                mut  func(i *store.Interface)
                want string
        }{
                {"jc too big", func(i *store.Interface) { i.Jc = 200 }, "Jc"},
                {"jmin >= jmax", func(i *store.Interface) { i.Jmin = 1000; i.Jmax = 1000 }, "Jmin"},
                {"s1 too small", func(i *store.Interface) { i.S1 = 5 }, "S1"},
                {"s2 size collision", func(i *store.Interface) { i.S1 = 40; i.S2 = 96 }, "S2"}, // 40+56=96
                {"h duplicate", func(i *store.Interface) { i.H1 = "7"; i.H2 = "7" }, "overlaps"},
                {"h range overlap", func(i *store.Interface) { i.H1 = "100-200"; i.H2 = "150" }, "overlaps"},
                {"h bad format", func(i *store.Interface) { i.H1 = "abc" }, "H1"},
                {"h range inverted", func(i *store.Interface) { i.H1 = "200-100" }, "H1"},
                {"ival charset", func(i *store.Interface) { i.I1 = "0a1b zz" }, "I-values"},
        }
        for _, c := range cases {
                i2 := *good
                c.mut(&i2)
                msgs := validateAWGInterface(&i2)
                if len(msgs) == 0 || !strings.Contains(msgs[0], c.want) {
                        t.Fatalf("%s: want %q, got %v", c.name, c.want, msgs)
                }
        }

        // header RANGES are valid awg-tools input and must pass when disjoint
        i2 := *good
        i2.H1, i2.H2, i2.H3, i2.H4 = "100-200", "300-400", "500", "600"
        if msgs := validateAWGInterface(&i2); len(msgs) != 0 {
                t.Fatalf("disjoint header ranges must validate, got %v", msgs)
        }

        // per-client override: negative values and effective-range violations
        ifc := good
        if msgs := validateAWGClientOverride(ifc, -1, 0, 0); len(msgs) == 0 {
                t.Fatal("negative override must be refused")
        }
        if msgs := validateAWGClientOverride(ifc, 0, 50, 30); len(msgs) == 0 {
                t.Fatal("override that makes effective Jmin >= Jmax must be refused")
        }
        if msgs := validateAWGClientOverride(ifc, 9, 0, 0); len(msgs) != 0 {
                t.Fatalf("valid override must pass, got %v", msgs)
        }
}

// TestInterfaceRestartViaUI covers the new full-restart action: it must
// reconcile from the database (mock mode makes the kernel part a no-op) and
// record the event.
func TestInterfaceRestartViaUI(t *testing.T) {
        ts, st := newTestServer(t)
        client, csrf := login(t, ts, "admin", "testpass123")

        res, err := client.PostForm(ts.URL+"/settings/interface/1/restart", url.Values{
                "csrf": {csrf}, "back": {"/settings"},
        })
        if err != nil {
                t.Fatal(err)
        }
        res.Body.Close()
        if res.StatusCode != 302 {
                t.Fatalf("restart status = %d", res.StatusCode)
        }
        q := locQ(t, res)
        if q.Get("ok") != "restarted" || q.Get("err") != "" {
                t.Fatalf("restart flash wrong: ok=%q err=%q", q.Get("ok"), q.Get("err"))
        }
        events, _ := st.RecentEvents(10)
        found := false
        for _, e := range events {
                if e.Type == "interface.restart" {
                        found = true
                }
        }
        if !found {
                t.Fatal("interface.restart event missing")
        }
}

// TestInterfaceFormAWGValidation: saving an interface with S2 == S1+56 must
// be refused with the exact rule in the message.
func TestInterfaceFormAWGValidation(t *testing.T) {
        ts, _ := newTestServer(t)
        client, csrf := login(t, ts, "admin", "testpass123")

        res, err := client.PostForm(ts.URL+"/settings/interface/1", url.Values{
                "csrf": {csrf}, "back": {"/settings"},
                "name": {"wg0"}, "listen_port": {"7745"}, "address": {"10.7.0.1/24"},
                "address_v6": {""}, "ipv4_cidr": {"10.7.0.0/24"}, "mtu": {"1420"},
                "enabled": {"on"}, "is_awg": {"on"},
                "jc": {"7"}, "jmin": {"10"}, "jmax": {"1000"},
                "s1": {"40"}, "s2": {"96"}, // 40 + 56 == 96 → same total packet size
                "s3": {"0"}, "s4": {"0"},
                "h1": {"1"}, "h2": {"2"}, "h3": {"3"}, "h4": {"4"},
        })
        if err != nil {
                t.Fatal(err)
        }
        res.Body.Close()
        if msg := locQ(t, res).Get("err"); !strings.Contains(msg, "S1 + 56") {
                t.Fatalf("want the S2 == S1+56 rule, got err=%q", msg)
        }
}
