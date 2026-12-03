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
		"":    0,                // empty = unlimited
		"0":   0,                // explicit unlimited
		"100": 100 << 30,        // 100 GiB
		"0.5": 512 << 20,        // 512 MiB
		"1e6": int64(1e6) << 30, // the 1 PB cap boundary is accepted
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
		"allowed_ips":        {alice.IPv4Address + "/32, 0.0.0.0/0"},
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
	if msgs, _ := validateAWGInterface(good); len(msgs) != 0 {
		t.Fatalf("known-good params must validate, got %v", msgs)
	}

	cases := []struct {
		name string
		mut  func(i *store.Interface)
		want string
	}{
		{"jc too big", func(i *store.Interface) { i.Jc = 200 }, "Jc"},
		{"jmax too big", func(i *store.Interface) { i.Jmax = 70000 }, "Jmax"},
		{"jmin >= jmax", func(i *store.Interface) { i.Jmin = 1000; i.Jmax = 1000 }, "Jmin"},
		{"h duplicate", func(i *store.Interface) { i.H1 = "7"; i.H2 = "7" }, "overlaps"},
		{"h range overlap", func(i *store.Interface) { i.H1 = "100-200"; i.H2 = "150" }, "overlaps"},
		{"h bad format", func(i *store.Interface) { i.H1 = "abc" }, "H1"},
		{"h range inverted", func(i *store.Interface) { i.H1 = "200-100" }, "H1"},
		{"ival charset", func(i *store.Interface) { i.I1 = "0a1b zz" }, "I-values"},
		{"ival quote", func(i *store.Interface) { i.I1 = "abc\"def" }, "I-values"},
		{"ival unbalanced tag", func(i *store.Interface) { i.I1 = "<b 0x41" }, "unbalanced"},
		{"ival empty tag", func(i *store.Interface) { i.I1 = "<><r 4>" }, "empty <>"},
		{"ival malformed tag", func(i *store.Interface) { i.I1 = "<x 99><r 4>" }, "malformed tag"},
		{"awg3 bad hpk", func(i *store.Interface) { i.Hpk = "shortkey" }, "HeaderProtectionKey"},
		{"awg3 hpk needs s>=12", func(i *store.Interface) { i.Hpk = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="; i.S4 = 4 }, "at least 12"},
		{"awg3 bad cpad", func(i *store.Interface) { i.Cpad = "128-32" }, "ContentPaddingAddition"},
		{"awg3 bad range", func(i *store.Interface) { i.RekeyAfterTime = "70000" }, "RekeyAfterTime"},
	}
	for _, c := range cases {
		i2 := *good
		c.mut(&i2)
		msgs, _ := validateAWGInterface(&i2)
		if len(msgs) == 0 || !strings.Contains(msgs[0], c.want) {
			t.Fatalf("%s: want %q, got %v", c.name, c.want, msgs)
		}
	}

	// SOFT warnings: recommended-band violations save WITH a warning. This is
	// the escape hatch for imported configs (S1=300, Jmax=1400, S2=S1+56...)
	// that must stay editable instead of being locked out by a hard error.
	softCases := []struct {
		name string
		mut  func(i *store.Interface)
		want string
	}{
		{"s1 out of band", func(i *store.Interface) { i.S1 = 300 }, "outside the recommended"},
		{"s4 out of band", func(i *store.Interface) { i.S4 = 100 }, "outside the recommended"},
		{"jmax out of band", func(i *store.Interface) { i.Jmax = 1400 }, "above a typical MTU"},
		{"s2 size collision", func(i *store.Interface) { i.S1 = 40; i.S2 = 96 }, "share the same total size"},
		{"jc off recommended", func(i *store.Interface) { i.Jc = 20 }, "recommended 3"},
		{"s4 = 16", func(i *store.Interface) { i.S4 = 16 }, "discouraged"},
	}
	for _, c := range softCases {
		i2 := *good
		c.mut(&i2)
		msgs, warns := validateAWGInterface(&i2)
		if len(msgs) != 0 {
			t.Fatalf("%s: must be a WARNING not a hard error, got %v", c.name, msgs)
		}
		if len(warns) == 0 || !strings.Contains(warns[0], c.want) {
			t.Fatalf("%s: want warning %q, got %v", c.name, c.want, warns)
		}
	}

	// AWG 2.0 tag syntax must be accepted verbatim (this is what the docs and
	// wg-easy style configs use) — with tags, letters and 0x hex inside.
	tagOK := []string{
		"<b 0xc7000000><r 16><c><t>",
		"<rc 8><rd 4><t>",
		"<b 0x004400550011><r 60><t>",
		"<t>",
		"c7000000,c7000000", // legacy hex list still fine
	}
	for _, v := range tagOK {
		if hard, _ := checkAWGIVals(v); hard != "" {
			t.Fatalf("tag-syntax value %q must validate, got %s", v, hard)
		}
	}

	// odd-length hex in <b> is a hard error (README: 2 hex digits per byte)
	if hard, _ := checkAWGIVals("<b 0xabc>"); hard == "" {
		t.Fatal("odd-length hex in <b> must be refused")
	}
	// <r> above the u16 bound is a hard error; above a typical MTU and 0
	// are soft warnings (README warns about fragmentation)
	if hard, _ := checkAWGIVals("<r 99999>"); hard == "" {
		t.Fatal("<r 99999> must be refused")
	}
	if _, soft := checkAWGIVals("<r 1500>"); soft == "" {
		t.Fatal("<r 1500> must warn about fragmentation")
	}
	if _, soft := checkAWGIVals("<r 0>"); soft == "" {
		t.Fatal("<r 0> must warn that it adds nothing")
	}

	// breaking-change detector used by the settings confirmation
	base := *good
	changed := *good
	changed.S1++
	oldS := [4]int{base.S1, base.S2, base.S3, base.S4}
	oldH := [4]string{base.H1, base.H2, base.H3, base.H4}
	if !awgChangeBreaksClients(base.IsAWG, base.Hpk, base.RandTrailers, oldS, oldH, &changed) {
		t.Fatal("an S1 change must be detected as a client-breaking change")
	}
	same := *good
	if awgChangeBreaksClients(base.IsAWG, base.Hpk, base.RandTrailers, oldS, oldH, &same) {
		t.Fatal("identical values must not be treated as a breaking change")
	}

	// header RANGES are valid awg-tools input and must pass when disjoint
	i2 := *good
	i2.H1, i2.H2, i2.H3, i2.H4 = "100-200", "300-400", "500", "600"
	if msgs, _ := validateAWGInterface(&i2); len(msgs) != 0 {
		t.Fatalf("disjoint header ranges must validate, got %v", msgs)
	}

	// per-client override: negative values and effective-range violations
	ifc := good
	if msgs, _ := validateAWGClientOverride(ifc, &store.Peer{Jc: -1}); len(msgs) == 0 {
		t.Fatal("negative override must be refused")
	}
	if msgs, _ := validateAWGClientOverride(ifc, &store.Peer{Jmin: 50, Jmax: 30}); len(msgs) == 0 {
		t.Fatal("override that makes effective Jmin >= Jmax must be refused")
	}
	if msgs, _ := validateAWGClientOverride(ifc, &store.Peer{Jc: 9}); len(msgs) != 0 {
		t.Fatalf("valid override must pass, got %v", msgs)
	}
	if msgs, _ := validateAWGClientOverride(ifc, &store.Peer{Cpad: "32-128"}); len(msgs) != 0 {
		t.Fatalf("valid cpad override must pass, got %v", msgs)
	}
	if msgs, _ := validateAWGClientOverride(ifc, &store.Peer{Cpad: "bad range!"}); len(msgs) == 0 {
		t.Fatal("invalid cpad override must be refused")
	}

	// GenerateHPK must produce a key that passes checkAWG3 together with S>=12
	hpk, err := GenerateHPK()
	if err != nil {
		t.Fatal(err)
	}
	i3 := *good
	i3.Hpk = hpk
	i3.S1, i3.S2, i3.S3, i3.S4 = 32, 56, 32, 17
	i3.Cpad = "32-128"
	if msgs, _ := validateAWGInterface(&i3); len(msgs) != 0 {
		t.Fatalf("generated HPK + S>=12 must validate, got %v", msgs)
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
// SUCCEED with a WARNING (the rule is fingerprint hygiene, not a kernel
// constraint — imported configs that violate it must stay editable).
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
	q := locQ(t, res)
	if q.Get("ok") != "saved" {
		t.Fatalf("out-of-band S2 must save (soft warning), got ok=%q err=%q", q.Get("ok"), q.Get("err"))
	}
	if !strings.Contains(q.Get("warn"), "S2") {
		t.Fatalf("want the S2 == S1+56 warning, got warn=%q", q.Get("warn"))
	}

	// a HARD violation must still be refused: overlapping H1/H2 break the handshake
	res, err = client.PostForm(ts.URL+"/settings/interface/1", url.Values{
		"csrf": {csrf}, "back": {"/settings"},
		"name": {"wg0"}, "listen_port": {"7745"}, "address": {"10.7.0.1/24"},
		"address_v6": {""}, "ipv4_cidr": {"10.7.0.0/24"}, "mtu": {"1420"},
		"enabled": {"on"}, "is_awg": {"on"},
		"jc": {"7"}, "jmin": {"10"}, "jmax": {"1000"},
		"s1": {"40"}, "s2": {"52"}, "s3": {"0"}, "s4": {"0"},
		"h1": {"7"}, "h2": {"7"}, "h3": {"3"}, "h4": {"4"},
	})
	if err != nil {
		t.Fatal(err)
	}
	res.Body.Close()
	if msg := locQ(t, res).Get("err"); !strings.Contains(msg, "overlaps") {
		t.Fatalf("want the H overlap refusal, got err=%q", msg)
	}
}
