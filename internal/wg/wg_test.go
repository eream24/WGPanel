package wg

import (
	"strings"
	"testing"
)

func TestParseDump(t *testing.T) {
	in := "privkeyX\tprivpubX\t7745\toff\n" +
		"pubA\tpska\thost:123\t10.7.0.2/32\t1712345678\t123456789\t654321\t25\n" +
		"pubB\t(none)\t(none)\t10.7.0.3/32\t0\t0\t0\t0\n"
	ifc, peers, err := ParseDump(in)
	if err != nil {
		t.Fatalf("parse: %v", err)
	}
	if ifc.PublicKey != "privpubX" || ifc.ListenPort != 7745 {
		t.Fatalf("interface parsed wrong: %+v", ifc)
	}
	if len(peers) != 2 {
		t.Fatalf("want 2 peers, got %d", len(peers))
	}
	p0 := peers[0]
	if p0.PublicKey != "pubA" || p0.PresharedKey != "pska" || p0.Endpoint != "host:123" ||
		p0.AllowedIPs != "10.7.0.2/32" || p0.LastHandshake != 1712345678 ||
		p0.RxBytes != 123456789 || p0.TxBytes != 654321 || p0.Keepalive != 25 {
		t.Fatalf("peer0 wrong: %+v", p0)
	}
	p1 := peers[1]
	if p1.PresharedKey != "(none)" || p1.LastHandshake != 0 {
		t.Fatalf("peer1 wrong: %+v", p1)
	}
}

func TestParseDumpErrors(t *testing.T) {
	if _, _, err := ParseDump(""); err == nil {
		t.Fatal("empty input should error")
	}
	if _, _, err := ParseDump("a\tb\tc\n"); err == nil {
		t.Fatal("short interface line should error")
	}
	if _, _, err := ParseDump("a\tb\tc\td\nonly\tthree\tfields\n"); err == nil {
		t.Fatal("short peer line should error")
	}
}

func TestAccumulate(t *testing.T) {
	cases := []struct {
		lastRaw, cur int64
		wantDelta    int64
		wantRaw      int64
	}{
		{-1, 1000, 0, 1000},     // baseline: unknown history not counted
		{1000, 1500, 500, 1500}, // normal growth
		{5000, 100, 100, 100},   // kernel counter reset
		{500, 500, 0, 500},      // no change
	}
	for _, c := range cases {
		d, raw := Accumulate(c.lastRaw, c.cur)
		if d != c.wantDelta || raw != c.wantRaw {
			t.Fatalf("Accumulate(%d,%d) = (%d,%d), want (%d,%d)",
				c.lastRaw, c.cur, d, raw, c.wantDelta, c.wantRaw)
		}
	}
}

func TestGenerateFullConf(t *testing.T) {
	ifc := Interface{
		Name: "wg0", Device: "wg0", ListenPort: 7745,
		PrivateKey: "PRIV", Address: "10.7.0.1/24", IPv4CIDR: "10.7.0.0/24",
		IsAWG:  true,
		AWG:    AWGParams{Jc: 7, Jmin: 10, Jmax: 1000, S1: 128, S2: 56, H1: "111", H2: "222", H3: "333", H4: "444"},
		PostUp: "/postup.sh\ndrop rule 2",
	}
	peers := []PeerConf{
		{Name: "bob", ID: 2, PublicKey: "PUBB", AllowedIPs: "10.7.0.3/32", Keepalive: 25},
		{Name: "alice", ID: 1, PublicKey: "PUBA", PresharedKey: "PSK", AllowedIPs: "10.7.0.2/32"},
	}
	full := GenerateFullConf(ifc, peers)

	for _, want := range []string{
		"[Interface]", "PrivateKey = PRIV", "Address = 10.7.0.1/24", "ListenPort = 7745",
		"Jc = 7", "Jmin = 10", "Jmax = 1000", "S1 = 128", "S2 = 56", "H1 = 111",
		"PostUp = /postup.sh", "PostUp = drop rule 2",
		"# alice (id=1)", "PresharedKey = PSK", "AllowedIPs = 10.7.0.2/32",
		"# bob (id=2)", "AllowedIPs = 10.7.0.3/32", "PersistentKeepalive = 25",
	} {
		if !strings.Contains(full, want) {
			t.Fatalf("full conf missing %q:\n%s", want, full)
		}
	}
	// peers must be sorted by AllowedIPs
	if strings.Index(full, "# alice") > strings.Index(full, "# bob") {
		t.Fatal("peers not sorted")
	}

	stripped := GenerateStrippedConf(ifc, peers)
	for _, banned := range []string{"Address", "PostUp", "# alice"} {
		if strings.Contains(stripped, banned) {
			t.Fatalf("stripped conf must not contain %q:\n%s", banned, stripped)
		}
	}
	for _, want := range []string{"PrivateKey = PRIV", "Jc = 7", "[Peer]", "PublicKey = PUBA"} {
		if !strings.Contains(stripped, want) {
			t.Fatalf("stripped conf missing %q:\n%s", want, stripped)
		}
	}
}

func TestParseConfRoundtrip(t *testing.T) {
	in := `[Interface]
PrivateKey = SERVERPRIV
Address = 10.7.0.1/24, fd42::1/64
ListenPort = 7745
Jc = 7
H1 = 111

[Peer]
# imported alice (id=1)
PublicKey = PUBA
PresharedKey = PSKA
AllowedIPs = 10.7.0.2/32

[Peer]
PublicKey = PUBB
AllowedIPs = 10.7.0.3/32
`
	p, err := ParseConf(in)
	if err != nil {
		t.Fatalf("parse: %v", err)
	}
	if p.Interface.First("PrivateKey") != "SERVERPRIV" {
		t.Fatal("iface key wrong")
	}
	if got := p.Interface.All("Address"); len(got) != 1 || !strings.Contains(got[0], "fd42::1/64") {
		t.Fatalf("address wrong: %v", got)
	}
	if p.Interface.First("Jc") != "7" {
		t.Fatal("AWG key lost")
	}
	if len(p.Peers) != 2 {
		t.Fatalf("want 2 peers, got %d", len(p.Peers))
	}
	if p.Peers[0].Comment != "imported alice (id=1)" || p.Peers[0].First("PresharedKey") != "PSKA" {
		t.Fatalf("peer0 wrong: %+v", p.Peers[0])
	}
}

func TestKeys(t *testing.T) {
	priv, err := GeneratePrivateKey()
	if err != nil {
		t.Fatal(err)
	}
	if !ValidKeyB64(priv) {
		t.Fatal("generated key invalid")
	}
	pub, err := PublicKeyFromPrivate(priv)
	if err != nil {
		t.Fatal(err)
	}
	if !ValidKeyB64(pub) {
		t.Fatal("derived public key invalid")
	}
	// deterministic derivation
	pub2, _ := PublicKeyFromPrivate(priv)
	if pub != pub2 {
		t.Fatal("derivation not deterministic")
	}
	psk, _ := GeneratePSK()
	if !ValidKeyB64(psk) {
		t.Fatal("psk invalid")
	}
	if ValidKeyB64("not-a-key!") {
		t.Fatal("invalid key accepted")
	}
}

func TestMissingModuleError(t *testing.T) {
	// verbatim from an awg-quick run without the amneziawg kernel module
	out := "awg-quick up /etc/wireguard/wg0.conf: exit status 1: " +
		"[#] ip link add wg0 type amneziawg\n" +
		"Error: Unknown device type.\n" +
		"Unable to access interface: Protocol not supported\n"
	if !missingModuleError(out) {
		t.Fatal("module-missing output not recognized")
	}
	if missingModuleError("ip link add wg0: File exists") {
		t.Fatal("unrelated error misclassified")
	}
}

// ---- tc speed limits ----

func TestTcEqual(t *testing.T) {
	a := []TcLimit{{IPv4: "10.7.0.2", Mbps: 10, SeqNo: 1}, {IPv4: "10.7.0.3", Mbps: 20, SeqNo: 2}}
	b := []TcLimit{{IPv4: "10.7.0.3", Mbps: 20, SeqNo: 2}, {IPv4: "10.7.0.2", Mbps: 10, SeqNo: 1}}
	if !tcEqual(a, b) {
		t.Fatal("same set in different order must be equal (reconciles must not churn)")
	}
	if tcEqual(a, nil) || tcEqual(nil, a) {
		t.Fatal("empty vs non-empty must differ")
	}
	b2 := []TcLimit{{IPv4: "10.7.0.2", Mbps: 10, SeqNo: 1}, {IPv4: "10.7.0.3", Mbps: 25, SeqNo: 2}}
	if tcEqual(a, b2) {
		t.Fatal("changed rate must differ")
	}
	b3 := []TcLimit{{IPv4: "10.7.0.2", Mbps: 10, SeqNo: 1}, {IPv4: "10.7.0.3", Mbps: 20, SeqNo: 2}, {IPv4: "10.7.0.4", Mbps: 5, SeqNo: 3}}
	if tcEqual(a, b3) {
		t.Fatal("added user must differ")
	}
	if !tcEqual(nil, nil) {
		t.Fatal("nil vs nil (unlimited) must be equal")
	}
}

func TestTcShowMatches(t *testing.T) {
	// kernel output with 2 limited users (fq_codel under each class + catch-all)
	with2 := "qdisc noqueue 0: root refcnt 2\n" +
		"qdisc htb 1: root refcnt 2 r2q 10 default 1000 direct_packets_stat 0 direct_qlen 1000\n" +
		"qdisc fq_codel 8000: parent 1:1000 limit 10240p flows 1024 quantum 1514 target 5ms interval 100ms memory_limit 32Mb ecn\n" +
		"qdisc fq_codel 8001: parent 1:1001 limit 10240p flows 1024 quantum 1514 target 5ms interval 100ms memory_limit 32Mb ecn\n" +
		"qdisc fq_codel 8002: parent 1:1002 limit 10240p flows 1024 quantum 1514 target 5ms interval 100ms memory_limit 32Mb ecn\n" +
		"qdisc ingress ffff: root refcnt 2\n"
	if !tcShowMatches(with2, 2) {
		t.Fatal("tree with 2 fq_codel classes must match want=2")
	}
	if tcShowMatches(with2, 3) {
		t.Fatal("missing fq_codel child must NOT match")
	}
	// old tree built by the previous panel version (no fq_codel children)
	legacy := "qdisc htb 1: root refcnt 2 r2q 10 default 1000\nqdisc ingress ffff: root refcnt 2\n"
	if tcShowMatches(legacy, 1) {
		t.Fatal("tree without fq_codel children must NOT match (forces one upgrade rebuild)")
	}
	// unlimited: device must carry no shaping at all
	if !tcShowMatches("qdisc noqueue 0: root refcnt 2\n", 0) {
		t.Fatal("plain device must match want=0")
	}
	if tcShowMatches(legacy, 0) {
		t.Fatal("htb tree present must NOT match want=0 (limits must be removed)")
	}
	// device gone / tc missing -> probe output empty, want=0 could match empty
	// output; but a device with limits and no output must not match
	if tcShowMatches("", 1) {
		t.Fatal("empty probe must not satisfy want=1")
	}
}

func TestApplySpeedLimitsMock(t *testing.T) {
	r := NewRunner(t.TempDir(), true, true)
	res := r.ApplySpeedLimits("wg0", []TcLimit{{IPv4: "10.7.0.2", Mbps: 10, SeqNo: 1}})
	if !res.Clean() {
		t.Fatalf("mock mode must be a clean no-op, got %+v", res)
	}
}
