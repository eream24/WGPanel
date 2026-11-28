package wg

import (
        "os"
        "path/filepath"
        "strconv"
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

// TestTcHandles16Bit pins the tc handle/classid generation inside the
// 16-bit fields tc accepts (iproute2). The previous version produced
// 5-hex-digit handles ("88001:") that tc rejects, so NO per-user rule
// was ever installed and speed limits never worked at all.
func TestTcHandles16Bit(t *testing.T) {
        if tcFqHandle(1) != "8001:" || tcClassID(1) != "1:1001" {
                t.Fatalf("seq=1 -> handle %q class %q, want 8001: / 1:1001", tcFqHandle(1), tcClassID(1))
        }
        if tcFqHandle(15) != "800f:" || tcClassID(15) != "1:100f" {
                t.Fatalf("seq=15 -> handle %q class %q", tcFqHandle(15), tcClassID(15))
        }
        for seq := 1; seq <= 0x7000; seq++ { // the maxTcRules bound of package apply
                h := tcFqHandle(seq)
                maj, err := strconv.ParseUint(strings.TrimSuffix(h, ":"), 16, 64)
                if err != nil || maj > 0xFFFF {
                        t.Fatalf("handle %q (seq %d) outside 16 bits", h, seq)
                }
                c := tcClassID(seq)
                minor, err := strconv.ParseUint(strings.TrimPrefix(c, "1:"), 16, 64)
                if err != nil || minor > 0xFFFF {
                        t.Fatalf("classid %q (seq %d) outside 16 bits", c, seq)
                }
        }
        // the catch-all fq_codel handle 8000: must never collide with a per-user handle
        for seq := 1; seq <= 0x7000; seq++ {
                if tcFqHandle(seq) == "8000:" {
                        t.Fatalf("seq %d collides with the catch-all handle 8000:", seq)
                }
        }
}

// TestParseDumpCorruptedCounters: a dump line with unparseable or negative
// rx/tx must be flagged unusable instead of silently counting as zero
// (which made the NEXT good sample book the whole counter again).
func TestParseDumpCorruptedCounters(t *testing.T) {
        in := "priv\tpub\t51820\tnone\n" +
                "pubGood\t(none)\t(none)\t10.7.0.3/32\t0\t123\t456\t25\n" +
                "pubGarbage\t(none)\t(none)\t10.7.0.2/32\t0\tabc\t500\t0\n" +
                "pubNegative\t(none)\t(none)\t10.7.0.4/32\t0\t-5\t10\t0\n"
        _, peers, err := ParseDump(in)
        if err != nil {
                t.Fatalf("parse: %v", err)
        }
        want := map[string]bool{"pubGood": true, "pubGarbage": false, "pubNegative": false}
        for _, p := range peers {
                if p.CountersOK != want[p.PublicKey] {
                        t.Fatalf("peer %s: CountersOK=%v, want %v", p.PublicKey, p.CountersOK, want[p.PublicKey])
                }
        }
}

// fakeTc installs a `tc` stub that logs every invocation and (optionally)
// answers `qdisc show` / `class show` with fixed kernel snapshots. It lets
// the tests verify the EXACT commands the panel issues.
func fakeTc(t *testing.T, showOut string) (logPath string) {
        t.Helper()
        bin := t.TempDir()
        log := filepath.Join(t.TempDir(), "tc.log")
        show := filepath.Join(t.TempDir(), "show.out")
        class := filepath.Join(t.TempDir(), "class.out")
        if err := os.WriteFile(show, []byte(showOut), 0o600); err != nil {
                t.Fatal(err)
        }
        if err := os.WriteFile(class, []byte(panelClassShow), 0o600); err != nil {
                t.Fatal(err)
        }
        script := "#!/bin/sh\n" +
                "printf '%s\\n' \"$*\" >> \"$TC_LOG\"\n" +
                "if [ \"$1\" = \"qdisc\" ] && [ \"$2\" = \"show\" ]; then cat \"$TC_SHOW_OUT\"; fi\n" +
                "if [ \"$1\" = \"class\" ] && [ \"$2\" = \"show\" ]; then cat \"$TC_CLASS_OUT\"; fi\n" +
                "exit 0\n"
        if err := os.WriteFile(filepath.Join(bin, "tc"), []byte(script), 0o755); err != nil {
                t.Fatal(err)
        }
        t.Setenv("PATH", bin+string(os.PathListSeparator)+os.Getenv("PATH"))
        t.Setenv("TC_LOG", log)
        t.Setenv("TC_SHOW_OUT", show)
        t.Setenv("TC_CLASS_OUT", class)
        return log
}

func tcLogLines(t *testing.T, path string) []string {
        t.Helper()
        b, err := os.ReadFile(path)
        if err != nil {
                if os.IsNotExist(err) {
                        return nil
                }
                t.Fatal(err)
        }
        return strings.Split(strings.TrimSpace(string(b)), "\n")
}

func hasCmd(lines []string, prefix string) bool {
        for _, l := range lines {
                if strings.HasPrefix(l, prefix) {
                        return true
                }
        }
        return false
}

// TestHtbDefaultOursRegex pins the ownership regex across iproute2 output
// variants. Newer iproute2 prints the HTB default class with an 0x prefix
// (print_0xhex, "%#llx" in q_htb.c) — matching only the old "default 1000"
// spelling made the zero-limit cleanup keep the panel's own root HTB alive
// (field bug: last removed speed limit left users limited until restart).
func TestHtbDefaultOursRegex(t *testing.T) {
        yes := []string{
                "qdisc htb 1: root refcnt 2 r2q 10 default 1000 direct_packets_stat 0",
                "qdisc htb 1: root refcnt 2 r2q 10 default 0x1000 direct_packets_stat 0 direct_qlen 1000",
        }
        no := []string{
                "qdisc cake 1: root bandwidth 1Gbit",                // not htb at all
                "qdisc htb 1: root r2q 10 default 500",              // other default class
                "qdisc htb 1: root r2q 10 default 0x500",            // other default class, 0x form
                "qdisc htb 1: root r2q 10 default 10000",            // different minor
                "qdisc htb 1: root r2q 10 default 0x10000",          // different minor, 0x form
                "qdisc htb 1: root r2q 10 default 1000x",            // not a word boundary
        }
        for _, s := range yes {
                if !htbDefaultOurs.MatchString(s) {
                        t.Fatalf("must match: %q", s)
                }
        }
        for _, s := range no {
                if htbDefaultOurs.MatchString(s) {
                        t.Fatalf("must NOT match: %q", s)
                }
        }
}

// TestApplySpeedLimitsNewIproute2 is the field regression: iproute2 that
// prints "default 0x1000" made the zero-limit cleanup believe the panel's
// own root HTB was foreign, so removing the LAST speed limit deleted only
// the ingress police — upload became free while the root HTB kept shaping
// the user's download until the container was restarted.
func TestApplySpeedLimitsNewIproute2(t *testing.T) {
        device := "wg0"

        // ownTree0x: the SAME panel tree as ownTree, but printed by new iproute2
        ownTree0x := "qdisc noqueue 0: root refcnt 2\n" +
                "qdisc htb 1: root refcnt 2 r2q 10 default 0x1000 direct_packets_stat 0 direct_qlen 1000\n" +
                "qdisc fq_codel 8000: parent 1:1000 limit 10240p flows 1024 quantum 1514 target 5ms interval 100ms memory_limit 32Mb ecn\n" +
                "qdisc fq_codel 8001: parent 1:1001 limit 10240p flows 1024 quantum 1514 target 5ms interval 100ms memory_limit 32Mb ecn\n" +
                "qdisc ingress ffff: root refcnt 2\n"

        // (a) fresh panel start + leftover tree printed as "default 0x1000" +
        // zero limits: the tree MUST be recognized and removed.
        log := fakeTc(t, ownTree0x)
        r := NewRunner(t.TempDir(), false, false)
        if res := r.ApplySpeedLimits(device, nil); !res.Clean() {
                t.Fatalf("cleanup must be clean, got %+v", res)
        }
        lines := tcLogLines(t, log)
        if !hasCmd(lines, "qdisc del dev wg0 root") || !hasCmd(lines, "qdisc del dev wg0 ingress") {
                t.Fatalf("own tree (default 0x1000) must be removed (root+ingress), got %v", lines)
        }

        // (b) the field scenario: apply one limit, then remove it — root AND
        // ingress must go, even when the qdisc snapshot prints "default 0x1000".
        log = fakeTc(t, ownTree0x)
        r2 := NewRunner(t.TempDir(), false, false)
        if res := r2.ApplySpeedLimits(device, []TcLimit{{IPv4: "10.7.0.2", Mbps: 10, SeqNo: 1}}); !res.Clean() {
                t.Fatalf("initial apply must be clean, got %+v", res)
        }
        if res := r2.ApplySpeedLimits(device, nil); !res.Clean() {
                t.Fatalf("removing the last limit must be clean, got %+v", res)
        }
        lines = tcLogLines(t, log)
        rootDels, ingressDels := 0, 0
        for _, l := range lines {
                if strings.HasPrefix(l, "qdisc del dev wg0 root") {
                        rootDels++
                }
                if strings.HasPrefix(l, "qdisc del dev wg0 ingress") {
                        ingressDels++
                }
        }
        if rootDels != 2 || ingressDels != 2 { // one per full rebuild + one for the removal
                t.Fatalf("removing the last limit must delete root AND ingress (got root=%d ingress=%d): %v", rootDels, ingressDels, lines)
        }

        // (c) an admin HTB that coincidentally uses default 0x1000 but shapes a
        // DIFFERENT catch-all rate must NOT be touched (fingerprint mismatch).
        log = fakeTc(t, "qdisc htb 1: root refcnt 2 r2q 10 default 0x1000 direct_packets_stat 0\n")
        // point the class-show snapshot at the foreign rate
        bin := t.TempDir()
        class := filepath.Join(t.TempDir(), "class.out")
        if err := os.WriteFile(class, []byte(foreignClassShow), 0o600); err != nil {
                t.Fatal(err)
        }
        script := "#!/bin/sh\n" +
                "printf '%s\\n' \"$*\" >> \"$TC_LOG\"\n" +
                "if [ \"$1\" = \"qdisc\" ] && [ \"$2\" = \"show\" ]; then cat \"$TC_SHOW_OUT\"; fi\n" +
                "if [ \"$1\" = \"class\" ] && [ \"$2\" = \"show\" ]; then cat \"$TC_CLASS_OUT\"; fi\n" +
                "exit 0\n"
        if err := os.WriteFile(filepath.Join(bin, "tc"), []byte(script), 0o755); err != nil {
                t.Fatal(err)
        }
        t.Setenv("PATH", bin+string(os.PathListSeparator)+os.Getenv("PATH"))
        t.Setenv("TC_CLASS_OUT", class)
        r3 := NewRunner(t.TempDir(), false, false)
        if res := r3.ApplySpeedLimits(device, nil); !res.Clean() {
                t.Fatalf("zero limits must be clean, got %+v", res)
        }
        for _, l := range tcLogLines(t, log) {
                if strings.HasPrefix(l, "qdisc del") {
                        t.Fatalf("foreign HTB with default 0x1000 was deleted: %v", tcLogLines(t, log))
                }
        }
}

// foreignCake is an admin-owned root qdisc from a PostUp hook the panel
// must never touch.
const foreignCake = "qdisc cake 1: root refcnt 2 bandwidth 1Gbit diffserv3\n"

// ownTree is the shaping tree the panel builds for one limited user.
const ownTree = "qdisc noqueue 0: root refcnt 2\n" +
        "qdisc htb 1: root refcnt 2 r2q 10 default 1000 direct_packets_stat 0 direct_qlen 1000\n" +
        "qdisc fq_codel 8000: parent 1:1000 limit 10240p flows 1024 quantum 1514 target 5ms interval 100ms memory_limit 32Mb ecn\n" +
        "qdisc fq_codel 8001: parent 1:1001 limit 10240p flows 1024 quantum 1514 target 5ms interval 100ms memory_limit 32Mb ecn\n" +
        "qdisc ingress ffff: root refcnt 2\n"

// foreignHTB is an admin-owned HTB with a DIFFERENT default class.
const foreignHTB = "qdisc htb 1: root refcnt 2 r2q 10 default 500 direct_packets_stat 0\n"

// panelClassShow is what `tc class show dev wg0` prints for the panel's own
// tree (catch-all 1:1000 at 10Gbit + one per-user class) — the fingerprint
// tcRootIsOurs confirms ownership with.
const panelClassShow = "class htb 1:1000 root prio 0 rate 10Gbit ceil 10Gbit burst 0b cburst 0b level 0\n" +
        "class htb 1:1001 root prio 0 rate 10Mbit ceil 10Mbit burst 0b cburst 0b level 0\n"

// foreignClassShow is an admin-owned HTB catch-all at a DIFFERENT rate.
const foreignClassShow = "class htb 1:1000 root prio 0 rate 1Gbit ceil 1Gbit burst 0b cburst 0b level 0\n"

// TestApplySpeedLimitsFakeTc drives the real tc path with a stub binary and
// pins the three failure modes reported in the field:
//  1. per-user handles stay inside 16 bits (bug: "88001:" broke EVERY rule)
//  2. zero limits must not delete qdiscs the panel did not create
//  3. zero limits must still remove the panel's own leftovers
func TestApplySpeedLimitsFakeTc(t *testing.T) {
        device := "wg0"

        // (1) one limited user: every command must be sane, handle 16-bit
        log := fakeTc(t, foreignCake)
        r := NewRunner(t.TempDir(), false, false)
        res := r.ApplySpeedLimits(device, []TcLimit{{IPv4: "10.7.0.2", IPv6: "", Mbps: 10, SeqNo: 1}})
        if !res.Clean() {
                t.Fatalf("fake tc accepts all commands, got %+v", res)
        }
        lines := tcLogLines(t, log)
        if !hasCmd(lines, "qdisc del dev wg0 root") || !hasCmd(lines, "qdisc del dev wg0 ingress") {
                t.Fatalf("limits wanted: old tree must be cleared first, got %v", lines)
        }
        if !hasCmd(lines, "qdisc replace dev wg0 root handle 1: htb default 1000") {
                t.Fatalf("root htb missing: %v", lines)
        }
        joined := strings.Join(lines, "\n")
        if strings.Contains(joined, "88001:") {
                t.Fatal("the broken 20-bit handle 88001: is back")
        }
        if !hasCmd(lines, "class add dev wg0 parent 1: classid 1:1001 htb rate 10mbit ceil 10mbit") {
                t.Fatalf("per-user class missing: %v", lines)
        }
        if !hasCmd(lines, "qdisc add dev wg0 parent 1:1001 handle 8001: fq_codel") {
                t.Fatalf("per-user fq_codel missing: %v", lines)
        }
        if !hasCmd(lines, "filter add dev wg0 parent 1: protocol ip prio 1 u32 match ip dst 10.7.0.2/32 flowid 1:1001") {
                t.Fatalf("dst filter missing: %v", lines)
        }
        if !hasCmd(lines, "filter add dev wg0 parent ffff: protocol ip prio 1 u32 match ip src 10.7.0.2/32 police rate 10mbit burst 256k drop flowid :1") {
                t.Fatalf("ingress police missing: %v", lines)
        }

        // (2) foreign qdiscs + zero limits: the panel must NOT touch them
        log = fakeTc(t, foreignCake)
        r2 := NewRunner(t.TempDir(), false, false) // fresh runner: nothing ever applied
        if res := r2.ApplySpeedLimits(device, nil); !res.Clean() {
                t.Fatalf("zero limits must be clean, got %+v", res)
        }
        for _, l := range tcLogLines(t, log) {
                if strings.Contains(l, "del") {
                        t.Fatalf("admin's own qdisc was deleted: %v", tcLogLines(t, log))
                }
        }

        // same with an admin-owned HTB (different default class)
        log = fakeTc(t, foreignHTB)
        r3 := NewRunner(t.TempDir(), false, false)
        if res := r3.ApplySpeedLimits(device, nil); !res.Clean() {
                t.Fatalf("zero limits must be clean, got %+v", res)
        }
        for _, l := range tcLogLines(t, log) {
                if strings.Contains(l, "del") {
                        t.Fatalf("admin's own HTB was deleted: %v", tcLogLines(t, log))
                }
        }

        // (3) the panel's OWN leftover tree + zero limits: must be removed
        log = fakeTc(t, ownTree)
        r4 := NewRunner(t.TempDir(), false, false)
        if res := r4.ApplySpeedLimits(device, nil); !res.Clean() {
                t.Fatalf("cleanup of the own tree must be clean, got %+v", res)
        }
        lines = tcLogLines(t, log)
        if !hasCmd(lines, "qdisc del dev wg0 root") || !hasCmd(lines, "qdisc del dev wg0 ingress") {
                t.Fatalf("own leftover tree must be removed (root+ingress), got %v", lines)
        }
        // the equal-path probe and the cleanup itself each read the tree once,
        // then exactly two dels — nothing else may be issued
        if len(lines) != 4 || len(tcLogLines(t, log)) != 4 {
                t.Fatalf("cleanup must issue exactly 2 shows + 2 dels, got %v", lines)
        }

        // (4) idempotence: same desired limits + intact tree = no rebuild
        log = fakeTc(t, ownTree)
        r5 := NewRunner(t.TempDir(), false, false)
        if res := r5.ApplySpeedLimits(device, []TcLimit{{IPv4: "10.7.0.2", Mbps: 10, SeqNo: 1}}); !res.Clean() {
                t.Fatalf("initial apply must be clean, got %+v", res)
        }
        lines = tcLogLines(t, log)
        dels := 0
        for _, l := range lines {
                // HasPrefix, because "fq_codel" also contains the substring "del"
                if strings.HasPrefix(l, "qdisc del") {
                        dels++
                }
        }
        if dels != 2 {
                t.Fatalf("initial apply must tear down with exactly 2 dels, saw %d in %v", dels, lines)
        }
        // second call with the SAME limits: the read-only probe matches -> no dels
        if res := r5.ApplySpeedLimits(device, []TcLimit{{IPv4: "10.7.0.2", Mbps: 10, SeqNo: 1}}); !res.Clean() {
                t.Fatalf("idempotent re-apply must be clean, got %+v", res)
        }
        lines2 := tcLogLines(t, log)
        // the re-apply must be a pure read-only probe: exactly ONE extra command,
        // a "show" — no del/replace/class/filter (that was the old teardown churn)
        if len(lines2) != len(lines)+1 || !strings.HasPrefix(lines2[len(lines2)-1], "qdisc show") {
                t.Fatalf("idempotent re-apply must add exactly one read-only show, before=%v after=%v", lines, lines2)
        }
}
