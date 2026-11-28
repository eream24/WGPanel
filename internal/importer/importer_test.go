package importer

import (
	"database/sql"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"wgpanel/internal/store"
	"wgpanel/internal/wg"

	_ "modernc.org/sqlite"
)

func openSQLite(path string) (*sql.DB, error) {
	return sql.Open("sqlite", "file:"+path)
}

func writeFile(path, content string) error {
	return os.WriteFile(path, []byte(content), 0o600)
}

// wgEasySchema is the verbatim schema of wg-easy v15 (as dumped by
// `sqlite3 wg-easy.db .schema`) — kept exactly so the importer is tested
// against the real production layout.
const wgEasySchema = `
CREATE TABLE "__drizzle_migrations" (
        id SERIAL PRIMARY KEY,
        hash text NOT NULL,
        created_at numeric
);
CREATE TABLE users_table (
        id integer PRIMARY KEY AUTOINCREMENT NOT NULL,
        username text NOT NULL,
        password text NOT NULL,
        email text,
        name text NOT NULL,
        role integer NOT NULL,
        totp_key text,
        totp_verified integer NOT NULL,
        enabled integer NOT NULL,
        created_at text DEFAULT (CURRENT_TIMESTAMP) NOT NULL,
        updated_at text DEFAULT (CURRENT_TIMESTAMP) NOT NULL
);
CREATE UNIQUE INDEX users_table_username_unique ON users_table (username);
CREATE TABLE interfaces_table (
        name text PRIMARY KEY NOT NULL,
        device text NOT NULL,
        port integer NOT NULL,
        private_key text NOT NULL,
        public_key text NOT NULL,
        ipv4_cidr text NOT NULL,
        ipv6_cidr text NOT NULL,
        mtu integer NOT NULL,
        j_c integer DEFAULT 7,
        j_min integer DEFAULT 10,
        j_max integer DEFAULT 1000,
        s1 integer DEFAULT 128,
        s2 integer DEFAULT 56,
        s3 integer,
        s4 integer,
        h1 text,
        h2 text,
        h3 text,
        h4 text,
        i1 text,
        i2 text,
        i3 text,
        i4 text,
        i5 text,
        enabled integer NOT NULL,
        created_at text DEFAULT (CURRENT_TIMESTAMP) NOT NULL,
        updated_at text DEFAULT (CURRENT_TIMESTAMP) NOT NULL,
        firewall_enabled integer DEFAULT false NOT NULL
);
CREATE UNIQUE INDEX interfaces_table_port_unique ON interfaces_table (port);
CREATE TABLE clients_table (
        id integer PRIMARY KEY AUTOINCREMENT NOT NULL,
        user_id integer NOT NULL,
        interface_id text NOT NULL,
        name text NOT NULL,
        ipv4_address text NOT NULL,
        ipv6_address text NOT NULL,
        pre_up text DEFAULT '' NOT NULL,
        post_up text DEFAULT '' NOT NULL,
        pre_down text DEFAULT '' NOT NULL,
        post_down text DEFAULT '' NOT NULL,
        private_key text NOT NULL,
        public_key text NOT NULL,
        pre_shared_key text NOT NULL,
        expires_at text,
        allowed_ips text,
        server_allowed_ips text NOT NULL,
        persistent_keepalive integer NOT NULL,
        mtu integer NOT NULL,
        dns text,
        server_endpoint text,
        enabled integer NOT NULL,
        created_at text DEFAULT (CURRENT_TIMESTAMP) NOT NULL,
        updated_at text DEFAULT (CURRENT_TIMESTAMP) NOT NULL,
        j_c integer, j_min integer, j_max integer, i1 text, i2 text, i3 text, i4 text, i5 text, firewall_ips text,
        FOREIGN KEY (user_id) REFERENCES users_table(id) ON UPDATE cascade ON DELETE restrict,
        FOREIGN KEY (interface_id) REFERENCES interfaces_table(name) ON UPDATE cascade ON DELETE cascade
);
CREATE UNIQUE INDEX clients_table_ipv4_address_unique ON clients_table (ipv4_address);
CREATE TABLE general_table (
        id integer PRIMARY KEY DEFAULT 1 NOT NULL,
        setup_step integer NOT NULL,
        session_password text NOT NULL,
        session_timeout integer NOT NULL,
        metrics_prometheus integer NOT NULL,
        metrics_json integer NOT NULL,
        metrics_password text,
        created_at text DEFAULT (CURRENT_TIMESTAMP) NOT NULL,
        updated_at text DEFAULT (CURRENT_TIMESTAMP) NOT NULL
);
CREATE TABLE hooks_table (
        id text PRIMARY KEY NOT NULL,
        pre_up text NOT NULL,
        post_up text NOT NULL,
        pre_down text NOT NULL,
        post_down text NOT NULL,
        created_at text DEFAULT (CURRENT_TIMESTAMP) NOT NULL,
        updated_at text DEFAULT (CURRENT_TIMESTAMP) NOT NULL,
        FOREIGN KEY (id) REFERENCES interfaces_table(name) ON UPDATE cascade ON DELETE cascade
);
CREATE TABLE one_time_links_table (
        id integer PRIMARY KEY NOT NULL,
        one_time_link text NOT NULL,
        expires_at text NOT NULL,
        created_at text DEFAULT (CURRENT_TIMESTAMP) NOT NULL,
        updated_at text DEFAULT (CURRENT_TIMESTAMP) NOT NULL,
        FOREIGN KEY (id) REFERENCES clients_table(id) ON UPDATE cascade ON DELETE cascade
);
CREATE UNIQUE INDEX one_time_links_table_one_time_link_unique ON one_time_links_table (one_time_link);
CREATE TABLE user_configs_table (
        id text PRIMARY KEY NOT NULL,
        default_mtu integer NOT NULL,
        default_persistent_keepalive integer NOT NULL,
        default_dns text NOT NULL,
        default_allowed_ips text NOT NULL,
        host text NOT NULL,
        port integer NOT NULL,
        created_at text DEFAULT (CURRENT_TIMESTAMP) NOT NULL,
        updated_at text DEFAULT (CURRENT_TIMESTAMP) NOT NULL,
        default_j_c integer DEFAULT 7,
        default_j_min integer DEFAULT 10,
        default_j_max integer DEFAULT 1000,
        default_i1 text,
        default_i2 text,
        default_i3 text,
        default_i4 text,
        default_i5 text,
        FOREIGN KEY (id) REFERENCES interfaces_table(name) ON UPDATE cascade ON DELETE cascade
);
`

const sampleConf = `[Interface]
PrivateKey = MIGprivSERVERKEY0000000000000000000000000=
Address = 10.7.0.1/24
ListenPort = 7745
MTU = 1420
Jc = 7
Jmin = 10
Jmax = 1000
S1 = 128
S2 = 56
H1 = 769588
H2 = 518495
H3 = 769588
H4 = 518495
PostUp = /postup.sh

[Peer]
# alice-office (id=1)
PublicKey = MIGpubALICE00000000000000000000000000000000=
PresharedKey = MIGpskALICE000000000000000000000000000000=
AllowedIPs = 10.7.0.2/32

[Peer]
# bob-phone (id=2)
PublicKey = MIGpubBOB0000000000000000000000000000000000=
AllowedIPs = 10.7.0.3/32

[Peer]
# manual-peer-from-conf
PublicKey = MIGpubMANUAL0000000000000000000000000000000=
AllowedIPs = 10.7.0.9/32
`

func makeSourceDB(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	path := filepath.Join(dir, "wg-easy.db")
	db, err := openSQLite(path)
	if err != nil {
		t.Fatalf("open source: %v", err)
	}
	defer db.Close()
	if _, err := db.Exec(wgEasySchema); err != nil {
		t.Fatalf("schema: %v", err)
	}
	stmts := []string{
		`INSERT INTO interfaces_table (name, device, port, private_key, public_key, ipv4_cidr, ipv6_cidr, mtu, j_c, j_min, j_max, s1, s2, h1, h2, h3, h4, enabled)
                 VALUES ('wg0','eth0',7745,'MIGprivSERVERKEY0000000000000000000000000=','MIGpubSERVER000000000000000000000000000000=','10.7.0.0/24','',1420,7,10,1000,128,56,'769588','518495','769588','518495',1)`,
		// wg-easy keeps its iptables NAT template UNRESOLVED in hooks_table
		// ({{ipv4Cidr}}/{{device}} are substituted at runtime) — the importer
		// must drop it and take the resolved rules from wg0.conf instead.
		`INSERT INTO hooks_table (id, pre_up, post_up, pre_down, post_down) VALUES ('wg0','','/postup.sh
ip6tables -t nat -A POSTROUTING -s {{ipv4Cidr}} -o {{device}} -j MASQUERADE','','')`,
		`INSERT INTO user_configs_table (id, default_mtu, default_persistent_keepalive, default_dns, default_allowed_ips, host, port)
                 VALUES ('wg0',1420,25,'["1.1.1.1"]','["0.0.0.0/0"]','vpn.example.com',7745)`,
		`INSERT INTO clients_table (user_id, interface_id, name, ipv4_address, ipv6_address, private_key, public_key, pre_shared_key, expires_at, allowed_ips, server_allowed_ips, persistent_keepalive, mtu, dns, server_endpoint, enabled, created_at)
                 VALUES (1,'wg0','alice-office','10.7.0.2','','MIGprivALICE00000000000000000000000000000=','MIGpubALICE00000000000000000000000000000000=','MIGpskALICE000000000000000000000000000000=',NULL,'["0.0.0.0/0"]','[]',25,1420,'["9.9.9.9"]',NULL,1,'2025-06-01 10:00:00')`,
		`INSERT INTO clients_table (user_id, interface_id, name, ipv4_address, ipv6_address, private_key, public_key, pre_shared_key, expires_at, allowed_ips, server_allowed_ips, persistent_keepalive, mtu, dns, server_endpoint, enabled, created_at, j_c)
                 VALUES (1,'wg0','bob-phone','10.7.0.3','','MIGprivBOB0000000000000000000000000000000=','MIGpubBOB0000000000000000000000000000000000=','','2026-08-15T00:00:00.000Z',NULL,'[]',0,1420,NULL,NULL,1,'2025-06-02 11:00:00',9)`,
		`INSERT INTO clients_table (user_id, interface_id, name, ipv4_address, ipv6_address, private_key, public_key, pre_shared_key, expires_at, allowed_ips, server_allowed_ips, persistent_keepalive, mtu, dns, server_endpoint, enabled, created_at)
                 VALUES (1,'wg0','carol-old','10.7.0.4','','MIGprivCAROL00000000000000000000000000000=','MIGpubCAROL0000000000000000000000000000000=','',NULL,NULL,'["192.168.50.0/24"]',0,1420,NULL,NULL,0,'2025-06-03 12:00:00')`,
	}
	for _, q := range stmts {
		if _, err := db.Exec(q); err != nil {
			t.Fatalf("seed: %v (%s)", err, q)
		}
	}
	return path
}

func TestImportFromWgEasy(t *testing.T) {
	srcDB := makeSourceDB(t)
	confPath := filepath.Join(t.TempDir(), "wg0.conf")
	if err := writeFile(confPath, sampleConf); err != nil {
		t.Fatal(err)
	}

	panelPath := filepath.Join(t.TempDir(), "panel.db")
	st, err := store.Open(panelPath)
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()

	sum, err := Run(Options{Store: st, WgEasyDB: srcDB, WgConf: confPath})
	if err != nil {
		t.Fatalf("import: %v", err)
	}
	if sum.Interfaces != 1 {
		t.Fatalf("interfaces = %d, want 1", sum.Interfaces)
	}
	if sum.Peers != 4 || sum.PeersEnabled != 2 || sum.PeersDisabled != 1 || sum.ConfOnlyPeers != 1 {
		t.Fatalf("summary wrong: %+v", sum)
	}

	ifcs, _ := st.ListInterfaces()
	ifc := ifcs[0]
	// wg-easy stores device='eth0' (egress NIC for iptables); the kernel
	// device must be the interface NAME ('wg0'), never the egress NIC.
	if ifc.Device != "wg0" || ifc.ListenPort != 7745 || ifc.IsAWG != 1 {
		t.Fatalf("interface wrong: %+v", ifc)
	}
	// both the device warning and the dropped {{...}} template must be reported
	joined := strings.Join(sum.Warnings, "\n")
	if !strings.Contains(joined, "egress NIC") {
		t.Fatalf("missing device warning, warnings = %v", sum.Warnings)
	}
	if !strings.Contains(joined, "unresolved template") {
		t.Fatalf("missing template warning, warnings = %v", sum.Warnings)
	}
	if ifc.Address != "10.7.0.1/24" {
		t.Fatalf("address = %q", ifc.Address)
	}
	if ifc.Jc != 7 || ifc.S1 != 128 || ifc.H1 != "769588" {
		t.Fatalf("awg params lost: %+v", ifc)
	}
	if ifc.PostUp != "/postup.sh" {
		t.Fatalf("post_up = %q (dedupe must not duplicate)", ifc.PostUp)
	}
	if ifc.MTU != 1420 {
		t.Fatalf("mtu = %d", ifc.MTU)
	}

	peers, _ := st.ListPeers(ifc.ID)
	byName := map[string]store.Peer{}
	for _, p := range peers {
		byName[p.Name] = p
	}

	alice := byName["alice-office"]
	if alice.AllowedIPs != "10.7.0.2/32" || alice.PresharedKey != "MIGpskALICE000000000000000000000000000000=" ||
		alice.PrivateKey != "MIGprivALICE00000000000000000000000000000=" ||
		alice.ClientAllowedIPs != "0.0.0.0/0" || alice.Keepalive != 25 || alice.Dns != "9.9.9.9" {
		t.Fatalf("alice wrong: %+v", alice)
	}
	if alice.CreatedAt != "2025-06-01T10:00:00.000Z" {
		t.Fatalf("alice created_at = %q", alice.CreatedAt)
	}

	bob := byName["bob-phone"]
	if bob.ExpiresAt != "2026-08-15T00:00:00Z" {
		t.Fatalf("bob expiry normalize failed: %q", bob.ExpiresAt)
	}
	if bob.ClientAllowedIPs != "" {
		t.Fatalf("bob has no explicit client AllowedIPs (must use the default), got %q", bob.ClientAllowedIPs)
	}
	if bob.Jc != 9 {
		t.Fatalf("bob per-client Jc lost: %d", bob.Jc)
	}

	carol := byName["carol-old"]
	if carol.Enabled != 0 {
		t.Fatal("carol must stay disabled")
	}
	if carol.AllowedIPs != "10.7.0.4/32, 192.168.50.0/24" {
		t.Fatalf("carol derived allowed ips = %q", carol.AllowedIPs)
	}

	manual, ok := byName["manual-peer-from-conf"]
	if !ok || manual.AllowedIPs != "10.7.0.9/32" {
		t.Fatalf("conf-only peer missing: %+v", manual)
	}

	// settings
	host, _ := st.GetSetting(store.KeyEndpointHost, "")
	if host != "vpn.example.com" {
		t.Fatalf("endpoint host = %q", host)
	}
	dns, _ := st.GetSetting(store.KeyClientDNS, "")
	if dns != "1.1.1.1" {
		t.Fatalf("client dns = %q", dns)
	}

	// second import must be refused without --force
	if _, err := Run(Options{Store: st, WgEasyDB: srcDB, WgConf: confPath}); err == nil {
		t.Fatal("second import into non-empty DB must fail")
	}
}

func TestParseConfSample(t *testing.T) {
	parsed, err := wg.ParseConf(sampleConf)
	if err != nil {
		t.Fatal(err)
	}
	if parsed.Interface.First("ListenPort") != "7745" {
		t.Fatal("listen port lost")
	}
	if len(parsed.Peers) != 3 {
		t.Fatalf("peers = %d, want 3", len(parsed.Peers))
	}
	if parsed.Peers[0].Comment != "alice-office (id=1)" {
		t.Fatalf("peer comment = %q", parsed.Peers[0].Comment)
	}
}

func TestListToCSV(t *testing.T) {
	cases := map[string]string{
		``:                     ``,
		`null`:                 ``,
		`[]`:                   ``,
		`["1.1.1.1"]`:          `1.1.1.1`,
		`["0.0.0.0/0","::/0"]`: `0.0.0.0/0, ::/0`,
		`9.9.9.9`:              `9.9.9.9`,
		` 1.1.1.1, 8.8.8.8 `:   `1.1.1.1, 8.8.8.8`,
		`[broken`:              `[broken`,
	}
	for in, want := range cases {
		if got := listToCSV(in); got != want {
			t.Errorf("listToCSV(%q) = %q, want %q", in, got, want)
		}
	}
}
