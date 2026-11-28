// Package importer migrates existing users from a wg-easy v15 database
// (clients_table / interfaces_table / hooks_table / user_configs_table) and
// the live wg0.conf into the panel database.
//
// Keys, IPs, PSKs and AmneziaWG parameters are copied verbatim, so clients
// keep working without any reconfiguration on their side.
package importer

import (
	"database/sql"
	"encoding/json"
	"fmt"
	"net"
	"os"
	"strings"
	"time"

	"wgpanel/internal/store"
	"wgpanel/internal/wg"
)

// Logger is the minimal logger interface.
type Logger interface {
	Printf(format string, args ...any)
}

// Options configures one import run.
type Options struct {
	Store    *store.Store
	WgEasyDB string // path to wg-easy.db
	WgConf   string // path to wg0.conf (may be empty)
	Force    bool   // wipe existing panel rows first
	Log      Logger
}

// Summary reports what was imported.
type Summary struct {
	Interfaces    int
	Peers         int
	PeersEnabled  int
	PeersDisabled int
	ConfOnlyPeers int
	Warnings      []string
}

// Run performs the import.
func Run(opts Options) (*Summary, error) {
	if opts.Log == nil {
		opts.Log = nopLogger{}
	}
	// refuse to import into a non-empty panel DB
	ifcCount, _ := opts.Store.CountInterfaces()
	peerCount := int64(0)
	_ = opts.Store.DB.QueryRow(`SELECT COUNT(*) FROM peers`).Scan(&peerCount)
	if (ifcCount > 0 || peerCount > 0) && !opts.Force {
		return nil, fmt.Errorf("panel database is not empty (interfaces=%d peers=%d); use --force to wipe and re-import", ifcCount, peerCount)
	}
	if opts.Force {
		_, _ = opts.Store.DB.Exec(`DELETE FROM peers`)
		_, _ = opts.Store.DB.Exec(`DELETE FROM interfaces`)
		_, _ = opts.Store.DB.Exec(`DELETE FROM traffic_daily`)
	}

	src, err := sql.Open("sqlite", fmt.Sprintf("file:%s?mode=ro&_pragma=busy_timeout(10000)", opts.WgEasyDB))
	if err != nil {
		return nil, err
	}
	defer src.Close()

	sum := &Summary{}

	// ---- source interfaces ----
	type srcIface struct {
		name, device   string
		port           int
		priv, pub      string
		v4cidr, v6cidr string
		mtu            int
		awg            wg.AWGParams
		awgSet         bool
		enabled        int
	}
	ifaces := map[string]*srcIface{}

	rows, err := src.Query(`SELECT name, device, port, private_key, public_key, ipv4_cidr, ipv6_cidr, mtu,
                j_c, j_min, j_max, s1, s2, s3, s4, h1, h2, h3, h4, i1, i2, i3, i4, i5, enabled
                FROM interfaces_table`)
	if err != nil {
		return nil, fmt.Errorf("read interfaces_table: %w", err)
	}
	for rows.Next() {
		var it srcIface
		var jC, jMin, jMax, s1, s2, s3, s4 sql.NullInt64
		var h1, h2, h3, h4, i1, i2, i3, i4, i5 sql.NullString
		if err := rows.Scan(&it.name, &it.device, &it.port, &it.priv, &it.pub, &it.v4cidr, &it.v6cidr, &it.mtu,
			&jC, &jMin, &jMax, &s1, &s2, &s3, &s4, &h1, &h2, &h3, &h4, &i1, &i2, &i3, &i4, &i5, &it.enabled); err != nil {
			rows.Close()
			return nil, fmt.Errorf("scan interfaces_table: %w", err)
		}
		it.awg = wg.AWGParams{
			Jc: nullI(jC), Jmin: nullI(jMin), Jmax: nullI(jMax),
			S1: nullI(s1), S2: nullI(s2), S3: nullI(s3), S4: nullI(s4),
			H1: nullS(h1), H2: nullS(h2), H3: nullS(h3), H4: nullS(h4),
			I1: nullS(i1), I2: nullS(i2), I3: nullS(i3), I4: nullS(i4), I5: nullS(i5),
		}
		it.awgSet = it.awg.HasAny()
		ifaces[it.name] = &it
	}
	rows.Close()
	if len(ifaces) == 0 {
		return nil, fmt.Errorf("no interfaces found in %s", opts.WgEasyDB)
	}

	// ---- hooks ----
	hooks := map[string][4]string{}
	if hrows, err := src.Query(`SELECT id, pre_up, post_up, pre_down, post_down FROM hooks_table`); err == nil {
		for hrows.Next() {
			var id string
			var h [4]string
			if err := hrows.Scan(&id, &h[0], &h[1], &h[2], &h[3]); err == nil {
				hooks[id] = h
			}
		}
		hrows.Close()
	}

	// ---- user config defaults (client config generation) ----
	type userCfg struct {
		host       string
		port       int
		dns        string
		allowedIPs string
		keepalive  int
		mtu        int
	}
	ucfgs := map[string]userCfg{}
	if urows, err := src.Query(`SELECT id, host, port, COALESCE(default_dns,''),
                COALESCE(default_allowed_ips,''), default_persistent_keepalive, default_mtu FROM user_configs_table`); err == nil {
		for urows.Next() {
			var id string
			var u userCfg
			if err := urows.Scan(&id, &u.host, &u.port, &u.dns, &u.allowedIPs, &u.keepalive, &u.mtu); err == nil {
				u.dns = listToCSV(u.dns)
				u.allowedIPs = listToCSV(u.allowedIPs)
				ucfgs[id] = u
			}
		}
		urows.Close()
	}

	// ---- existing wg0.conf(s): authoritative for Address / hooks / peer AllowedIPs ----
	var parsed *wg.ParsedConf
	if opts.WgConf != "" {
		data, err := os.ReadFile(opts.WgConf)
		if err != nil {
			sum.Warnings = append(sum.Warnings, fmt.Sprintf("cannot read %s: %v", opts.WgConf, err))
		} else {
			parsed, err = wg.ParseConf(string(data))
			if err != nil {
				sum.Warnings = append(sum.Warnings, fmt.Sprintf("cannot parse %s: %v", opts.WgConf, err))
				parsed = nil
			}
		}
	}
	confPeersByPub := map[string]wg.ConfSection{}
	if parsed != nil && parsed.Interface != nil {
		for _, ps := range parsed.Peers {
			confPeersByPub[ps.First("PublicKey")] = ps
		}
	}

	// ---- insert panel interfaces ----
	hasV6 := map[string]bool{}
	for name, it := range ifaces {
		address, addressV6 := "", ""
		hooksIface := hooks[name]

		// wg-easy v15 semantics (verified against its source):
		//   interfaces_table.name   = WireGuard interface / kernel device
		//                             (wg-quick is run on `name`)
		//   interfaces_table.device = EGRESS network device used inside its
		//                             iptables NAT template (`-o {{device}} -j
		//                             MASQUERADE`) — in a container this is
		//                             eth0, never a WireGuard device.
		// Syncing a WG config onto the egress NIC fails with
		// "Protocol not supported", so the kernel device must be `name`.
		kernelDevice := name
		if it.device != "" && it.device != name {
			sum.Warnings = append(sum.Warnings, fmt.Sprintf(
				"interface %q: wg-easy 'device' column (%s) is the egress NIC for iptables, not the WireGuard device; kernel device set to %q",
				name, it.device, kernelDevice))
		}

		if parsed != nil && parsed.Interface != nil {
			for _, a := range parsed.Interface.All("Address") {
				for _, part := range strings.Split(a, ",") {
					part = strings.TrimSpace(part)
					if part == "" {
						continue
					}
					if ip, _, err := net.ParseCIDR(part); err == nil && ip.To4() != nil && address == "" {
						address = part
					} else if ip, _, err := net.ParseCIDR(part); err == nil && ip.To4() == nil && addressV6 == "" {
						addressV6 = part
					}
				}
			}
		}
		if address == "" && it.v4cidr != "" {
			address = firstHost(it.v4cidr)
		}
		// wg0.conf is authoritative: only fall back to the DB's IPv6 pool when the
		// conf has no Address line at all (wg-easy omits IPv6 when it is disabled).
		confHasAddress := parsed != nil && parsed.Interface != nil && len(parsed.Interface.All("Address")) > 0
		if addressV6 == "" && it.v6cidr != "" && !confHasAddress {
			addressV6 = firstHost(it.v6cidr)
		}
		hasV6[name] = addressV6 != ""

		isAWG := 0
		if it.awgSet {
			isAWG = 1
		}
		if parsed != nil && parsed.Interface != nil {
			// AWG params present in the conf file also imply an AWG interface
			if parsed.Interface.First("Jc") != "" || parsed.Interface.First("S1") != "" || parsed.Interface.First("H1") != "" {
				isAWG = 1
			}
		}

		preUp := mergeHookLines(sanitizeHooks(hooksIface[0], sum), parsedInterfaceHook(parsed, "PreUp"))
		postUp := mergeHookLines(sanitizeHooks(hooksIface[1], sum), parsedInterfaceHook(parsed, "PostUp"))
		preDown := mergeHookLines(sanitizeHooks(hooksIface[2], sum), parsedInterfaceHook(parsed, "PreDown"))
		postDown := mergeHookLines(sanitizeHooks(hooksIface[3], sum), parsedInterfaceHook(parsed, "PostDown"))

		pi := &store.Interface{
			Name:       name,
			Device:     kernelDevice,
			ListenPort: it.port,
			PrivateKey: it.priv,
			PublicKey:  it.pub,
			Address:    address,
			AddressV6:  addressV6,
			IPv4CIDR:   it.v4cidr,
			MTU:        it.mtu,
			IsAWG:      isAWG,
			PreUp:      preUp, PostUp: postUp, PreDown: preDown, PostDown: postDown,
			Enabled: it.enabled,
		}
		setAWGFields(pi, it.awg)
		id, err := opts.Store.CreateInterface(pi)
		if err != nil {
			return nil, fmt.Errorf("insert interface %s: %w", name, err)
		}
		_ = id
		sum.Interfaces++

		// default settings for client config generation
		if u, ok := ucfgs[name]; ok && u.host != "" {
			_ = opts.Store.SetSetting(store.KeyEndpointHost, u.host)
		}
		if u, ok := ucfgs[name]; ok && u.dns != "" {
			_ = opts.Store.SetSetting(store.KeyClientDNS, u.dns)
		}
		if u, ok := ucfgs[name]; ok && u.allowedIPs != "" {
			_ = opts.Store.SetSetting(store.KeyClientAllowedIPs, u.allowedIPs)
		}
		if u, ok := ucfgs[name]; ok && u.keepalive > 0 {
			_ = opts.Store.SetIntSetting(store.KeyClientKeepalive, int64(u.keepalive))
		}
		if u, ok := ucfgs[name]; ok && u.mtu > 0 {
			_ = opts.Store.SetIntSetting(store.KeyClientMTU, int64(u.mtu))
		}
	}

	// map device -> panel interface id
	panelIfaces, err := opts.Store.ListInterfaces()
	if err != nil {
		return nil, err
	}
	byDevice := map[string]int64{}
	byName := map[string]int64{}
	for _, pi := range panelIfaces {
		byDevice[pi.Device] = pi.ID
		byName[pi.Name] = pi.ID
	}

	// ---- clients -> peers ----
	crows, err := src.Query(`SELECT interface_id, name, ipv4_address, ipv6_address,
                private_key, public_key, COALESCE(pre_shared_key,''),
                COALESCE(allowed_ips,''), COALESCE(server_allowed_ips,''),
                persistent_keepalive, mtu, COALESCE(dns,''), COALESCE(server_endpoint,''),
                enabled, COALESCE(expires_at,''), COALESCE(created_at,''),
                j_c, j_min, j_max, i1, i2, i3, i4, i5
                FROM clients_table`)
	if err != nil {
		return nil, fmt.Errorf("read clients_table: %w", err)
	}
	defer crows.Close()

	for crows.Next() {
		var ifaceName, name, v4, v6, priv, pub, psk string
		var allowedRaw, serverAllowedRaw, dns, endpoint, expires, created string
		var keepalive, mtu, enabled int
		var jC, jMin, jMax sql.NullInt64
		var i1, i2, i3, i4, i5 sql.NullString

		if err := crows.Scan(&ifaceName, &name, &v4, &v6, &priv, &pub, &psk,
			&allowedRaw, &serverAllowedRaw, &keepalive, &mtu, &dns, &endpoint,
			&enabled, &expires, &created, &jC, &jMin, &jMax, &i1, &i2, &i3, &i4, &i5); err != nil {
			sum.Warnings = append(sum.Warnings, fmt.Sprintf("client row skipped (scan): %v", err))
			continue
		}
		ifaceID, ok := byName[ifaceName]
		if !ok {
			sum.Warnings = append(sum.Warnings, fmt.Sprintf("client %q: interface %q not found, skipped", name, ifaceName))
			continue
		}

		psk = normalizeSecret(psk)
		conf := confPeersByPub[pub]
		// wg-easy v15 stores these as JSON arrays:
		//   allowed_ips        = CLIENT-side AllowedIPs (NULL = use the default)
		//   server_allowed_ips = EXTRA networks the SERVER routes to this peer
		//   dns                = client DNS
		dns = listToCSV(dns)
		clientAllowed := listToCSV(allowedRaw)
		kernelAllowed := conf.First("AllowedIPs")
		if kernelAllowed == "" {
			// not in wg0.conf (disabled peer): rebuild what wg-easy would have written
			var parts []string
			if v4 != "" {
				parts = append(parts, stripCIDR(v4)+"/32")
			}
			if v6 != "" && hasV6[ifaceName] {
				parts = append(parts, stripCIDR(v6)+"/128")
			}
			if extra := listToCSV(serverAllowedRaw); extra != "" {
				parts = append(parts, extra)
			}
			kernelAllowed = strings.Join(parts, ", ")
		}
		if kernelAllowed == "" {
			sum.Warnings = append(sum.Warnings, fmt.Sprintf("client %q has no allowed IPs, skipped", name))
			continue
		}
		if psk == "" {
			if v := conf.First("PresharedKey"); v != "" && v != "(none)" {
				psk = v
			}
		}
		keep := keepalive
		if keep == 0 {
			keep = atoiSafe(conf.First("PersistentKeepalive"))
		}

		p := &store.Peer{
			InterfaceID:      ifaceID,
			Name:             name,
			PublicKey:        pub,
			PrivateKey:       priv,
			PresharedKey:     psk,
			AllowedIPs:       kernelAllowed,
			ClientAllowedIPs: clientAllowed,
			IPv4Address:      stripCIDR(v4),
			IPv6Address:      stripCIDR(v6),
			Endpoint:         endpoint,
			Dns:              dns,
			Keepalive:        keep,
			MTU:              mtu,
			Jc:               nullI(jC), Jmin: nullI(jMin), Jmax: nullI(jMax),
			I1: nullS(i1), I2: nullS(i2), I3: nullS(i3), I4: nullS(i4), I5: nullS(i5),
			Enabled:   enabled,
			ExpiresAt: normalizeExpiry(expires),
			LastRxRaw: -1,
			LastTxRaw: -1,
			CreatedAt: normalizeCreated(created),
		}
		if _, err := opts.Store.CreatePeer(p); err != nil {
			sum.Warnings = append(sum.Warnings, fmt.Sprintf("client %q: insert failed: %v", name, err))
			continue
		}
		sum.Peers++
		if enabled == 1 {
			sum.PeersEnabled++
		} else {
			sum.PeersDisabled++
		}
	}
	crows.Close()

	// ---- peers that exist in wg0.conf but not in the DB ----
	seen := map[string]bool{}
	if rows, err := opts.Store.DB.Query(`SELECT public_key FROM peers`); err == nil {
		for rows.Next() {
			var pk string
			_ = rows.Scan(&pk)
			seen[pk] = true
		}
		rows.Close()
	}
	if parsed != nil {
		for _, ps := range parsed.Peers {
			pub := ps.First("PublicKey")
			if pub == "" || seen[pub] {
				continue
			}
			var ifaceID int64
			// attach to the first panel interface (single-interface setups)
			if len(panelIfaces) > 0 {
				ifaceID = panelIfaces[0].ID
			}
			name := ps.Comment
			if name == "" {
				name = "conf-import " + shortPub(pub)
			}
			p := &store.Peer{
				InterfaceID:  ifaceID,
				Name:         name,
				PublicKey:    pub,
				PresharedKey: normalizeSecret(ps.First("PresharedKey")),
				AllowedIPs:   ps.First("AllowedIPs"),
				Endpoint:     ps.First("Endpoint"),
				Keepalive:    atoiSafe(ps.First("PersistentKeepalive")),
				Enabled:      1,
				LastRxRaw:    -1,
				LastTxRaw:    -1,
			}
			if ip := firstAllowedIPv4(p.AllowedIPs); ip != "" {
				p.IPv4Address = ip
			}
			if _, err := opts.Store.CreatePeer(p); err == nil {
				sum.ConfOnlyPeers++
				sum.Peers++
			} else {
				sum.Warnings = append(sum.Warnings, fmt.Sprintf("conf peer %q: %v", name, err))
			}
		}
	}

	// cross-check server key
	if parsed != nil && parsed.Interface != nil {
		if priv := parsed.Interface.First("PrivateKey"); priv != "" && len(panelIfaces) > 0 {
			if pub, err := wg.PublicKeyFromPrivate(priv); err == nil && panelIfaces[0].PublicKey != pub {
				sum.Warnings = append(sum.Warnings, "server private key in wg0.conf does not match interfaces_table.public_key — verify manually")
			}
		}
	}

	opts.Store.InsertEvent("import.done", 0, fmt.Sprintf("interfaces=%d peers=%d (enabled=%d disabled=%d confOnly=%d)",
		sum.Interfaces, sum.Peers, sum.PeersEnabled, sum.PeersDisabled, sum.ConfOnlyPeers))
	return sum, nil
}

// ---- helpers ----

type nopLogger struct{}

func (nopLogger) Printf(string, ...any) {}

func nullI(v sql.NullInt64) int {
	if !v.Valid {
		return 0
	}
	return int(v.Int64)
}

func nullS(v sql.NullString) string {
	if !v.Valid {
		return ""
	}
	return v.String
}

func normalizeSecret(s string) string {
	s = strings.TrimSpace(s)
	if s == "" || s == "(none)" {
		return ""
	}
	return s
}

func stripCIDR(s string) string {
	s = strings.TrimSpace(s)
	if i := strings.Index(s, "/"); i > 0 {
		return s[:i]
	}
	return s
}

func atoiSafe(s string) int {
	n := 0
	for _, c := range strings.TrimSpace(s) {
		if c < '0' || c > '9' {
			return 0
		}
		n = n*10 + int(c-'0')
	}
	return n
}

func firstHost(cidr string) string {
	ip, ipn, err := net.ParseCIDR(cidr)
	if err != nil {
		return ""
	}
	if ip.To4() == nil {
		return ""
	}
	b := append([]byte{}, ipn.IP.To4()...)
	b[3]++ // first host
	mask, _ := ipn.Mask.Size()
	return net.IP(b).String() + "/" + itoa(mask)
}

func itoa(n int) string {
	if n == 0 {
		return "0"
	}
	var b [20]byte
	i := len(b)
	for n > 0 {
		i--
		b[i] = byte('0' + n%10)
		n /= 10
	}
	return string(b[i:])
}

func mergeHookLines(groups ...string) string {
	seen := map[string]bool{}
	var out []string
	for _, g := range groups {
		for _, ln := range strings.Split(g, "\n") {
			ln = strings.TrimSpace(ln)
			if ln == "" || seen[ln] {
				continue
			}
			seen[ln] = true
			out = append(out, ln)
		}
	}
	return strings.Join(out, "\n")
}

// sanitizeHooks drops wg-easy hook lines that still contain {{placeholder}}
// tokens. wg-easy stores its iptables NAT template unresolved in hooks_table
// and substitutes the variables at runtime (device, ipv4Cidr, port, ...);
// awg-quick cannot execute such lines. The resolved variants live in wg0.conf
// and are imported from there, so dropping the templates loses nothing.
func sanitizeHooks(group string, sum *Summary) string {
	var keep []string
	for _, ln := range strings.Split(group, "\n") {
		if strings.Contains(ln, "{{") {
			if sum != nil {
				sum.Warnings = append(sum.Warnings, fmt.Sprintf(
					"hook line with unresolved template dropped: %q (resolved rules are taken from wg0.conf)", strings.TrimSpace(ln)))
			}
			continue
		}
		keep = append(keep, ln)
	}
	return strings.Join(keep, "\n")
}

func parsedInterfaceHook(p *wg.ParsedConf, key string) string {
	if p == nil || p.Interface == nil {
		return ""
	}
	return strings.Join(p.Interface.All(key), "\n")
}

func firstAllowedIPv4(allowed string) string {
	for _, part := range strings.Split(allowed, ",") {
		part = strings.TrimSpace(part)
		if ip, _, err := net.ParseCIDR(part); err == nil && ip.To4() != nil {
			return ip.String()
		}
	}
	return ""
}

func shortPub(pub string) string {
	if len(pub) > 8 {
		return pub[:8] + "…"
	}
	return pub
}

func normalizeExpiry(s string) string {
	s = strings.TrimSpace(s)
	if s == "" {
		return ""
	}
	layouts := []string{
		time.RFC3339Nano, time.RFC3339,
		"2006-01-02T15:04:05.000Z",
		"2006-01-02T15:04:05",
		"2006-01-02 15:04:05",
		"2006-01-02",
	}
	for _, l := range layouts {
		if t, err := time.Parse(l, s); err == nil {
			return t.UTC().Format("2006-01-02T15:04:05Z")
		}
	}
	return s // keep raw; poller's parseExpiry will try again later
}

func normalizeCreated(s string) string {
	if t, err := time.Parse("2006-01-02 15:04:05", s); err == nil {
		return t.UTC().Format("2006-01-02T15:04:05.000Z")
	}
	return s
}

func setAWGFields(i *store.Interface, a wg.AWGParams) {
	i.Jc, i.Jmin, i.Jmax = a.Jc, a.Jmin, a.Jmax
	i.S1, i.S2, i.S3, i.S4 = a.S1, a.S2, a.S3, a.S4
	i.H1, i.H2, i.H3, i.H4 = a.H1, a.H2, a.H3, a.H4
	i.I1, i.I2, i.I3, i.I4, i.I5 = a.I1, a.I2, a.I3, a.I4, a.I5
}

// listToCSV converts a wg-easy v15 JSON-array column (["1.1.1.1","8.8.8.8"]) into
// "1.1.1.1, 8.8.8.8". Plain strings are returned trimmed and unchanged, so both
// storage formats import correctly. NULL / [] / "" give "".
func listToCSV(s string) string {
	s = strings.TrimSpace(s)
	if s == "" || s == "null" {
		return ""
	}
	if strings.HasPrefix(s, "[") {
		var arr []string
		if err := json.Unmarshal([]byte(s), &arr); err == nil {
			out := make([]string, 0, len(arr))
			for _, v := range arr {
				if v = strings.TrimSpace(v); v != "" {
					out = append(out, v)
				}
			}
			return strings.Join(out, ", ")
		}
	}
	return s
}
