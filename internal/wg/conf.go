package wg

import (
	"fmt"
	"sort"
	"strings"
)

// AWG3 holds the AmneziaWG 3.x ("third line") parameters. All values are
// written VERBATIM into the conf file — the callers validate them first.
// Value formats (amneziawg-go uapi.go / kernel u16_range_t):
//
//	Hpk              32-byte base64 key (44 chars, `awg genkey` output)
//	Cpad, and the    bare number or "lo-hi" range (hi >= lo, u16 on kernel)
//	five timers
//	RandTrailers/    booleans written as "true" (strconv.ParseBool on uapi)
//	NoCookies
type AWG3Params struct {
	Hpk              string
	Cpad             string
	RekeyAfterTime   string
	RekeyTimeout     string
	RejectAfterTime  string
	KeepaliveTimeout string
	MaxHsAttempts    string
	RandTrailers     bool
	NoCookies        bool
}

// HasAny reports whether any third-line parameter is set.
func (a AWG3Params) HasAny() bool {
	return a.Hpk != "" || a.Cpad != "" || a.RekeyAfterTime != "" || a.RekeyTimeout != "" ||
		a.RejectAfterTime != "" || a.KeepaliveTimeout != "" || a.MaxHsAttempts != "" ||
		a.RandTrailers || a.NoCookies
}

// AWGParams holds AmneziaWG obfuscation parameters.
type AWGParams struct {
	Jc, Jmin, Jmax     int
	S1, S2, S3, S4     int
	H1, H2, H3, H4     string
	I1, I2, I3, I4, I5 string
	AWG3               AWG3Params
}

// HasAny reports whether any obfuscation parameter is set.
func (a AWGParams) HasAny() bool {
	return a.Jc > 0 || a.Jmin > 0 || a.Jmax > 0 || a.S1 > 0 || a.S2 > 0 ||
		a.S3 > 0 || a.S4 > 0 || a.H1 != "" || a.H2 != "" || a.H3 != "" || a.H4 != "" ||
		a.I1 != "" || a.I2 != "" || a.I3 != "" || a.I4 != "" || a.I5 != ""
}

// Interface is a managed WireGuard/AmneziaWG interface.
type Interface struct {
	Name       string // logical name
	Device     string // wg0
	ListenPort int
	PrivateKey string
	PublicKey  string
	Address    string // interface IPv4 CIDR, e.g. 10.8.1.1/24
	AddressV6  string
	IPv4CIDR   string // pool for peer allocation, e.g. 10.8.1.0/24
	MTU        int
	IsAWG      bool
	AWG        AWGParams
	// AWG3Capable gates the third-line parameters: they are only written
	// when the awg toolchain understands them (amneziawg-tools v3.x).
	// Storing values on an older toolchain is allowed (they stay in the DB
	// and in client configs where meaningful) but the SERVER conf must not
	// contain unknown keys — awg setconf would refuse the whole file.
	AWG3Capable bool
	PreUp       string // one rule per line
	PostUp      string
	PreDown     string
	PostDown    string
}

// PeerConf is the kernel-facing [Peer] section of a managed peer.
// NOTE: it intentionally has NO Endpoint — the per-user "Endpoint override"
// is a CLIENT-side setting (the address the client connects to) and must
// never appear in the server's [Peer] sections (the server would try to
// handshake towards that address). The client config is built by
// internal/server/clientconf.go.
type PeerConf struct {
	Name         string
	ID           int64
	PublicKey    string
	PresharedKey string
	AllowedIPs   string
	Keepalive    int
}

func addrList(ifc Interface) string {
	var parts []string
	if ifc.Address != "" {
		parts = append(parts, ifc.Address)
	}
	if ifc.AddressV6 != "" {
		parts = append(parts, ifc.AddressV6)
	}
	return strings.Join(parts, ", ")
}

func hookLines(s string) []string {
	var out []string
	for _, ln := range strings.Split(s, "\n") {
		ln = strings.TrimSpace(ln)
		if ln != "" {
			out = append(out, ln)
		}
	}
	return out
}

func interfaceLines(ifc Interface) []string {
	var l []string
	add := func(k, v string) {
		if strings.TrimSpace(v) != "" {
			l = append(l, k+" = "+strings.TrimSpace(v))
		}
	}
	add("PrivateKey", ifc.PrivateKey)
	if a := addrList(ifc); a != "" {
		add("Address", a)
	}
	if ifc.ListenPort > 0 {
		l = append(l, fmt.Sprintf("ListenPort = %d", ifc.ListenPort))
	}
	if ifc.MTU > 0 {
		l = append(l, fmt.Sprintf("MTU = %d", ifc.MTU))
	}
	if ifc.IsAWG {
		a := ifc.AWG
		for _, e := range []struct {
			k string
			v int
		}{{"Jc", a.Jc}, {"Jmin", a.Jmin}, {"Jmax", a.Jmax}, {"S1", a.S1}, {"S2", a.S2}, {"S3", a.S3}, {"S4", a.S4}} {
			if e.v > 0 {
				l = append(l, fmt.Sprintf("%s = %d", e.k, e.v))
			}
		}
		for _, e := range []struct{ k, v string }{{"H1", a.H1}, {"H2", a.H2}, {"H3", a.H3}, {"H4", a.H4}, {"I1", a.I1}, {"I2", a.I2}, {"I3", a.I3}, {"I4", a.I4}, {"I5", a.I5}} {
			add(e.k, e.v)
		}
		// Third line (AWG 3.x): only when the toolchain supports it —
		// an older `awg setconf` rejects unknown keys and the whole
		// interface would refuse to come up.
		if ifc.AWG3Capable {
			t := a.AWG3
			add("HeaderProtectionKey", t.Hpk)
			add("ContentPaddingAddition", t.Cpad)
			add("RekeyAfterTime", t.RekeyAfterTime)
			add("RekeyTimeout", t.RekeyTimeout)
			add("RejectAfterTime", t.RejectAfterTime)
			add("KeepaliveTimeout", t.KeepaliveTimeout)
			add("MaxHandshakeAttempts", t.MaxHsAttempts)
			if t.RandTrailers {
				l = append(l, "RandomTrailers = true")
			}
			if t.NoCookies {
				l = append(l, "DisableCookies = true")
			}
		}
	}
	for _, h := range hookLines(ifc.PreUp) {
		l = append(l, "PreUp = "+h)
	}
	for _, h := range hookLines(ifc.PostUp) {
		l = append(l, "PostUp = "+h)
	}
	for _, h := range hookLines(ifc.PreDown) {
		l = append(l, "PreDown = "+h)
	}
	for _, h := range hookLines(ifc.PostDown) {
		l = append(l, "PostDown = "+h)
	}
	return l
}

func sanitizeComment(s string) string {
	r := strings.NewReplacer("\n", " ", "\r", " ", "[", "(", "]", ")")
	return strings.TrimSpace(r.Replace(s))
}

func peerSection(p PeerConf, withComments bool) []string {
	var l []string
	if withComments && p.Name != "" {
		l = append(l, "# "+sanitizeComment(p.Name)+fmt.Sprintf(" (id=%d)", p.ID))
	}
	l = append(l, "PublicKey = "+p.PublicKey)
	if p.PresharedKey != "" && p.PresharedKey != "(none)" {
		l = append(l, "PresharedKey = "+p.PresharedKey)
	}
	l = append(l, "AllowedIPs = "+p.AllowedIPs)
	if p.Keepalive > 0 {
		l = append(l, fmt.Sprintf("PersistentKeepalive = %d", p.Keepalive))
	}
	return l
}

func sortPeers(peers []PeerConf) []PeerConf {
	out := append([]PeerConf{}, peers...)
	sort.Slice(out, func(i, j int) bool { return out[i].AllowedIPs < out[j].AllowedIPs })
	return out
}

// GenerateFullConf produces a wg-quick / awg-quick compatible config file.
func GenerateFullConf(ifc Interface, peers []PeerConf) string {
	var b strings.Builder
	b.WriteString("[Interface]\n")
	for _, l := range interfaceLines(ifc) {
		b.WriteString(l + "\n")
	}
	for _, p := range sortPeers(peers) {
		b.WriteString("\n[Peer]\n")
		for _, l := range peerSection(p, true) {
			b.WriteString(l + "\n")
		}
	}
	return b.String()
}

// GenerateStrippedConf produces a config containing only directives accepted
// by `wg syncconf` / `awg syncconf` (no Address/MTU/hooks, no comments).
func GenerateStrippedConf(ifc Interface, peers []PeerConf) string {
	full := Interface{
		Name:       ifc.Name,
		Device:     ifc.Device,
		ListenPort: ifc.ListenPort,
		PrivateKey: ifc.PrivateKey,
		IsAWG:      ifc.IsAWG,
		AWG:        ifc.AWG,
	}
	var b strings.Builder
	b.WriteString("[Interface]\n")
	for _, l := range interfaceLines(full) {
		// strip Address (absent anyway) and hook lines
		if strings.HasPrefix(l, "PreUp") || strings.HasPrefix(l, "PostUp") ||
			strings.HasPrefix(l, "PreDown") || strings.HasPrefix(l, "PostDown") {
			continue
		}
		b.WriteString(l + "\n")
	}
	for _, p := range sortPeers(peers) {
		b.WriteString("\n[Peer]\n")
		for _, l := range peerSection(p, false) {
			b.WriteString(l + "\n")
		}
	}
	return b.String()
}

// ConfSection is one [section] of a config file.
type ConfSection struct {
	Name    string
	Keys    map[string][]string
	Comment string // preceding # comment (name hint for peers)
}

func (c *ConfSection) First(key string) string {
	if c == nil || len(c.Keys[key]) == 0 {
		return ""
	}
	return c.Keys[key][0]
}

func (c *ConfSection) All(key string) []string {
	if c == nil {
		return nil
	}
	return c.Keys[key]
}

// ParsedConf is the result of parsing a wg-quick config file.
type ParsedConf struct {
	Interface *ConfSection
	Peers     []ConfSection
}

// ParseConf parses a wg0.conf style file. Unknown keys are preserved so
// AmneziaWG-specific parameters survive an import.
func ParseConf(text string) (*ParsedConf, error) {
	p := &ParsedConf{}
	ifaceSect := &ConfSection{Name: "Interface", Keys: map[string][]string{}}
	var peerSects []ConfSection
	curKind := ""
	curIdx := -1
	comment := ""

	for _, raw := range strings.Split(text, "\n") {
		line := strings.TrimSpace(strings.TrimRight(raw, "\r"))
		if line == "" {
			continue
		}
		if strings.HasPrefix(line, "#") {
			c := strings.TrimSpace(strings.TrimPrefix(line, "#"))
			// A comment inside a fresh [Peer] section is the peer name hint
			// (this is how wg-easy annotates peers).
			if curKind == "peer" && curIdx >= 0 &&
				len(peerSects[curIdx].Keys) == 0 && peerSects[curIdx].Comment == "" {
				peerSects[curIdx].Comment = c
			} else {
				comment = c // pending comment for the next section
			}
			continue
		}
		if strings.HasPrefix(line, "[") && strings.HasSuffix(line, "]") {
			name := strings.TrimSpace(line[1 : len(line)-1])
			switch {
			case strings.EqualFold(name, "Interface"):
				curKind = "iface"
				curIdx = -1
			case strings.EqualFold(name, "Peer"):
				peerSects = append(peerSects, ConfSection{Name: "Peer", Keys: map[string][]string{}, Comment: comment})
				curKind = "peer"
				curIdx = len(peerSects) - 1
			default:
				curKind = ""
			}
			comment = ""
			continue
		}
		if curKind == "" {
			continue
		}
		eq := strings.Index(line, "=")
		if eq < 0 {
			continue
		}
		k := strings.TrimSpace(line[:eq])
		v := strings.TrimSpace(line[eq+1:])
		if i := strings.Index(v, " #"); i >= 0 {
			v = strings.TrimSpace(v[:i])
		}
		switch curKind {
		case "iface":
			ifaceSect.Keys[k] = append(ifaceSect.Keys[k], v)
		case "peer":
			peerSects[curIdx].Keys[k] = append(peerSects[curIdx].Keys[k], v)
		}
		comment = ""
	}

	if len(ifaceSect.Keys) == 0 && len(peerSects) == 0 {
		return nil, fmt.Errorf("conf: no sections found")
	}
	p.Interface = ifaceSect
	p.Peers = peerSects
	return p, nil
}
