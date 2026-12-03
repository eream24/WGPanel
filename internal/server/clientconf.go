package server

import (
	"fmt"
	"net"
	"strings"

	"wgpanel/internal/store"
)

// ClientConfig renders the config file a client imports into their app.
func (s *Server) ClientConfig(ifc *store.Interface, p *store.Peer, reqHost string) string {
	var b strings.Builder
	b.WriteString("[Interface]\n")
	if p.PrivateKey != "" {
		b.WriteString("PrivateKey = " + p.PrivateKey + "\n")
	} else {
		b.WriteString("# PrivateKey = <insert the client private key here>\n")
	}

	// Address: client tunnel address(es)
	var addrs []string
	if p.IPv4Address != "" {
		addrs = append(addrs, p.IPv4Address+"/32")
	}
	if p.IPv6Address != "" {
		addrs = append(addrs, p.IPv6Address+"/128")
	}
	if len(addrs) > 0 {
		b.WriteString("Address = " + strings.Join(addrs, ", ") + "\n")
	}

	dns := p.Dns
	if dns == "" {
		dns, _ = s.Store.GetSetting(store.KeyClientDNS, "")
	}
	if dns != "" && strings.EqualFold(dns, "none") == false {
		b.WriteString("DNS = " + dns + "\n")
	}
	mtu := p.MTU
	if mtu == 0 {
		mtu64, _ := s.Store.GetIntSetting(store.KeyClientMTU, 0)
		mtu = int(mtu64)
	}
	if mtu > 0 {
		b.WriteString(fmt.Sprintf("MTU = %d\n", mtu))
	}

	// AmneziaWG obfuscation parameters: per-peer overrides take precedence.
	keepRangeWritten := false
	if ifc.IsAWG == 1 {
		jc := pickInt(p.Jc, ifc.Jc)
		jmin := pickInt(p.Jmin, ifc.Jmin)
		jmax := pickInt(p.Jmax, ifc.Jmax)
		if jc > 0 {
			b.WriteString(fmt.Sprintf("Jc = %d\n", jc))
		}
		if jmin > 0 {
			b.WriteString(fmt.Sprintf("Jmin = %d\n", jmin))
		}
		if jmax > 0 {
			b.WriteString(fmt.Sprintf("Jmax = %d\n", jmax))
		}
		for _, e := range []struct{ k, v, dv string }{
			{"S1", "", intToStr(ifc.S1)}, {"S2", "", intToStr(ifc.S2)},
			{"S3", "", intToStr(ifc.S3)}, {"S4", "", intToStr(ifc.S4)},
			{"H1", "", ifc.H1}, {"H2", "", ifc.H2}, {"H3", "", ifc.H3}, {"H4", "", ifc.H4},
			{"I1", p.I1, ifc.I1}, {"I2", p.I2, ifc.I2}, {"I3", p.I3, ifc.I3}, {"I4", p.I4, ifc.I4}, {"I5", p.I5, ifc.I5},
		} {
			v := e.v
			if v == "" {
				v = e.dv
			}
			if v != "" && v != "0" {
				b.WriteString(e.k + " = " + v + "\n")
			}
		}
		// Third line (AWG 3.x). HeaderProtectionKey and RandomTrailers
		// MUST match the server (otherwise there is no handshake at
		// all / the lengthened packets are not recognised); they are
		// only included when the server toolchain actually writes
		// them. ContentPaddingAddition is client-side: the interface
		// value applies unless the USER has an override — that is the
		// per-user security knob for imported (older) interfaces.
		// The interface-level timers act on the server side only and
		// are never carried into client profiles. Per-USER client-side
		// options (below) are the opt-in exception: the admin sets them
		// for one user whose app is known to support AWG 3.1+.
		awg3, _ := s.Runner.AWG3Support()
		if awg3 {
			if ifc.Hpk != "" {
				b.WriteString("HeaderProtectionKey = " + ifc.Hpk + "\n")
			}
			cpad := p.Cpad
			if cpad == "" {
				cpad = ifc.Cpad
			}
			if cpad != "" {
				b.WriteString("ContentPaddingAddition = " + cpad + "\n")
			}
			if ifc.RandTrailers == 1 {
				b.WriteString("RandomTrailers = true\n")
			}
		} else if p.Cpad != "" {
			// Explicit per-user opt-in even on an older toolchain:
			// the admin knows the user's client app is 3.1+.
			b.WriteString("ContentPaddingAddition = " + p.Cpad + "\n")
		}
		// Per-user AWG 3.x CLIENT-side options (opt-in). They are
		// written whenever the admin set them, regardless of the server
		// toolchain: they only affect this user's config and never need
		// to match the server. Old client apps reject unknown keys,
		// hence a per-user field instead of an interface-wide default.
		if p.RekeyAfterTime != "" {
			b.WriteString("RekeyAfterTime = " + p.RekeyAfterTime + "\n")
		}
		if p.RekeyTimeout != "" {
			b.WriteString("RekeyTimeout = " + p.RekeyTimeout + "\n")
		}
		if p.RejectAfterTime != "" {
			b.WriteString("RejectAfterTime = " + p.RejectAfterTime + "\n")
		}
		if p.KeepaliveTimeout != "" {
			b.WriteString("KeepaliveTimeout = " + p.KeepaliveTimeout + "\n")
		}
		if p.MaxHsAttempts != "" {
			b.WriteString("MaxHandshakeAttempts = " + p.MaxHsAttempts + "\n")
		}
		if p.KeepaliveRange != "" {
			// AWG 3.1+ accepts a range; a standard WireGuard client
			// would reject it, which is why this is a per-user field.
			b.WriteString("PersistentKeepalive = " + p.KeepaliveRange + "\n")
			keepRangeWritten = true
		}
	}

	b.WriteString("\n[Peer]\n")
	b.WriteString("PublicKey = " + ifc.PublicKey + "\n")
	if psk := strings.TrimSpace(p.PresharedKey); psk != "" && psk != "(none)" {
		b.WriteString("PresharedKey = " + psk + "\n")
	}

	endpoint := p.Endpoint
	if endpoint == "" {
		host := s.endpointHost(reqHost)
		endpoint = net.JoinHostPort(host, fmt.Sprintf("%d", ifc.ListenPort))
	}
	b.WriteString("Endpoint = " + endpoint + "\n")

	allowed := p.ClientAllowedIPs
	if allowed == "" {
		allowed, _ = s.Store.GetSetting(store.KeyClientAllowedIPs, "0.0.0.0/0")
	}
	if allowed == "" {
		allowed = "0.0.0.0/0"
	}
	b.WriteString("AllowedIPs = " + allowed + "\n")

	keep := p.Keepalive
	if keep == 0 {
		keep64, _ := s.Store.GetIntSetting(store.KeyClientKeepalive, 0)
		keep = int(keep64)
	}
	if keep > 0 && !keepRangeWritten {
		b.WriteString(fmt.Sprintf("PersistentKeepalive = %d\n", keep))
	}
	return b.String()
}

func (s *Server) endpointHost(reqHost string) string {
	host, _ := s.Store.GetSetting(store.KeyEndpointHost, "")
	if host != "" {
		return host
	}
	if h, _, err := net.SplitHostPort(reqHost); err == nil {
		return h
	}
	return reqHost
}

func pickInt(v, def int) int {
	if v > 0 {
		return v
	}
	return def
}

func intToStr(n int) string {
	if n <= 0 {
		return ""
	}
	return fmt.Sprintf("%d", n)
}
