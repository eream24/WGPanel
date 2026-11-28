package server

import (
        "fmt"
        "net"
        "strings"

        "wgpanel/internal/store"
)

// ---- AllowedIPs (cryptokey routing) validation ----
//
// WireGuard routes inbound packets by the SOURCE address against each peer's
// allowedips; when two peers claim the same prefix the LAST one in the
// kernel list silently wins and the other user is disconnected without any
// error anywhere. The panel therefore refuses to save a peer whose
// AllowedIPs overlap another peer (or the interface's own address), and
// requires the peer's own tunnel address to stay in the list — WireGuard
// otherwise drops every packet of that user. A default route (/0) is allowed
// (legitimate for dedicated exit peers) but flagged as a warning.

// cidrsOf parses a comma-separated CIDR list into networks.
func cidrsOf(s string) ([]*net.IPNet, error) {
        var out []*net.IPNet
        for _, part := range strings.Split(s, ",") {
                part = strings.TrimSpace(part)
                if part == "" {
                        continue
                }
                _, ipn, err := net.ParseCIDR(part)
                if err != nil {
                        return nil, fmt.Errorf("%q is not a valid CIDR", part)
                }
                out = append(out, ipn)
        }
        return out, nil
}

// netsOverlap reports whether two networks share at least one address
// (different families never overlap).
func netsOverlap(a, b *net.IPNet) bool {
        aLen, bLen := len(a.IP), len(b.IP)
        if (aLen == net.IPv6len) != (bLen == net.IPv6len) {
                return false
        }
        return a.Contains(b.IP) || b.Contains(a.IP)
}

// isDefaultRoute detects 0.0.0.0/0 and ::/0 — they overlap EVERY peer, so
// they are exempt from the conflict check and produce a warning instead.
func isDefaultRoute(ipn *net.IPNet) bool {
        ones, _ := ipn.Mask.Size()
        return ones == 0
}

// hostNet builds the /32 or /128 network of a bare address ("10.8.0.2").
func hostNet(s string) (*net.IPNet, bool) {
        ip := net.ParseIP(strings.TrimSpace(s))
        if ip == nil {
                return nil, false
        }
        if v4 := ip.To4(); v4 != nil {
                return &net.IPNet{IP: v4, Mask: net.CIDRMask(32, 32)}, true
        }
        return &net.IPNet{IP: ip, Mask: net.CIDRMask(128, 128)}, true
}

// checkPeerAllowedIPs validates the server-side AllowedIPs of a peer against
// the rest of the interface. Warnings are non-fatal (default routes).
func checkPeerAllowedIPs(p *store.Peer, ifc *store.Interface, others []store.Peer) (warnings []string, err error) {
        entries, err := cidrsOf(p.AllowedIPs)
        if err != nil {
                return nil, fmt.Errorf("AllowedIPs: %v", err)
        }
        if len(entries) == 0 {
                return nil, fmt.Errorf("AllowedIPs is empty")
        }

        // 1. the user's own tunnel address must stay reachable via this peer
        need := []string{p.IPv4Address, p.IPv6Address}
        for _, addr := range need {
                if addr == "" {
                        continue
                }
                own, ok := hostNet(addr)
                if !ok {
                        return nil, fmt.Errorf("peer has an unparsable tunnel address %q", addr)
                }
                found := false
                for _, e := range entries {
                        if netsOverlap(own, e) {
                                found = true
                                break
                        }
                }
                if !found {
                        return nil, fmt.Errorf("AllowedIPs must contain the user's own address %s — WireGuard drops every packet of this user otherwise", addr)
                }
        }

        // 2. no overlap with the interface's own address (traffic to the server
        // itself must not be routed into a peer tunnel)
        if own, ok := hostNet(strings.SplitN(ifc.Address, "/", 2)[0]); ok {
                for _, e := range entries {
                        if !isDefaultRoute(e) && netsOverlap(own, e) {
                                return nil, fmt.Errorf("AllowedIPs %s conflicts with the interface address %s", e.String(), ifc.Address)
                        }
                }
        }

        // 3. no overlap with any other peer (their AllowedIPs and their addresses)
        for i := range others {
                o := &others[i]
                if o.ID == p.ID || o.InterfaceID != ifc.ID {
                        continue
                }
                var oNets []*net.IPNet
                // other peers' allowed list; unparsable legacy entries degrade to the
                // peer's own tunnel address, which is what the kernel really routes
                if o.AllowedIPs != "" {
                        parsed, perr := cidrsOf(o.AllowedIPs)
                        if perr == nil {
                                oNets = parsed
                        }
                }
                if own, ok := hostNet(o.IPv4Address); ok {
                        oNets = append(oNets, own)
                }
                if own6, ok := hostNet(o.IPv6Address); ok {
                        oNets = append(oNets, own6)
                }
                for _, e := range entries {
                        if isDefaultRoute(e) {
                                continue
                        }
                        for _, on := range oNets {
                                if netsOverlap(e, on) {
                                        return nil, fmt.Errorf("AllowedIPs %s conflicts with user %q (%s) — two peers must not claim the same address", e.String(), o.Name, o.IPv4Address)
                                }
                        }
                }
        }

        // 4. default routes are permitted but deserve a warning
        for _, e := range entries {
                if isDefaultRoute(e) {
                        warnings = append(warnings, fmt.Sprintf("AllowedIPs %s routes ALL traffic through this user — make sure this is intended", e.String()))
                }
        }
        return warnings, nil
}
