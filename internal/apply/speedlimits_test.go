package apply

import (
	"testing"

	"wgpanel/internal/store"
)

// wg-easy stores an ipv6_address for every client even with DISABLE_IPV6. On an IPv4-only
// interface that address must not reach tc (the IPv6 filter fails there, and because it was the
// last step the imported user showed "limit failed" although the IPv4 limit was already live).
func TestSpeedLimitsUseIPv6OnlyWhenTheInterfaceHasIt(t *testing.T) {
	peers := []store.Peer{
		{ID: 1, IPv4Address: "10.8.0.2", IPv6Address: "fdcc::2", SpeedMbps: 5}, // imported
		{ID: 2, IPv4Address: "10.8.0.3", SpeedMbps: 8},                         // created in the panel
		{ID: 3, IPv4Address: "10.8.0.4", IPv6Address: "fdcc::4"},               // not limited
	}
	for _, c := range []struct {
		hasV6 bool
		want6 string
	}{{false, ""}, {true, "fdcc::2"}} {
		got := speedLimits(peers, c.hasV6)
		if len(got) != 2 {
			t.Fatalf("hasV6=%v: want 2 limited users, got %d", c.hasV6, len(got))
		}
		if got[0].IPv6 != c.want6 {
			t.Errorf("hasV6=%v: imported user IPv6 = %q, want %q", c.hasV6, got[0].IPv6, c.want6)
		}
		if got[1].IPv6 != "" {
			t.Errorf("hasV6=%v: user without IPv6 got %q", c.hasV6, got[1].IPv6)
		}
	}
}
