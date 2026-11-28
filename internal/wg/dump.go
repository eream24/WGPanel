package wg

import (
	"fmt"
	"strconv"
	"strings"
)

// InterfaceDump is the first line of `wg show <dev> dump`.
type InterfaceDump struct {
	PrivateKey string
	PublicKey  string
	ListenPort int
	Fwmark     string
}

// PeerDump is one peer line of `wg show <dev> dump`.
// Field order: public-key, preshared-key, endpoint, allowed-ips,
// latest-handshake, rx-bytes, tx-bytes, persistent-keepalive.
type PeerDump struct {
	PublicKey     string
	PresharedKey  string // "(none)" if absent
	Endpoint      string // "(none)" if absent
	AllowedIPs    string // comma separated
	LastHandshake int64  // unix seconds, 0 = never
	RxBytes       int64
	TxBytes       int64
	Keepalive     int
	// CountersOK is false when rx/tx could not be parsed (or are negative):
	// the traffic sample is unusable. Callers must treat the peer as not
	// seen in this poll — silently counting zeros would make the NEXT
	// good sample book the WHOLE counter again as new traffic.
	CountersOK bool
}

// ParseDump parses the tab-separated output of `wg show <dev> dump`.
func ParseDump(out string) (*InterfaceDump, []PeerDump, error) {
	var ifc *InterfaceDump
	var peers []PeerDump
	for _, raw := range strings.Split(out, "\n") {
		line := strings.TrimRight(raw, "\r")
		if strings.TrimSpace(line) == "" {
			continue
		}
		f := strings.Split(line, "\t")
		if ifc == nil {
			if len(f) < 4 {
				return nil, nil, fmt.Errorf("wg dump: bad interface line %q", line)
			}
			port, _ := strconv.Atoi(f[2])
			ifc = &InterfaceDump{PrivateKey: f[0], PublicKey: f[1], ListenPort: port, Fwmark: f[3]}
			continue
		}
		if len(f) < 8 {
			return nil, nil, fmt.Errorf("wg dump: bad peer line %q", line)
		}
		hs, _ := strconv.ParseInt(f[4], 10, 64)
		rx, rxErr := strconv.ParseInt(f[5], 10, 64)
		tx, txErr := strconv.ParseInt(f[6], 10, 64)
		ka, _ := strconv.Atoi(f[7])
		peers = append(peers, PeerDump{
			PublicKey:     f[0],
			PresharedKey:  f[1],
			Endpoint:      f[2],
			AllowedIPs:    f[3],
			LastHandshake: hs,
			RxBytes:       rx,
			TxBytes:       tx,
			Keepalive:     ka,
			CountersOK:    rxErr == nil && txErr == nil && rx >= 0 && tx >= 0,
		})
	}
	if ifc == nil {
		return nil, nil, fmt.Errorf("wg dump: empty output")
	}
	return ifc, peers, nil
}

// Accumulate converts raw kernel counters into a persistent delta.
// lastRaw < 0 means "no baseline yet": the current value becomes the baseline
// and nothing is counted (traffic that predates the panel is unknown).
// If cur < lastRaw the kernel counters were reset (interface recreated or
// peer re-added): the whole current value is counted as new traffic.
func Accumulate(lastRaw, cur int64) (delta, newRaw int64) {
	if lastRaw < 0 {
		return 0, cur
	}
	if cur >= lastRaw {
		return cur - lastRaw, cur
	}
	return cur, cur
}
