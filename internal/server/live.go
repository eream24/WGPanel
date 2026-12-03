package server

import (
	"time"

	"wgpanel/internal/wg"
)

// ---- live kernel snapshot ----
//
// The poller persists traffic DELTAS on its interval (default 15 s) — that is
// the right cadence for accounting but far too slow for the "online" dot and
// the handshake age a human is staring at. wg-easy runs `wg show` on EVERY
// dashboard load; this module brings the same freshness: a short-TTL cache
// over `wg show <dev> dump` that every view (dashboard render, /api/stats,
// peer page, wg-easy API) shares. One dump per TTL per device — a full page
// with the 5-second JS poller costs at most one extra dump per 3 seconds.

const liveTTL = 3 * time.Second

type liveSnapshot struct {
	ts   time.Time
	data map[string]map[string]wg.PeerDump // device -> public key -> dump
}

// liveDumps returns the (cached) kernel state of every enabled interface.
// On a dump error the stale cache is served (better slightly old than
// blank); a first-time failure returns an empty map and the callers fall
// back to the database values.
func (s *Server) liveDumps() map[string]map[string]wg.PeerDump {
	s.liveMu.Lock()
	defer s.liveMu.Unlock()
	if s.live != nil && time.Since(s.live.ts) < liveTTL {
		return s.live.data
	}
	prev := s.live
	out := map[string]map[string]wg.PeerDump{}
	if ifcs, err := s.Store.ListInterfaces(); err == nil {
		for i := range ifcs {
			ifc := &ifcs[i]
			if ifc.Enabled == 0 {
				continue
			}
			_, dumps, err := s.Runner.ShowDump(ifc.Device)
			if err != nil {
				// Keep the previous snapshot of THIS device instead of
				// dropping it: slightly old data is better than a blank
				// table, and the next TTL expiry retries the dump.
				if prev != nil {
					if old, ok := prev.data[ifc.Device]; ok {
						out[ifc.Device] = old
					}
				}
				continue
			}
			m := make(map[string]wg.PeerDump, len(dumps))
			for _, d := range dumps {
				m[d.PublicKey] = d
			}
			out[ifc.Device] = m
		}
	}
	s.live = &liveSnapshot{ts: time.Now(), data: out}
	return out
}

// liveHandshake returns the CURRENT last-handshake unix time of a peer:
// the kernel value when the peer is present in the live dump, otherwise
// the value the poller stored (0 = never seen; keep whatever came from DB).
func (s *Server) liveHandshake(device, publicKey string, dbValue int64) int64 {
	m := s.liveDumps()[device]
	if m == nil {
		return dbValue
	}
	d, ok := m[publicKey]
	if !ok || d.LastHandshake <= 0 {
		// peer present but never handshook, or absent (disabled): the
		// database may still hold the previous session's handshake — that is
		// what "idle" means, so keep it.
		return dbValue
	}
	return d.LastHandshake
}
