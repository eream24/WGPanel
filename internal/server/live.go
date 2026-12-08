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

// liveStaleAfter bounds how long the last SUCCESSFUL dump may keep being
// served while new dumps fail. The previous version re-cached the old
// snapshot with a FRESH timestamp on every failed dump, so during a
// fork/exec failure the dashboard kept presenting HOURS-old handshake data
// as live — a peer that was connected right now stayed on its stale
// "orange/idle" dot. Now: within the window the cached snapshot is served
// (slightly old data beats blank data); past the window the caller falls
// back to the database values and the panel stops claiming freshness it
// does not have. The moment dumps work again, fresh data flows within one
// liveTTL.
const liveStaleAfter = 90 * time.Second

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
	now := time.Now()
	if s.live != nil && now.Sub(s.live.ts) < liveTTL {
		return s.live.data
	}
	prev := s.live
	if s.liveGood == nil {
		s.liveGood = map[string]time.Time{}
	}
	out := map[string]map[string]wg.PeerDump{}
	if ifcs, err := s.Store.ListInterfaces(); err == nil {
		for i := range ifcs {
			ifc := &ifcs[i]
			if ifc.Enabled == 0 {
				continue
			}
			_, dumps, err := s.Runner.ShowDump(ifc.Device)
			if err != nil {
				// Serve the previous snapshot of THIS device — but only
				// while the last SUCCESSFUL dump is recent. An aged-out
				// snapshot is dropped so callers fall back to the
				// database values instead of showing hours-old state
				// as if it were live.
				if prev != nil {
					if old, ok := prev.data[ifc.Device]; ok && now.Sub(s.liveGood[ifc.Device]) < liveStaleAfter {
						out[ifc.Device] = old
					}
				}
				continue
			}
			s.liveGood[ifc.Device] = now
			m := make(map[string]wg.PeerDump, len(dumps))
			for _, d := range dumps {
				m[d.PublicKey] = d
			}
			out[ifc.Device] = m
		}
	}
	s.live = &liveSnapshot{ts: now, data: out}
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
