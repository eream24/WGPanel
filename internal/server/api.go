package server

import (
	"encoding/json"
	"net/http"
	"time"
)

// handleAPIStats returns the live counters as JSON; the dashboard JS polls
// this endpoint and updates the table without a page reload.
func (s *Server) handleAPIStats(w http.ResponseWriter, r *http.Request) {
	now := time.Now()
	ym := now.Format("2006-01")
	threshold := s.onlineThreshold()

	ifcs, err := s.Store.ListInterfaces()
	if err != nil {
		jsonError(w, http.StatusInternalServerError, err.Error())
		return
	}

	type peerJSON struct {
		ID            int64 `json:"id"`
		Enabled       bool  `json:"enabled"`
		Online        bool  `json:"online"`
		SpeedRx       int64 `json:"speed_rx"`
		SpeedTx       int64 `json:"speed_tx"`
		RxTotal       int64 `json:"rx_total"`
		TxTotal       int64 `json:"tx_total"`
		MonthUsed     int64 `json:"month_used"`
		QuotaBytes    int64 `json:"quota_bytes"`
		LastHandshake int64 `json:"last_handshake"`
		// AgeSeconds is computed with the SERVER clock: a browser
		// whose clock is minutes off cannot corrupt the displayed
		// handshake age (the old "9m ago" bug).
		AgeSeconds int64  `json:"age_seconds"`
		ExpiresAt  string `json:"expires_at"`
	}
	type ifaceJSON struct {
		ID      int64      `json:"id"`
		Device  string     `json:"device"`
		Online  int        `json:"online"`
		RxTotal int64      `json:"rx_total"`
		TxTotal int64      `json:"tx_total"`
		Month   int64      `json:"month_total"`
		Peers   []peerJSON `json:"peers"`
	}
	out := struct {
		Now        int64       `json:"now"`
		Interfaces []ifaceJSON `json:"interfaces"`
	}{Now: now.Unix()}

	for i := range ifcs {
		ifc := &ifcs[i]
		ij := ifaceJSON{ID: ifc.ID, Device: ifc.Device}
		peers, err := s.Store.ListPeers(ifc.ID)
		if err != nil {
			continue
		}
		live := s.liveDumps()[ifc.Device]
		ij.Peers = make([]peerJSON, 0, len(peers))
		for _, p := range peers {
			hs := p.LastHandshake
			if d, ok := live[p.PublicKey]; ok && d.LastHandshake > 0 {
				hs = d.LastHandshake // kernel value — fresher than the last poll
			}
			pj := peerJSON{
				ID:            p.ID,
				Enabled:       p.Enabled == 1,
				Online:        p.Enabled == 1 && hs > 0 && now.Unix()-hs < threshold,
				SpeedRx:       p.SpeedRx,
				SpeedTx:       p.SpeedTx,
				RxTotal:       p.RxTotal,
				TxTotal:       p.TxTotal,
				QuotaBytes:    p.QuotaBytes,
				LastHandshake: hs,
				ExpiresAt:     p.ExpiresAt,
			}
			if hs > 0 {
				pj.AgeSeconds = now.Unix() - hs
				if pj.AgeSeconds < 0 {
					pj.AgeSeconds = 0
				}
			}
			pj.MonthUsed, _ = s.Store.MonthUsage(p.ID, ym)
			if pj.Online {
				ij.Online++
			}
			ij.Peers = append(ij.Peers, pj)
		}
		ij.RxTotal, ij.TxTotal, _ = s.Store.TotalsByInterface(ifc.ID)
		ij.Month, _ = s.Store.MonthTotalByInterface(ifc.ID, ym)
		out.Interfaces = append(out.Interfaces, ij)
	}

	w.Header().Set("Content-Type", "application/json")
	enc := json.NewEncoder(w)
	_ = enc.Encode(out)
}

func jsonError(w http.ResponseWriter, code int, msg string) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(code)
	_ = json.NewEncoder(w).Encode(map[string]string{"error": msg})
}
