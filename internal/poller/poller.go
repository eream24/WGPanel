// Package poller reads the kernel WireGuard counters periodically, converts
// them into persistent deltas (surviving interface restarts via reset
// detection) and enforces quota / expiry rules by *disabling* peers only.
// It never deletes anything.
package poller

import (
	"fmt"
	"sync"
	"sync/atomic"
	"time"

	"wgpanel/internal/apply"
	"wgpanel/internal/store"
	"wgpanel/internal/wg"
)

// Logger is the minimal logger interface.
type Logger interface {
	Printf(format string, args ...any)
}

type Poller struct {
	Store  *store.Store
	Runner *wg.Runner
	Apply  *apply.Applier
	Log    Logger

	mu       sync.Mutex
	interval time.Duration
	lastTick time.Time

	stop chan struct{}
	done chan struct{}
	once sync.Once

	run       sync.Mutex // serializes tick(): loop vs FinalPoll must never overlap
	lastPrune string
	noHeal    atomic.Bool // set for the shutdown poll: never bring interfaces up while stopping

	// lastPendingErr remembers the last reported apply-retry failure per
	// device so a persistently failing interface logs ONE line per new
	// error instead of one line per tick.
	lastPendingErr map[string]string
}

// New creates a poller with the given interval.
func New(st *store.Store, r *wg.Runner, ap *apply.Applier, interval time.Duration, log Logger) *Poller {
	return &Poller{
		Store:          st,
		Runner:         r,
		Apply:          ap,
		Log:            log,
		interval:       interval,
		lastTick:       time.Now(),
		stop:           make(chan struct{}),
		done:           make(chan struct{}),
		lastPendingErr: map[string]string{},
	}
}

// SetInterval changes the polling interval at runtime.
func (p *Poller) SetInterval(d time.Duration) {
	p.mu.Lock()
	p.interval = d
	p.mu.Unlock()
}

// Start runs the polling loop in a background goroutine.
func (p *Poller) Start() {
	go p.loop()
}

// FinalPoll runs one last collection (used on graceful shutdown to capture
// the traffic of the final interval before the container stops).
func (p *Poller) FinalPoll() {
	p.noHeal.Store(true) // shutting down: do not start bringing interfaces up
	p.tick(time.Now())
}

// Stop terminates the loop and waits for it.
func (p *Poller) Stop() {
	p.once.Do(func() { close(p.stop) })
	<-p.done
}

func (p *Poller) loop() {
	defer close(p.done)
	p.tick(time.Now())
	for {
		p.mu.Lock()
		iv := p.interval
		p.mu.Unlock()
		t := time.NewTimer(iv)
		select {
		case <-p.stop:
			t.Stop()
			return
		case now := <-t.C:
			p.tick(now)
		}
	}
}

func (p *Poller) tick(now time.Time) {
	p.run.Lock()
	defer p.run.Unlock()
	defer p.maybePrune(now)
	defer func() {
		if r := recover(); r != nil {
			p.Log.Printf("poller panic recovered: %v", r)
		}
		p.mu.Lock()
		p.lastTick = now
		p.mu.Unlock()
	}()

	p.mu.Lock()
	elapsed := now.Sub(p.lastTick)
	p.mu.Unlock()
	if elapsed <= 0 || elapsed > 10*time.Minute {
		elapsed = p.interval
	}
	secs := int64(elapsed.Seconds())
	if secs < 1 {
		secs = 1
	}

	ifcs, err := p.Store.ListInterfaces()
	if err != nil {
		p.Log.Printf("poller: list interfaces: %v", err)
		return
	}
	day := now.Format("2006-01-02")
	ym := now.Format("2006-01")

	type disableReq struct {
		peer   store.Peer
		reason string
	}
	var toDisable []disableReq
	var toEnable []store.Peer

	for i := range ifcs {
		ifc := &ifcs[i]
		if ifc.Enabled == 0 {
			continue
		}
		_, dumps, err := p.Runner.ShowDump(ifc.Device)
		if err != nil {
			p.Log.Printf("poller: dump %s: %v", ifc.Device, err)
			p.restoreVanishedDevice(ifc)
			continue
		}
		byPub := make(map[string]wg.PeerDump, len(dumps))
		for _, d := range dumps {
			byPub[d.PublicKey] = d
		}

		peers, err := p.Store.ListPeers(ifc.ID)
		if err != nil {
			p.Log.Printf("poller: peers %s: %v", ifc.Device, err)
			continue
		}

		for _, peer := range peers {
			// A peer that was disabled by the monthly quota comes back
			// automatically when a new calendar month starts (unless it
			// has expired meanwhile). Manually disabled peers never do.
			if peer.Enabled == 0 && peer.QuotaBytes > 0 {
				if mark, _ := p.Store.GetSetting(quotaMarkKey(peer.ID), ""); mark != "" && mark != ym {
					expired := false
					if peer.ExpiresAt != "" {
						if t, err := parseExpiry(peer.ExpiresAt); err == nil && now.After(t) {
							expired = true
						}
					}
					if !expired {
						toEnable = append(toEnable, peer)
					}
				}
			}
			d, present := byPub[peer.PublicKey]
			if !present {
				// Peer is not on the interface (disabled or kernel state changed).
				// Invalidate the raw baseline so the next sighting baselines itself.
				if peer.LastRxRaw != -1 || peer.LastTxRaw != -1 || peer.SpeedRx != 0 || peer.SpeedTx != 0 || peer.LiveRx != 0 || peer.LiveTx != 0 {
					if _, err := p.Store.DB.Exec(`UPDATE peers SET last_rx_raw=-1, last_tx_raw=-1,
                                                live_rx=0, live_tx=0, speed_rx=0, speed_tx=0 WHERE id=?`, peer.ID); err != nil {
						p.Log.Printf("poller: invalidate baseline peer %d: %v", peer.ID, err)
					}
				}
				continue
			}
			if !d.CountersOK {
				// Corrupted kernel counters (unparseable/negative rx or tx):
				// treat the sample as missing and KEEP the previous baseline.
				// Counting the zeros would make the next good sample book
				// the peer's WHOLE counter again — double-booked traffic.
				p.Log.Printf("poller: %s: corrupted counters for %s (rx=%d tx=%d) — sample skipped",
					ifc.Device, peer.Name, d.RxBytes, d.TxBytes)
				continue
			}

			drx, nrx := wg.Accumulate(peer.LastRxRaw, d.RxBytes)
			dtx, ntx := wg.Accumulate(peer.LastTxRaw, d.TxBytes)

			speedRx := drx / secs
			speedTx := dtx / secs

			_, err := p.Store.DB.Exec(`UPDATE peers SET
                                rx_total = rx_total + ?, tx_total = tx_total + ?,
                                last_rx_raw = ?, last_tx_raw = ?,
                                live_rx = ?, live_tx = ?,
                                speed_rx = ?, speed_tx = ?,
                                last_handshake = ?,
                                updated_at = strftime('%Y-%m-%dT%H:%M:%fZ','now')
                                WHERE id = ?`,
				drx, dtx, nrx, ntx, d.RxBytes, d.TxBytes, speedRx, speedTx, d.LastHandshake, peer.ID)
			if err != nil {
				p.Log.Printf("poller: update peer %d: %v", peer.ID, err)
				continue
			}
			if drx != 0 || dtx != 0 {
				if err := p.Store.UpsertTraffic(peer.ID, day, drx, dtx); err != nil {
					p.Log.Printf("poller: traffic upsert peer %d: %v", peer.ID, err)
				}
			}

			if peer.Enabled == 1 {
				if peer.QuotaBytes > 0 {
					used, err := p.Store.MonthUsage(peer.ID, ym)
					if err == nil && used >= peer.QuotaBytes {
						toDisable = append(toDisable, disableReq{peer: peer, reason: "monthly quota reached"})
						_ = p.Store.SetSetting(quotaMarkKey(peer.ID), ym)
						continue
					}
				}
				if peer.ExpiresAt != "" {
					if t, err := parseExpiry(peer.ExpiresAt); err == nil && now.After(t) {
						toDisable = append(toDisable, disableReq{peer: peer, reason: "expired"})
					}
				}
			}
		}
	}

	if len(toDisable) > 0 || len(toEnable) > 0 {
		touched := map[int64]bool{}
		for _, peer := range toEnable {
			if err := p.Store.SetPeerEnabled(peer.ID, true); err != nil {
				p.Log.Printf("poller: re-enable peer %d: %v", peer.ID, err)
				continue
			}
			_ = p.Store.SetSetting(quotaMarkKey(peer.ID), "")
			_, _ = p.Store.DB.Exec(`UPDATE peers SET last_rx_raw=-1, last_tx_raw=-1 WHERE id=?`, peer.ID)
			p.Store.InsertEvent("peer.enable.auto", peer.ID, peer.Name+" — new month, quota restored")
			p.Log.Printf("peer %s re-enabled: new month", peer.Name)
			touched[peer.InterfaceID] = true
		}
		for _, req := range toDisable {
			if err := p.Store.SetPeerEnabled(req.peer.ID, false); err != nil {
				p.Log.Printf("poller: disable peer %d: %v", req.peer.ID, err)
				continue
			}
			// remember WHY the peer is off, so a later renewal (new
			// expiry / higher quota) can bring it back automatically
			if req.reason == "expired" {
				_ = p.Store.SetSetting(expiryMarkKey(req.peer.ID), "1")
			}
			p.Store.InsertEvent("peer.disable.auto", req.peer.ID, req.peer.Name+" — "+req.reason)
			p.Log.Printf("peer %s auto-disabled: %s", req.peer.Name, req.reason)
			touched[req.peer.InterfaceID] = true
		}
		// Re-apply affected interfaces so the kernel drops the disabled peers.
		ifcs2, err := p.Store.ListInterfaces()
		if err == nil {
			anyChanged := false
			for i := range ifcs2 {
				ifc := &ifcs2[i]
				if !touched[ifc.ID] {
					continue
				}
				anyChanged = true
				if err := p.Apply.ReconcileInterface(ifc); err != nil {
					p.Log.Printf("poller: reconcile %s: %v", ifc.Device, err)
					_ = p.Apply.RecordSyncError(map[string]error{ifc.Device: err})
				}
			}
			if anyChanged {
				_ = p.Apply.RecordSyncError(nil)
			}
		}
	}

	// self-healing: retry whatever failed to sync before (transient exec
	// failures etc.). No-op when everything is in sync.
	p.applyPending()
}

// pendingRetryEvery is how often a FAILED reconcile is retried by the
// poller. One minute keeps the retry present but never hammering a broken
// environment (a burst of awg-quick spawns on an already resource-starved
// host is exactly what must not happen). Var so tests can shorten it.
var pendingRetryEvery = time.Minute

// applyPending retries interfaces whose last reconcile failed — the panel's
// self-healing loop. A transient fork/exec EAGAIN burst, a hiccuping
// awg-quick or a missing kernel module used to leave the kernel out of sync
// until the admin happened to click something again; now the panel converges
// on its own as soon as the environment recovers.
func (p *Poller) applyPending() {
	pending := p.Apply.PendingRetry(pendingRetryEvery)
	for _, ifc := range pending {
		err := p.Apply.ReconcileInterface(ifc)
		if err == nil {
			if last := p.lastPendingErr[ifc.Device]; last != "" {
				p.Log.Printf("apply retry: %s recovered — kernel config is in sync again", ifc.Device)
				delete(p.lastPendingErr, ifc.Device)
			}
			continue
		}
		msg := err.Error()
		if p.lastPendingErr[ifc.Device] != msg {
			p.Log.Printf("apply retry: %s failed: %v — will keep retrying every %s", ifc.Device, err, pendingRetryEvery)
			_ = p.Apply.RecordSyncError(map[string]error{ifc.Device: err})
			p.lastPendingErr[ifc.Device] = msg
		}
	}
}

func parseExpiry(s string) (time.Time, error) {
	layouts := []string{
		time.RFC3339Nano,
		time.RFC3339,
		"2006-01-02T15:04:05.000Z",
		"2006-01-02T15:04:05",
		"2006-01-02 15:04:05",
		"2006-01-02",
	}
	for _, l := range layouts {
		if t, err := time.Parse(l, s); err == nil {
			return t, nil
		}
	}
	return time.Time{}, fmt.Errorf("unparseable expiry: %s", s)
}

// quotaMarkKey is the settings key that remembers in which month a peer was
// disabled by its quota (empty = not quota-disabled).
func quotaMarkKey(peerID int64) string { return fmt.Sprintf("quota_off:%d", peerID) }

// expiryMarkKey is the settings key that remembers that a peer was disabled
// because it expired (empty = not expiry-disabled).
func expiryMarkKey(peerID int64) string { return fmt.Sprintf("expiry_off:%d", peerID) }

// ClearQuotaMark forgets a quota-disable marker (used when an admin enables
// or disables a peer by hand, so the monthly auto re-enable never overrides it).
func ClearQuotaMark(st *store.Store, peerID int64) { _ = st.SetSetting(quotaMarkKey(peerID), "") }

// AutoDisableState reports whether the peer is currently auto-disabled and
// why: "quota", "expiry" or "" (not auto-disabled / manually disabled).
func AutoDisableState(st *store.Store, peerID int64) string {
	if m, _ := st.GetSetting(expiryMarkKey(peerID), ""); m != "" {
		return "expiry"
	}
	if m, _ := st.GetSetting(quotaMarkKey(peerID), ""); m != "" {
		return "quota"
	}
	return ""
}

// ClearAutoDisableMarks forgets both auto-disable markers (admin took over:
// manual enable/disable or a renewal that re-enabled the peer).
func ClearAutoDisableMarks(st *store.Store, peerID int64) {
	_ = st.SetSetting(quotaMarkKey(peerID), "")
	_ = st.SetSetting(expiryMarkKey(peerID), "")
}

// maybePrune applies the "keep daily stats (days)" setting once per day.
// 0 (the default) keeps everything forever.
func (p *Poller) maybePrune(now time.Time) {
	day := now.Format("2006-01-02")
	if p.lastPrune == day {
		return
	}
	p.lastPrune = day
	keep, _ := p.Store.GetIntSetting(store.KeyKeepDailyDays, 0)
	if keep <= 0 {
		return
	}
	if keep > store.MaxKeepDailyDays {
		keep = store.MaxKeepDailyDays // defense vs. an overflowed legacy value
	}
	cutoff := now.AddDate(0, 0, -int(keep)).Format("2006-01-02")
	n, err := p.Store.PruneTrafficOlderThan(cutoff)
	if err != nil {
		p.Log.Printf("poller: prune: %v", err)
		return
	}
	if n > 0 {
		p.Store.InsertEvent("stats.prune", 0, fmt.Sprintf("removed %d daily rows older than %s", n, cutoff))
	}
}

// restoreVanishedDevice handles an ENABLED interface whose kernel device is gone
// while the panel is running (the userspace amneziawg-go daemon was OOM-killed,
// someone ran `ip link del`, the module was reloaded). Before this, only a FAILED
// apply was retried automatically; a device that disappeared AFTER a successful
// apply stayed down — all users disconnected — until an admin pressed Apply, while
// the poller kept logging "dump failed" every few seconds.
//
// The interface is queued with Apply.RequestReconcile, which reuses the existing
// pending/retry machinery (first attempt on this tick, then once a minute while it
// keeps failing, with the failure shown on the dashboard). Only a CONFIRMED absence
// (`ip link show` says no such device) triggers it, never a mere dump error, and
// never during the shutdown poll.
func (p *Poller) restoreVanishedDevice(ifc *store.Interface) {
	if p.Apply == nil || ifc.Enabled != 1 || p.noHeal.Load() {
		return
	}
	exists, err := p.Runner.DeviceExists(ifc.Device)
	if err != nil || exists {
		return // state unknown, or the device is there and only the dump failed
	}
	p.Log.Printf("poller: interface %s (enabled) has no kernel device — queueing a reconcile to bring it back", ifc.Device)
	p.Apply.RequestReconcile(ifc.ID)
}
