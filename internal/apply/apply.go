// Package apply regenerates interface config files from the database and
// reconciles the kernel state via `wg syncconf` / `awg syncconf`.
// syncconf changes peers without restarting the interface, so existing
// sessions of other users are never interrupted.
package apply

import (
        "fmt"
        "os"
        "path/filepath"
        "sync"
        "time"

        "wgpanel/internal/store"
        "wgpanel/internal/wg"
)

// Applier owns config generation and kernel reconciliation.
type Applier struct {
        Store  *store.Store
        Runner *wg.Runner
        Log    wg.Logger // optional; nil = silent

        // mu serializes kernel rebuilds: the poller and web handlers can both
        // call ReconcileInterface at the same moment — with per-user tc rules in
        // the mix, two racing syncconf + tc runs would tear down each other's
        // freshly built state.
        mu sync.Mutex

        // tc status: last speed-limit sync failures per device, rendered as a
        // badge next to the affected user (TCStatus). In-memory only — after a
        // restart the first reconcile re-syncs and re-populates it.
        tcMu     sync.Mutex
        tcStatus map[string]map[string]string

        // pending tracks the interfaces whose last reconcile FAILED. The
        // poller retries them (PendingRetry) until one succeeds, so a
        // transient failure (fork/exec EAGAIN burst, brief ip/awg-quick
        // hiccup, host module reload) can no longer leave the kernel out of
        // sync until the admin happens to click something — the panel now
        // converges on its own. In-memory only.
        pendingMu sync.Mutex
        pending   map[int64]bool
        pendingAt map[int64]time.Time
}

// markPending records the outcome of a reconcile attempt: a failure parks
// the interface for automatic retry, success clears it.
func (a *Applier) markPending(ifcID int64, err error) {
        a.pendingMu.Lock()
        defer a.pendingMu.Unlock()
        if a.pending == nil {
                a.pending = map[int64]bool{}
                a.pendingAt = map[int64]time.Time{}
        }
        if err == nil {
                delete(a.pending, ifcID)
                delete(a.pendingAt, ifcID)
                return
        }
        a.pending[ifcID] = true
        a.pendingAt[ifcID] = time.Now()
}

// RequestReconcile queues an interface for a reconcile on the poller's next
// pass WITHOUT waiting for the retry interval (used when the poller finds an
// enabled interface whose kernel device has vanished). If the interface is
// already queued (a retry is in progress) its schedule is left alone, so a
// persistent problem can never turn into a reconcile on every tick.
func (a *Applier) RequestReconcile(ifcID int64) {
        a.pendingMu.Lock()
        defer a.pendingMu.Unlock()
        if a.pending == nil {
                a.pending = map[int64]bool{}
                a.pendingAt = map[int64]time.Time{}
        }
        if a.pending[ifcID] {
                return
        }
        a.pending[ifcID] = true
        delete(a.pendingAt, ifcID) // no timestamp: the next PendingRetry hands it out at once
}

// PendingRetry returns the interfaces that still need a successful reconcile,
// but at most one candidate per minEvery window: every returned interface
// has its retry timestamp refreshed BEFORE the caller works on it, so a
// slow or repeatedly failing retry can never be re-picked on every tick.
func (a *Applier) PendingRetry(minEvery time.Duration) []*store.Interface {
        a.pendingMu.Lock()
        now := time.Now()
        var ids []int64
        for id := range a.pending {
                if at, ok := a.pendingAt[id]; ok && now.Sub(at) < minEvery {
                        continue
                }
                a.pendingAt[id] = now
                ids = append(ids, id)
        }
        a.pendingMu.Unlock()
        if len(ids) == 0 {
                return nil
        }
        var out []*store.Interface
        for _, id := range ids {
                ifc, err := a.Store.GetInterface(id)
                if err != nil || ifc == nil {
                        // interface was deleted meanwhile (GetInterface returns
                        // nil,nil for a missing row) — nothing to retry
                        a.markPending(id, nil)
                        continue
                }
                out = append(out, ifc)
        }
        return out
}

func toWGInterface(i *store.Interface, awg3Capable bool) wg.Interface {
        return wg.Interface{
                Name:       i.Name,
                Device:     i.Device,
                ListenPort: i.ListenPort,
                PrivateKey: i.PrivateKey,
                PublicKey:  i.PublicKey,
                Address:    i.Address,
                AddressV6:  i.AddressV6,
                IPv4CIDR:   i.IPv4CIDR,
                MTU:        i.MTU,
                IsAWG:      i.IsAWG == 1,
                AWG: wg.AWGParams{
                        Jc: i.Jc, Jmin: i.Jmin, Jmax: i.Jmax,
                        S1: i.S1, S2: i.S2, S3: i.S3, S4: i.S4,
                        H1: i.H1, H2: i.H2, H3: i.H3, H4: i.H4,
                        I1: i.I1, I2: i.I2, I3: i.I3, I4: i.I4, I5: i.I5,
                        AWG3: wg.AWG3Params{
                                Hpk:              i.Hpk,
                                Cpad:             i.Cpad,
                                RekeyAfterTime:   i.RekeyAfterTime,
                                RekeyTimeout:     i.RekeyTimeout,
                                RejectAfterTime:  i.RejectAfterTime,
                                KeepaliveTimeout: i.KeepaliveTimeout,
                                MaxHsAttempts:    i.MaxHsAttempts,
                                RandTrailers:     i.RandTrailers == 1,
                                NoCookies:        i.NoCookies == 1,
                        },
                },
                AWG3Capable: awg3Capable,
                PreUp:       i.PreUp,
                PostUp:      i.PostUp,
                PreDown:     i.PreDown,
                PostDown:    i.PostDown,
        }
}

func toWGPeers(peers []store.Peer) []wg.PeerConf {
        out := make([]wg.PeerConf, 0, len(peers))
        for i := range peers {
                p := &peers[i]
                // p.Endpoint is deliberately NOT passed: it is a client-side
                // setting (see PeerConf doc in internal/wg/conf.go).
                out = append(out, wg.PeerConf{
                        Name:         p.Name,
                        ID:           p.ID,
                        PublicKey:    p.PublicKey,
                        PresharedKey: p.PresharedKey,
                        AllowedIPs:   p.AllowedIPs,
                        Keepalive:    p.Keepalive,
                })
        }
        return out
}

// maxTcRules bounds the per-user rule sequence numbers so every generated
// tc classid and handle stays inside the 16-bit fields tc accepts
// (see tcClassID/tcFqHandle in package wg). 0x7000 rules leave plenty of
// headroom: class 1:8000 and handle f000: at the extreme.
const maxTcRules = 0x7000

// speedLimits collects the per-user tc shaping rules of enabled peers.
// speedLimits builds the tc rule set for the enabled peers.
//
// hasV6 says whether the interface really carries IPv6. wg-easy stores an
// ipv6_address for EVERY client — even with DISABLE_IPV6 — so imported users
// always have one. Installing an IPv6 filter on an IPv4-only host fails and,
// because it is the LAST step of a rule, the user showed "limit failed" even
// though the IPv4 limit was already live (and the whole tc tree was rebuilt
// on every reconcile). Without interface IPv6 there is nothing to shape.
func speedLimits(peers []store.Peer, hasV6 bool) []wg.TcLimit {
        out := make([]wg.TcLimit, 0, len(peers))
        seq := 0
        for i := range peers {
                p := &peers[i]
                if p.SpeedMbps <= 0 || p.IPv4Address == "" {
                        continue
                }
                v6 := ""
                if hasV6 {
                        v6 = p.IPv6Address
                }
                if seq >= maxTcRules {
                        // Unreachable in practice (28,672 limited users) — the
                        // remaining users stay unlimited instead of producing
                        // handles tc would reject.
                        break
                }
                seq++
                out = append(out, wg.TcLimit{
                        IPv4:  p.IPv4Address,
                        IPv6:  v6,
                        Mbps:  p.SpeedMbps,
                        SeqNo: seq,
                })
        }
        return out
}

// writeAtomic writes content to path via a temp file + rename.
func writeAtomic(path, content string, perm os.FileMode) error {
        dir := filepath.Dir(path)
        tmp, err := os.CreateTemp(dir, ".wgpanel-tmp-*")
        if err != nil {
                return err
        }
        name := tmp.Name()
        if _, err := tmp.WriteString(content); err != nil {
                tmp.Close()
                os.Remove(name)
                return err
        }
        if err := tmp.Close(); err != nil {
                os.Remove(name)
                return err
        }
        if err := os.Chmod(name, perm); err != nil {
                os.Remove(name)
                return err
        }
        if err := os.Rename(name, path); err != nil {
                os.Remove(name)
                return err
        }
        return nil
}

// ReconcileInterface regenerates <device>.conf and syncs the kernel.
// A failure parks the interface in the pending set for the poller's
// automatic retry (see markPending). A nil interface is a programming
// error: it is rejected here instead of panicking deep inside reconcile.
func (a *Applier) ReconcileInterface(ifc *store.Interface) error {
        if ifc == nil {
                return fmt.Errorf("reconcile: interface is nil")
        }
        a.mu.Lock()
        err := a.reconcile(ifc)
        a.mu.Unlock()
        a.markPending(ifc.ID, err)
        return err
}

// reconcile is the unlocked body of ReconcileInterface (callers that already
// hold a.mu, e.g. BringUpAll, use it directly).
func (a *Applier) reconcile(ifc *store.Interface) error {
        if ifc == nil {
                return fmt.Errorf("reconcile: interface is nil")
        }
        if ifc.Enabled == 0 {
                return nil
        }
        peers, err := a.Store.ListPeers(ifc.ID)
        if err != nil {
                return err
        }
        var enabled []store.Peer
        for _, p := range peers {
                if p.Enabled == 1 {
                        enabled = append(enabled, p)
                }
        }
        awg3, _ := a.Runner.AWG3Support()
        conf := wg.GenerateFullConf(toWGInterface(ifc, awg3), toWGPeers(enabled))
        confPath := filepath.Join(a.Runner.DataDir, ifc.Device+".conf")
        if err := writeAtomic(confPath, conf, 0o600); err != nil {
                return fmt.Errorf("write %s: %w", confPath, err)
        }
        // Keep the bare-name alias (awg-quick up wg0) in sync even if the kernel
        // step below fails — it is what makes manual debugging inside the
        // container possible.
        a.syncQuickAlias(ifc, confPath)

        exists, err := a.Runner.DeviceExists(ifc.Device)
        if err != nil {
                // Unknown kernel state — do NOT attempt a 'quick up' on top of
                // it (that was the v1.4 cascade: exec failure read as "device
                // missing" → quick up → second exec failure → misleading
                // banner). The pending-retry reconciles once the environment
                // recovers.
                return fmt.Errorf("device %s: %w — kernel state unknown, no quick up attempted; the panel retries the sync automatically", ifc.Device, err)
        }
        if !exists {
                if err := a.Runner.QuickUp(ifc.Device, confPath); err != nil {
                        return fmt.Errorf("%s up %s: %w", "quick", ifc.Device, err)
                }
                a.applySpeedLimits(ifc, enabled)
                return nil
        }

        // The device is present but might not be a WireGuard/AmneziaWG device
        // (e.g. the container's eth0 if the kernel device name is wrong).
        // syncconf on such a device fails with "Protocol not supported".
        iswg, err := a.Runner.IsWGDevice(ifc.Device)
        if err != nil {
                return fmt.Errorf("probe device %s: %w", ifc.Device, err)
        }
        if !iswg {
                return fmt.Errorf("device %s exists but is not a WireGuard/AmneziaWG interface — check the device name of this interface", ifc.Device)
        }

        stripped := wg.GenerateStrippedConf(toWGInterface(ifc, awg3), toWGPeers(enabled))
        tmp, cleanup, err := wg.WriteTempConf(stripped)
        if err != nil {
                return err
        }
        defer cleanup()
        if err := a.Runner.SyncConf(ifc.Device, tmp); err != nil {
                return fmt.Errorf("syncconf %s: %w", ifc.Device, err)
        }
        a.applySpeedLimits(ifc, enabled)
        return nil
}

// applySpeedLimits pushes per-user tc rules; a failure here must not fail
// the whole reconcile — the tunnel keeps working, only the limits are
// missing. Failures are logged loudly, recorded for the per-user UI badge
// (TCStatus) and written to the event log when they first appear.
func (a *Applier) applySpeedLimits(ifc *store.Interface, enabled []store.Peer) {
        res := a.Runner.ApplySpeedLimits(ifc.Device, speedLimits(enabled, ifc.AddressV6 != ""))
        if res.Clean() {
                a.setTCStatus(ifc.Device, nil)
                return
        }
        status := map[string]string{}
        for ip, e := range res.UserErr {
                status[ip] = e
        }
        if res.TreeErr != "" {
                status[""] = res.TreeErr
        }
        // setTCStatus reports whether the status CHANGED: warn / record an event only
        // then. A persistent failure used to log the same warning on every reconcile.
        if a.setTCStatus(ifc.Device, status) {
                for ip, e := range res.UserErr {
                        a.warnf("speed limit for %s on %s: %s", ip, ifc.Device, e)
                }
                if res.TreeErr != "" {
                        a.warnf("speed limits on %s: %s", ifc.Device, res.TreeErr)
                }
                a.Store.InsertEvent("tc.fail", 0, fmt.Sprintf("speed limits on %s: %d user(s) not limited — see the warning badges on the dashboard", ifc.Device, len(status)))
        }
}

// setTCStatus records the current per-user tc failures of a device
// (nil = all limits applied). It returns true when the status CHANGED, so
// the event log records a failure once — not on every retry of the same one.
func (a *Applier) setTCStatus(device string, status map[string]string) bool {
        a.tcMu.Lock()
        defer a.tcMu.Unlock()
        if a.tcStatus == nil {
                a.tcStatus = map[string]map[string]string{}
        }
        changed := !tcStatusEqual(a.tcStatus[device], status)
        if len(status) == 0 {
                delete(a.tcStatus, device)
        } else {
                a.tcStatus[device] = status
        }
        return changed
}

// TCStatus returns a copy of the current tc failures of a device.
// Key: tunnel IPv4 of the user; the empty key marks a whole-tree failure
// (affects every limited user). nil = all limits are applied.
func (a *Applier) TCStatus(device string) map[string]string {
        a.tcMu.Lock()
        defer a.tcMu.Unlock()
        if a.tcStatus == nil {
                return nil
        }
        st := a.tcStatus[device]
        if len(st) == 0 {
                return nil
        }
        out := make(map[string]string, len(st))
        for k, v := range st {
                out[k] = v
        }
        return out
}

func tcStatusEqual(a, b map[string]string) bool {
        if len(a) != len(b) {
                return false
        }
        for k, v := range a {
                if b[k] != v {
                        return false
                }
        }
        return true
}

// DownInterface brings an interface down (device stays configured in DB).
func (a *Applier) DownInterface(ifc *store.Interface) error {
        if ifc == nil {
                return fmt.Errorf("down: interface is nil")
        }
        a.mu.Lock()
        defer a.mu.Unlock()
        return a.downInterfaceLocked(ifc)
}

// downInterfaceLocked is the body of DownInterface for callers that already
// hold a.mu.
func (a *Applier) downInterfaceLocked(ifc *store.Interface) error {
        exists, err := a.Runner.DeviceExists(ifc.Device)
        if err != nil {
                return fmt.Errorf("cannot bring %s down: %w", ifc.Device, err)
        }
        if exists {
                confPath := filepath.Join(a.Runner.DataDir, ifc.Device+".conf")
                if _, err := os.Stat(confPath); err != nil {
                        return fmt.Errorf("cannot bring %s down: %s is missing (the quick script needs the config file the device was brought up with)", ifc.Device, confPath)
                }
                return a.Runner.QuickDown(ifc.Device, confPath)
        }
        return nil
}

// RestartInterface brings the device fully down and up again. Unlike
// syncconf — which can only add/remove peers — a restart makes Address,
// MTU and the Pre/PostUp/Down hooks take effect, because those are applied
// by wg-quick/awg-quick during up. Connected users are interrupted for a
// moment; that is the point of the button.
func (a *Applier) RestartInterface(ifc *store.Interface) error {
        if ifc == nil {
                return fmt.Errorf("restart: interface is nil")
        }
        a.mu.Lock()
        exists, err := a.Runner.DeviceExists(ifc.Device)
        if err != nil {
                a.mu.Unlock()
                return fmt.Errorf("cannot restart %s: %w", ifc.Device, err)
        }
        if exists {
                if err := a.downInterfaceLocked(ifc); err != nil {
                        // The quick script refused (most commonly: its config
                        // file is gone). Force-remove the device so the up can
                        // rebuild it cleanly; without this the QuickUp below
                        // would fail with "already exists" forever.
                        a.warnf("quick down %s failed (%v) — removing the device directly", ifc.Device, err)
                        if derr := a.Runner.DeleteDevice(ifc.Device); derr != nil {
                                a.mu.Unlock()
                                return fmt.Errorf("down %s: %v (and %v)", ifc.Device, err, derr)
                        }
                }
        }
        err = a.reconcile(ifc)
        a.mu.Unlock()
        // A half-done restart (down ok, up failed) leaves the interface DOWN:
        // park it for the poller's automatic retry so a transient failure
        // cannot leave users without a tunnel until someone clicks again.
        a.markPending(ifc.ID, err)
        return err
}

// syncQuickAlias keeps the compatibility symlink that lets admins run
// wg-quick / awg-quick with the bare interface name inside the container
// (awg-quick up wg0, awg-quick down wg0, awg-quick show wg0).
func (a *Applier) syncQuickAlias(ifc *store.Interface, confPath string) {
        if a.Runner.Mock {
                return
        }
        dir := a.Runner.QuickSearchDir()
        changed, err := ensureQuickAlias(dir, ifc.Device, confPath)
        if err != nil {
                a.warnf("quick alias: %v", err)
                return
        }
        if changed {
                tool := "wg"
                if a.Runner.AWG {
                        tool = "awg"
                }
                a.warnf("quick alias: %s -> %s (bare-name %s-quick commands now work)",
                        filepath.Join(dir, ifc.Device+".conf"), confPath, tool)
        }
}

func (a *Applier) warnf(format string, args ...any) {
        if a.Log != nil {
                a.Log.Printf(format, args...)
        }
}

// BringUpAll reconciles every enabled interface. It returns the device names
// that failed plus the corresponding errors.
func (a *Applier) BringUpAll() (map[string]error, error) {
        a.mu.Lock()
        defer a.mu.Unlock()
        ifcs, err := a.Store.ListInterfaces()
        if err != nil {
                return nil, err
        }
        fails := map[string]error{}
        for i := range ifcs {
                ifc := &ifcs[i]
                if ifc.Enabled == 0 {
                        continue
                }
                if err := a.reconcile(ifc); err != nil {
                        fails[ifc.Device] = err
                        a.markPending(ifc.ID, err)
                }
        }
        return fails, nil
}

// RecordSyncError stores the last sync outcome for the dashboard banner.
func (a *Applier) RecordSyncError(devices map[string]error) error {
        if len(devices) == 0 {
                _ = a.Store.SetSetting(store.KeyLastSyncError, "")
                _ = a.Store.SetSetting(store.KeyLastSyncAt, fmt.Sprintf("%d", timeNowUnix()))
                return nil
        }
        msg := ""
        for dev, err := range devices {
                msg += dev + ": " + err.Error() + "; "
        }
        _ = a.Store.SetSetting(store.KeyLastSyncError, msg)
        _ = a.Store.SetSetting(store.KeyLastSyncAt, fmt.Sprintf("%d", timeNowUnix()))
        return fmt.Errorf("%s", msg)
}
