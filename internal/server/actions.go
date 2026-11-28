package server

import (
        "fmt"
        "math"
        "net"
        "net/http"
        "os"
        "strconv"
        "strings"
        "time"

        "wgpanel/internal/auth"
        "wgpanel/internal/poller"
        "wgpanel/internal/store"
        "wgpanel/internal/wg"
)

func redirectSame(w http.ResponseWriter, r *http.Request, ok, err string, warn ...string) {
        base := "/"
        // "back" can arrive as a form field (POST) or a query param
        if v := safeBack(r.FormValue("back")); v != "" {
                base = v
        } else if v := safeBack(r.URL.Query().Get("back")); v != "" {
                base = v
        }
        sep := "?"
        if strings.Contains(base, "?") {
                sep = "&"
        }
        if len(warn) > 0 && warn[0] != "" {
                base += sep + "warn=" + urlQueryEscape(warn[0])
                sep = "&"
        }
        if ok != "" {
                http.Redirect(w, r, base+sep+"ok="+ok, http.StatusFound)
                return
        }
        http.Redirect(w, r, base+sep+"err="+urlQueryEscape(err), http.StatusFound)
}

// urlQueryEscape keeps the redirect URL small and single-line: the flash
// message rides in a query parameter, so control characters and oversized
// payloads are stripped.
func urlQueryEscape(s string) string {
        s = strings.Map(func(r rune) rune {
                if r == '\n' || r == '\r' || r == '\t' {
                        return ' '
                }
                return r
        }, s)
        if len(s) > 300 {
                s = s[:300]
        }
        return urlEscape(s)
}

// urlEscape is net/url.QueryEscape without importing net/url here (the
// server package keeps its imports tiny).
func urlEscape(s string) string {
        // see net/url.shouldEscape for the query component
        const hex = "0123456789ABCDEF"
        var b strings.Builder
        for i := 0; i < len(s); i++ {
                c := s[i]
                if c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' ||
                        c == '-' || c == '_' || c == '.' || c == '~' {
                        b.WriteByte(c)
                        continue
                }
                b.WriteByte('%')
                b.WriteByte(hex[c>>4])
                b.WriteByte(hex[c&0xF])
        }
        return b.String()
}

func formGBToBytes(v string) (int64, error) {
        v = strings.TrimSpace(v)
        if v == "" {
                return 0, nil // unlimited
        }
        f, err := strconv.ParseFloat(v, 64)
        if err != nil || math.IsNaN(f) || math.IsInf(f, 0) || f < 0 || f > 1e6 {
                // NaN/Inf passed the old f<0 check and the int64 conversion
                // turned 1e30 GB into -9223372036854775808 — a "quota" nobody
                // asked for. Anything beyond 1e6 GB (1 PB) is not a plan,
                // it is a typo.
                return 0, fmt.Errorf("bad quota")
        }
        return int64(f * 1024 * 1024 * 1024), nil
}

// formSpeedMbps parses the per-user speed limit field. Empty = unlimited (0).
func formSpeedMbps(v string) (int, error) {
        v = strings.TrimSpace(v)
        if v == "" {
                return 0, nil
        }
        n, err := strconv.Atoi(v)
        if err != nil || n < 0 || n > 100000 {
                return 0, fmt.Errorf("bad speed limit")
        }
        return n, nil
}

func formDateToRFC3339(v string) (string, error) {
        v = strings.TrimSpace(v)
        if v == "" {
                return "", nil
        }
        // Parse the date in the CONTAINER's local time (TZ env, e.g. Asia/Tehran),
        // not UTC — this keeps expiry consistent with the daily traffic buckets
        // and the monthly quota window, which also use local time.
        t, err := time.ParseInLocation("2006-01-02", v, time.Local)
        if err != nil {
                return "", fmt.Errorf("bad date")
        }
        // expiry at end of day (23:59:59 local)
        return t.Add(24*time.Hour - time.Second).UTC().Format("2006-01-02T15:04:05Z"), nil
}

// ---- peer create ----

func (s *Server) handlePeerCreate(w http.ResponseWriter, r *http.Request) {
        common := s.common(r, "Dashboard")
        ifc, err := s.Store.GetInterface(common.CurID)
        if err != nil || ifc == nil {
                http.Error(w, "no interface", http.StatusBadRequest)
                return
        }
        name := strings.TrimSpace(r.FormValue("name"))
        if name == "" || len(name) > 64 {
                redirectSame(w, r, "", "invalid")
                return
        }
        quota, err := formGBToBytes(r.FormValue("quota_gb"))
        if err != nil {
                redirectSame(w, r, "", "invalid")
                return
        }
        speed, err := formSpeedMbps(r.FormValue("speed_mbps"))
        if err != nil {
                redirectSame(w, r, "", "invalid")
                return
        }
        expires, err := formDateToRFC3339(r.FormValue("expires"))
        if err != nil {
                redirectSame(w, r, "", "invalid")
                return
        }

        priv := strings.TrimSpace(r.FormValue("private_key"))
        if priv == "" {
                priv, err = wg.GeneratePrivateKey()
                if err != nil {
                        http.Error(w, err.Error(), http.StatusInternalServerError)
                        return
                }
        } else if !wg.ValidKeyB64(priv) {
                redirectSame(w, r, "", "invalid")
                return
        }
        pub, err := wg.PublicKeyFromPrivate(priv)
        if err != nil {
                redirectSame(w, r, "", "invalid")
                return
        }
        if existing, _ := s.Store.GetPeerByPub(pub); existing != nil {
                redirectSame(w, r, "", "dup")
                return
        }

        // Preshared key: opt-in checkbox on the create form, generated
        // server-side (32 random bytes, same as `wg genpsk`).
        psk := ""
        if r.FormValue("psk") != "" {
                psk, err = wg.GeneratePSK()
                if err != nil {
                        http.Error(w, err.Error(), http.StatusInternalServerError)
                        return
                }
        }

        ip, err := s.Store.NextFreeIPv4(ifc.ID, ifc.IPv4CIDR, ifc.Address)
        if err != nil {
                redirectSame(w, r, "", "invalid")
                return
        }

        clientAllowed := strings.TrimSpace(r.FormValue("client_allowed_ips"))
        if clientAllowed == "" {
                clientAllowed, _ = s.Store.GetSetting(store.KeyClientAllowedIPs, "0.0.0.0/0")
        }
        dns := strings.TrimSpace(r.FormValue("dns"))
        if dns == "" {
                dns, _ = s.Store.GetSetting(store.KeyClientDNS, "")
        }
        keepalive := atoiDefault(r.FormValue("keepalive"), 0)
        if keepalive == 0 {
                keepalive64, _ := s.Store.GetIntSetting(store.KeyClientKeepalive, 0)
                keepalive = int(keepalive64)
        }
        mtu := atoiDefault(r.FormValue("mtu"), 0)
        endpointIn := strings.TrimSpace(r.FormValue("endpoint"))
        if !validPeerNetFields(clientAllowed, dns, endpointIn, keepalive, mtu) ||
                !noLineBreaks(r.FormValue("i1"), r.FormValue("i2"), r.FormValue("i3"), r.FormValue("i4"), r.FormValue("i5")) {
                redirectSame(w, r, "", "invalid")
                return
        }

        p := &store.Peer{
                InterfaceID:      ifc.ID,
                Name:             name,
                PublicKey:        pub,
                PrivateKey:       priv,
                PresharedKey:     psk,
                AllowedIPs:       ip,
                ClientAllowedIPs: clientAllowed,
                IPv4Address:      strings.TrimSuffix(ip, "/32"),
                Endpoint:         strings.TrimSpace(r.FormValue("endpoint")),
                Dns:              dns,
                Keepalive:        keepalive,
                MTU:              mtu,
                Enabled:          1,
                ExpiresAt:        expires,
                QuotaBytes:       quota,
                SpeedMbps:        speed,
                Notes:            strings.TrimSpace(r.FormValue("notes")),
                LastRxRaw:        -1,
                LastTxRaw:        -1,
        }
        if ifc.IsAWG == 1 {
                p.Jc = atoiDefault(r.FormValue("jc"), 0)
                p.Jmin = atoiDefault(r.FormValue("jmin"), 0)
                p.Jmax = atoiDefault(r.FormValue("jmax"), 0)
                p.I1 = strings.TrimSpace(r.FormValue("i1"))
                p.I2 = strings.TrimSpace(r.FormValue("i2"))
                p.I3 = strings.TrimSpace(r.FormValue("i3"))
                p.I4 = strings.TrimSpace(r.FormValue("i4"))
                p.I5 = strings.TrimSpace(r.FormValue("i5"))
                if msgs := validateAWGClientOverride(ifc, p.Jc, p.Jmin, p.Jmax, p.I1, p.I2, p.I3, p.I4, p.I5); len(msgs) > 0 {
                        redirectSame(w, r, "", awgErrorsToFlash(msgs))
                        return
                }
        }

        newID, err := s.Store.CreatePeer(p)
        if err != nil {
                s.Log.Printf("create peer: %v", err)
                redirectSame(w, r, "", "dup")
                return
        }
        p.ID = newID
        s.Store.InsertEvent("peer.create", p.ID, p.Name+" — "+ip)
        redirectAfterApply(w, r, s, ifc, "created")
}

// redirectAfterApply reconciles the interface and redirects with proper flash.
// Optional warn text rides along as a non-fatal flash (e.g. the /0 warning).
func redirectAfterApply(w http.ResponseWriter, r *http.Request, s *Server, ifc *store.Interface, ok string, warn ...string) {
        if err := s.Apply.ReconcileInterface(ifc); err != nil {
                _ = s.Apply.RecordSyncError(map[string]error{ifc.Device: err})
                s.Log.Printf("apply after change: %v", err)
                redirectSame(w, r, "", "apply")
                return
        }
        _ = s.Apply.RecordSyncError(nil)
        redirectSame(w, r, ok, "", warn...)
}

func atoiDefault(s string, def int) int {
        s = strings.TrimSpace(s)
        if s == "" {
                return def
        }
        n, err := strconv.Atoi(s)
        if err != nil {
                return def
        }
        return n
}

// ---- peer edit ----

func (s *Server) handlePeerEdit(w http.ResponseWriter, r *http.Request) {
        p, ifc, status, err := s.loadPeer(r)
        if err != nil {
                http.Error(w, err.Error(), status)
                return
        }
        name := strings.TrimSpace(r.FormValue("name"))
        if name == "" || len(name) > 64 {
                redirectSame(w, r, "", "invalid")
                return
        }
        quota, err := formGBToBytes(r.FormValue("quota_gb"))
        if err != nil {
                redirectSame(w, r, "", "invalid")
                return
        }
        speed, err := formSpeedMbps(r.FormValue("speed_mbps"))
        if err != nil {
                redirectSame(w, r, "", "invalid")
                return
        }
        expires, err := formDateToRFC3339(r.FormValue("expires"))
        if err != nil {
                redirectSame(w, r, "", "invalid")
                return
        }
        allowed := strings.TrimSpace(r.FormValue("allowed_ips"))
        if allowed == "" {
                allowed = p.AllowedIPs
        }

        p.Name = name
        p.QuotaBytes = quota
        p.ExpiresAt = expires
        p.SpeedMbps = speed
        p.Notes = strings.TrimSpace(r.FormValue("notes"))
        p.AllowedIPs = allowed
        p.ClientAllowedIPs = strings.TrimSpace(r.FormValue("client_allowed_ips")) // "" = use the global default
        p.Endpoint = strings.TrimSpace(r.FormValue("endpoint"))
        p.Dns = strings.TrimSpace(r.FormValue("dns"))
        p.Keepalive = atoiDefault(r.FormValue("keepalive"), 0)
        p.MTU = atoiDefault(r.FormValue("mtu"), 0)
        if ifc.IsAWG == 1 {
                p.Jc = atoiDefault(r.FormValue("jc"), 0)
                p.Jmin = atoiDefault(r.FormValue("jmin"), 0)
                p.Jmax = atoiDefault(r.FormValue("jmax"), 0)
                p.I1 = strings.TrimSpace(r.FormValue("i1"))
                p.I2 = strings.TrimSpace(r.FormValue("i2"))
                p.I3 = strings.TrimSpace(r.FormValue("i3"))
                p.I4 = strings.TrimSpace(r.FormValue("i4"))
                p.I5 = strings.TrimSpace(r.FormValue("i5"))
        }
        if !validCIDRList(p.AllowedIPs) || !validPeerNetFields(p.ClientAllowedIPs, p.Dns, p.Endpoint, p.Keepalive, p.MTU) ||
                !noLineBreaks(p.I1, p.I2, p.I3, p.I4, p.I5) {
                redirectSame(w, r, "", "invalid")
                return
        }
        // Cryptokey-routing safety: a peer claiming another user's address
        // silently disconnects that user (the kernel gives an ambiguous prefix
        // to the LAST peer in the list), and a peer without its own address in
        // the list cannot send any packet at all.
        others, _ := s.Store.ListPeers(ifc.ID)
        allowedWarns, allowedErr := checkPeerAllowedIPs(p, ifc, others)
        if allowedErr != nil {
                redirectSame(w, r, "", allowedErr.Error())
                return
        }
        if ifc.IsAWG == 1 {
                if msgs := validateAWGClientOverride(ifc, p.Jc, p.Jmin, p.Jmax, p.I1, p.I2, p.I3, p.I4, p.I5); len(msgs) > 0 {
                        redirectSame(w, r, "", awgErrorsToFlash(msgs))
                        return
                }
        }
        if err := s.Store.UpdatePeerEditable(p); err != nil {
                http.Error(w, err.Error(), http.StatusInternalServerError)
                return
        }

        // Preshared key maintenance: "generate" issues a fresh 256-bit PSK,
        // "remove" clears it, anything else (incl. empty) leaves it untouched.
        switch pskMode := r.FormValue("psk_mode"); pskMode {
        case "generate", "remove":
                psk := ""
                if pskMode == "generate" {
                        psk, err = wg.GeneratePSK()
                        if err != nil {
                                http.Error(w, err.Error(), http.StatusInternalServerError)
                                return
                        }
                }
                if err := s.Store.SetPeerPresharedKey(p.ID, psk); err != nil {
                        http.Error(w, err.Error(), http.StatusInternalServerError)
                        return
                }
                p.PresharedKey = psk
                s.Store.InsertEvent("peer.psk", p.ID, p.Name+" — preshared key "+pskMode+"d")
        }

        // Renewal auto re-enable: if the peer is currently OFF because the
        // poller auto-disabled it (expired / quota), and the renewal removed
        // that cause, bring it back without a manual "Enable" click.
        // Manually disabled peers are NEVER touched (no marker exists).
        if p.Enabled == 0 {
                if renewed := s.maybeRenewEnable(p); renewed {
                        if err := s.Store.SetPeerEnabled(p.ID, true); err != nil {
                                http.Error(w, err.Error(), http.StatusInternalServerError)
                                return
                        }
                        p.Enabled = 1
                        poller.ClearAutoDisableMarks(s.Store, p.ID)
                        _, _ = s.Store.DB.Exec(`UPDATE peers SET last_rx_raw=-1, last_tx_raw=-1 WHERE id=?`, p.ID)
                        s.Store.InsertEvent("peer.enable.renewal", p.ID, p.Name+" — renewed, auto re-enabled")
                }
        }

        s.Store.InsertEvent("peer.edit", p.ID, p.Name)
        redirectAfterApply(w, r, s, ifc, "updated", strings.Join(allowedWarns, "; "))
}

// maybeRenewEnable decides whether saving the edit form removed the cause of
// an earlier AUTO-disable (expiry reached / monthly quota hit). It only fires
// for peers that carry an auto-disable marker; manual disables are untouched.
func (s *Server) maybeRenewEnable(p *store.Peer) bool {
        switch poller.AutoDisableState(s.Store, p.ID) {
        case "expiry":
                // expiry removed entirely or pushed into the future
                if p.ExpiresAt == "" {
                        return true
                }
                if t, err := time.Parse(time.RFC3339, p.ExpiresAt); err == nil && time.Now().Before(t) {
                        return true
                }
        case "quota":
                if p.QuotaBytes == 0 {
                        // The admin REMOVED the quota entirely — the cause of the
                        // disable is gone, so the peer comes back. (Previously only
                        // a raised-but-still-existing quota re-enabled; removing
                        // the quota left the user disabled forever.)
                        return true
                }
                // quota raised above the current month usage
                ym := time.Now().Format("2006-01")
                used, err := s.Store.MonthUsage(p.ID, ym)
                if err == nil && used < p.QuotaBytes {
                        return true
                }
        }
        return false
}

// ---- enable / disable ----

func (s *Server) handlePeerEnable(enable bool) http.HandlerFunc {
        return func(w http.ResponseWriter, r *http.Request) {
                p, ifc, status, err := s.loadPeer(r)
                if err != nil {
                        http.Error(w, err.Error(), status)
                        return
                }
                if err := s.Store.SetPeerEnabled(p.ID, enable); err != nil {
                        http.Error(w, err.Error(), http.StatusInternalServerError)
                        return
                }
                // manual action overrides every auto-disable marker
                poller.ClearAutoDisableMarks(s.Store, p.ID)
                // invalidate counters baseline; kernel state will be re-synced
                if enable {
                        _, _ = s.Store.DB.Exec(`UPDATE peers SET last_rx_raw=-1, last_tx_raw=-1 WHERE id=?`, p.ID)
                        s.Store.InsertEvent("peer.enable", p.ID, p.Name)
                } else {
                        s.Store.InsertEvent("peer.disable.manual", p.ID, p.Name)
                }
                if enable {
                        redirectAfterApply(w, r, s, ifc, "enabled")
                } else {
                        redirectAfterApply(w, r, s, ifc, "disabled")
                }
        }
}

// ---- delete (admin only, explicit) ----

func (s *Server) handlePeerDelete(w http.ResponseWriter, r *http.Request) {
        p, ifc, status, err := s.loadPeer(r)
        if err != nil {
                http.Error(w, err.Error(), status)
                return
        }
        if err := s.Store.DeletePeer(p.ID); err != nil {
                http.Error(w, err.Error(), http.StatusInternalServerError)
                return
        }
        poller.ClearAutoDisableMarks(s.Store, p.ID) // drop leftover markers
        s.Store.InsertEvent("peer.delete", 0, p.Name+" — deleted by admin")
        redirectAfterApply(w, r, s, ifc, "deleted")
}

// ---- reset stats ----

func (s *Server) handlePeerResetStats(w http.ResponseWriter, r *http.Request) {
        p, ifc, status, err := s.loadPeer(r)
        if err != nil {
                http.Error(w, err.Error(), status)
                return
        }
        if err := s.Store.ResetPeerStats(p.ID); err != nil {
                http.Error(w, err.Error(), http.StatusInternalServerError)
                return
        }
        s.Store.InsertEvent("peer.reset", p.ID, p.Name)
        redirectAfterApply(w, r, s, ifc, "reset")
}

// ---- settings ----

type settingsData struct {
        Common
        EndpointHost string
        DefDNS       string
        DefMTU       int64
        DefKeep      int64
        DefAllowed   string
        OnlineThresh int64
        PollSeconds  int64
        SessionHours int64
        KeepDaily    int64
        SyncErr      string
        Fresh        bool
        Username     string
}

func (s *Server) handleSettings(w http.ResponseWriter, r *http.Request) {
        common := s.common(r, "Settings")
        ep, _ := s.Store.GetSetting(store.KeyEndpointHost, "")
        defDNS, _ := s.Store.GetSetting(store.KeyClientDNS, "")
        defMTU, _ := s.Store.GetIntSetting(store.KeyClientMTU, 0)
        defKeep, _ := s.Store.GetIntSetting(store.KeyClientKeepalive, 0)
        defAllowed, _ := s.Store.GetSetting(store.KeyClientAllowedIPs, "0.0.0.0/0")
        ot, _ := s.Store.GetIntSetting(store.KeyOnlineThreshold, 180)
        ps, _ := s.Store.GetIntSetting(store.KeyPollSeconds, 15)
        sh, _ := s.Store.GetIntSetting(store.KeySessionHours, 24)
        kd, _ := s.Store.GetIntSetting(store.KeyKeepDailyDays, 0)
        syncErr, _ := s.Store.GetSetting(store.KeyLastSyncError, "")
        sc := fromCtx(r)

        s.render(w, "settings", settingsData{
                Common:       common,
                EndpointHost: ep,
                DefDNS:       defDNS,
                DefMTU:       defMTU,
                DefKeep:      defKeep,
                DefAllowed:   defAllowed,
                OnlineThresh: ot,
                PollSeconds:  ps,
                SessionHours: sh,
                KeepDaily:    kd,
                SyncErr:      syncErr,
                Username:     sc.Username,
        }, http.StatusOK)
}

func (s *Server) handleSettingsGeneral(w http.ResponseWriter, r *http.Request) {
        set := func(key, val string) { _ = s.Store.SetSetting(key, val) }
        setInt := func(key string, def int64, v string) {
                if n, err := strconv.ParseInt(strings.TrimSpace(v), 10, 64); err == nil && n >= 0 {
                        _ = s.Store.SetIntSetting(key, n)
                } else {
                        _ = s.Store.SetIntSetting(key, def)
                }
        }
        setIntMin := func(key string, def, min int64, v string) {
                if n, err := strconv.ParseInt(strings.TrimSpace(v), 10, 64); err == nil && n >= min {
                        _ = s.Store.SetIntSetting(key, n)
                } else {
                        _ = s.Store.SetIntSetting(key, def)
                }
        }
        // setIntClamp accepts values in [min, max]; anything else falls back to
        // def. Max matters: an uncapped session length overflows hours*time.Hour
        // at log-in (sessions instantly expired = nobody can log in) and an
        // uncapped prune window overflows the date arithmetic.
        setIntClamp := func(key string, def, min, max int64, v string) {
                if n, err := strconv.ParseInt(strings.TrimSpace(v), 10, 64); err == nil && n >= min {
                        if n > max {
                                n = max
                        }
                        _ = s.Store.SetIntSetting(key, n)
                } else {
                        _ = s.Store.SetIntSetting(key, def)
                }
        }
        epHost := strings.TrimSpace(r.FormValue("endpoint_host"))
        defDNS := strings.TrimSpace(r.FormValue("default_dns"))
        defAllowed := strings.TrimSpace(r.FormValue("default_allowed_ips"))
        if strings.ContainsAny(epHost, " \t\r\n/") ||
                !(defDNS == "" || strings.EqualFold(defDNS, "none") || validDNSList(defDNS)) ||
                !(defAllowed == "" || validCIDRList(defAllowed)) {
                redirectSame(w, r, "", "invalid")
                return
        }
        set(store.KeyEndpointHost, epHost)
        set(store.KeyClientDNS, strings.TrimSpace(r.FormValue("default_dns")))
        set(store.KeyClientAllowedIPs, strings.TrimSpace(r.FormValue("default_allowed_ips")))
        setInt(store.KeyClientMTU, 0, r.FormValue("default_mtu"))
        setInt(store.KeyClientKeepalive, 0, r.FormValue("default_keepalive"))
        setIntMin(store.KeyOnlineThreshold, 180, 1, r.FormValue("online_threshold"))
        setIntClamp(store.KeySessionHours, 24, 1, store.MaxSessionHours, r.FormValue("session_hours"))
        setIntClamp(store.KeyKeepDailyDays, 0, 0, store.MaxKeepDailyDays, r.FormValue("keep_daily_days"))

        ps := atoiDefault(r.FormValue("poll_seconds"), 15)
        if ps < 5 {
                ps = 5
        }
        if ps > 300 {
                ps = 300
        }
        _ = s.Store.SetIntSetting(store.KeyPollSeconds, int64(ps))
        if s.Poller != nil {
                s.Poller.SetInterval(time.Duration(ps) * time.Second)
        }
        s.Store.InsertEvent("settings.update", 0, "general settings")
        redirectSame(w, r, "saved", "")
}

func (s *Server) handleSettingsInterface(w http.ResponseWriter, r *http.Request) {
        id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
        if err != nil {
                http.Error(w, "bad id", http.StatusBadRequest)
                return
        }
        ifc, err := s.Store.GetInterface(id)
        if err != nil || ifc == nil {
                http.Error(w, "not found", http.StatusNotFound)
                return
        }
        // the kernel device name never changes after creation: renaming it would
        // orphan the running device and make the next bring-up fail
        ifc.Name = strings.TrimSpace(r.FormValue("name"))
        ifc.ListenPort = atoiDefault(r.FormValue("listen_port"), ifc.ListenPort)
        ifc.Address = strings.TrimSpace(r.FormValue("address"))
        ifc.AddressV6 = strings.TrimSpace(r.FormValue("address_v6"))
        ifc.IPv4CIDR = strings.TrimSpace(r.FormValue("ipv4_cidr"))
        ifc.MTU = atoiDefault(r.FormValue("mtu"), 0)
        ifc.PreUp = r.FormValue("pre_up")
        ifc.PostUp = r.FormValue("post_up")
        ifc.PreDown = r.FormValue("pre_down")
        ifc.PostDown = r.FormValue("post_down")
        ifc.Enabled = 0
        if r.FormValue("enabled") == "on" {
                ifc.Enabled = 1
        }
        if r.FormValue("is_awg") == "on" {
                ifc.IsAWG = 1
        } else {
                ifc.IsAWG = 0
        }
        ifc.Jc = atoiDefault(r.FormValue("jc"), 0)
        ifc.Jmin = atoiDefault(r.FormValue("jmin"), 0)
        ifc.Jmax = atoiDefault(r.FormValue("jmax"), 0)
        ifc.S1 = atoiDefault(r.FormValue("s1"), 0)
        ifc.S2 = atoiDefault(r.FormValue("s2"), 0)
        ifc.S3 = atoiDefault(r.FormValue("s3"), 0)
        ifc.S4 = atoiDefault(r.FormValue("s4"), 0)
        ifc.H1 = strings.TrimSpace(r.FormValue("h1"))
        ifc.H2 = strings.TrimSpace(r.FormValue("h2"))
        ifc.H3 = strings.TrimSpace(r.FormValue("h3"))
        ifc.H4 = strings.TrimSpace(r.FormValue("h4"))
        ifc.I1 = strings.TrimSpace(r.FormValue("i1"))
        ifc.I2 = strings.TrimSpace(r.FormValue("i2"))
        ifc.I3 = strings.TrimSpace(r.FormValue("i3"))
        ifc.I4 = strings.TrimSpace(r.FormValue("i4"))
        ifc.I5 = strings.TrimSpace(r.FormValue("i5"))

        if !validInterface(ifc) {
                redirectSame(w, r, "", "invalid")
                return
        }
        if msgs := validateAWGInterface(ifc); len(msgs) > 0 {
                redirectSame(w, r, "", awgErrorsToFlash(msgs))
                return
        }
        if err := s.Store.UpdateInterface(ifc); err != nil {
                http.Error(w, err.Error(), http.StatusInternalServerError)
                return
        }
        s.Store.InsertEvent("settings.update", 0, "interface "+ifc.Device)

        if ifc.Enabled == 1 {
                redirectAfterApply(w, r, s, ifc, "saved")
                return
        }
        // Disabling an interface must not silently succeed when the kernel
        // refuses the down: the device would keep running with the OLD address
        // and MTU while the panel believes it is off.
        if err := s.Apply.DownInterface(ifc); err != nil {
                s.Log.Printf("interface %s down: %v", ifc.Device, err)
                _ = s.Apply.RecordSyncError(map[string]error{ifc.Device: err})
                redirectSame(w, r, "saved", fmt.Sprintf("settings saved, but bringing %s down FAILED — the interface is still up: %v", ifc.Device, err))
                return
        }
        redirectSame(w, r, "saved", "")
}

func (s *Server) handleSettingsPassword(w http.ResponseWriter, r *http.Request) {
        sc := fromCtx(r)
        old := r.FormValue("current")
        n1 := r.FormValue("new")
        n2 := r.FormValue("new2")
        admin, err := s.Store.GetAdminByID(sc.AdminID)
        if err != nil || !auth.VerifyPassword(old, admin.PasswordHash) || len(n1) < 8 || n1 != n2 {
                redirectSame(w, r, "", "password")
                return
        }
        hash, err := auth.HashPassword(n1)
        if err != nil {
                http.Error(w, err.Error(), http.StatusInternalServerError)
                return
        }
        if err := s.Store.UpdateAdminPassword(admin.ID, hash); err != nil {
                http.Error(w, err.Error(), http.StatusInternalServerError)
                return
        }
        _ = s.Store.DeleteOtherSessions(admin.ID, sc.Session.Token) // sign out every other browser
        s.Store.InsertEvent("settings.update", 0, "admin password changed")
        redirectSame(w, r, "saved", "")
}

func (s *Server) handleInterfaceRestart(w http.ResponseWriter, r *http.Request) {
        id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
        if err != nil {
                http.Error(w, "bad id", http.StatusBadRequest)
                return
        }
        ifc, err := s.Store.GetInterface(id)
        if err != nil || ifc == nil {
                http.Error(w, "not found", http.StatusNotFound)
                return
        }
        s.Store.InsertEvent("interface.restart", 0, ifc.Device)
        // A full down/up is the ONLY way Address, MTU and the Pre/Post hooks
        // take effect — syncconf cannot change them.
        if err := s.Apply.RestartInterface(ifc); err != nil {
                _ = s.Apply.RecordSyncError(map[string]error{ifc.Device: err})
                s.Log.Printf("restart %s: %v", ifc.Device, err)
                redirectSame(w, r, "", fmt.Sprintf("restarting %s failed: %v", ifc.Device, err))
                return
        }
        _ = s.Apply.RecordSyncError(nil)
        redirectSame(w, r, "restarted", "")
}

func (s *Server) handleSettingsApply(w http.ResponseWriter, r *http.Request) {
        fails, err := s.Apply.BringUpAll()
        _ = s.Apply.RecordSyncError(fails)
        if err != nil && len(fails) == 0 {
                s.Log.Printf("bring up all: %v", err)
                redirectSame(w, r, "", "apply")
                return
        }
        if len(fails) > 0 {
                redirectSame(w, r, "", "apply")
                return
        }
        s.Store.InsertEvent("settings.apply", 0, "manual apply")
        redirectSame(w, r, "applied", "")
}

func (s *Server) handleBackup(w http.ResponseWriter, r *http.Request) {
        // Random temp name: the old "wgpanel-backup-<unix-seconds>.db" was
        // predictable (symlink games on multi-user hosts) and two backups in
        // the same second collided on one file.
        tf, err := os.CreateTemp("", "wgpanel-backup-*.db")
        if err != nil {
                http.Error(w, "backup failed: "+err.Error(), http.StatusInternalServerError)
                return
        }
        path := tf.Name()
        tf.Close()
        defer os.Remove(path)
        if err := s.Store.BackupTo(path); err != nil {
                http.Error(w, "backup failed: "+err.Error(), http.StatusInternalServerError)
                return
        }
        f, err := os.Open(path)
        if err != nil {
                http.Error(w, err.Error(), http.StatusInternalServerError)
                return
        }
        defer f.Close()
        w.Header().Set("Content-Type", "application/octet-stream")
        w.Header().Set("Content-Disposition", `attachment; filename="wgpanel-backup.db"`)
        _, _ = f.WriteTo(w)
}

// ---- interface create ----

func (s *Server) handleInterfaceCreate(w http.ResponseWriter, r *http.Request) {
        name := strings.TrimSpace(r.FormValue("name"))
        device := strings.TrimSpace(r.FormValue("device"))
        cidr := strings.TrimSpace(r.FormValue("ipv4_cidr"))
        port := atoiDefault(r.FormValue("listen_port"), 51820)
        if name == "" || len(name) > 32 || strings.ContainsAny(name, " \t\r\n") || !validDevice(device) || cidr == "" || port < 1 || port > 65535 {
                redirectSame(w, r, "", "invalid")
                return
        }
        priv, err := wg.GeneratePrivateKey()
        if err != nil {
                http.Error(w, err.Error(), http.StatusInternalServerError)
                return
        }
        pub, _ := wg.PublicKeyFromPrivate(priv)
        // derive server address = first host of cidr
        addr := ""
        if ip, ipn, err := net.ParseCIDR(cidr); err == nil && ip.To4() != nil {
                b := append([]byte{}, ipn.IP.To4()...)
                b[3]++
                ones, _ := ipn.Mask.Size()
                addr = net.IP(b).String() + "/" + strconv.Itoa(ones)
        }
        if addr == "" {
                redirectSame(w, r, "", "invalid")
                return
        }
        ifc := &store.Interface{
                Name: name, Device: device, ListenPort: port,
                PrivateKey: priv, PublicKey: pub,
                Address: addr, IPv4CIDR: cidr,
                IsAWG:   boolToInt(r.FormValue("is_awg") == "on"),
                Enabled: 1,
        }
        if _, err := s.Store.CreateInterface(ifc); err != nil {
                s.Log.Printf("create interface: %v", err)
                redirectSame(w, r, "", "dup")
                return
        }
        s.Store.InsertEvent("interface.create", 0, device)
        if err := s.Apply.ReconcileInterface(ifc); err != nil {
                _ = s.Apply.RecordSyncError(map[string]error{ifc.Device: err})
        }
        http.Redirect(w, r, "/settings?ok=saved", http.StatusFound)
}

func boolToInt(b bool) int {
        if b {
                return 1
        }
        return 0
}

// ---- input validation ----

// safeBack accepts only same-site absolute paths: never "//host" or "/\host" (open redirect).
func safeBack(v string) string {
        if v == "" || v[0] != '/' || strings.HasPrefix(v, "//") || strings.HasPrefix(v, "/\\") {
                return ""
        }
        if strings.ContainsAny(v, "\r\n") {
                return ""
        }
        return v
}

// noLineBreaks guards values that are written into config files: a newline would
// let one field inject extra directives.
func noLineBreaks(vals ...string) bool {
        for _, v := range vals {
                if strings.ContainsAny(v, "\r\n") {
                        return false
                }
        }
        return true
}

// validCIDRList reports whether s is a non-empty, comma separated list of CIDRs.
func validCIDRList(s string) bool {
        if strings.TrimSpace(s) == "" {
                return false
        }
        for _, part := range strings.Split(s, ",") {
                if _, _, err := net.ParseCIDR(strings.TrimSpace(part)); err != nil {
                        return false
                }
        }
        return true
}

// validDNSList accepts comma separated IP addresses and host names.
func validDNSList(s string) bool {
        if strings.TrimSpace(s) == "" {
                return false
        }
        for _, part := range strings.Split(s, ",") {
                part = strings.TrimSpace(part)
                if part == "" {
                        return false
                }
                if net.ParseIP(part) != nil {
                        continue
                }
                for _, r := range part {
                        ok := r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' || r == '.' || r == '-'
                        if !ok {
                                return false
                        }
                }
        }
        return true
}

func validEndpoint(s string) bool {
        host, port, err := net.SplitHostPort(s)
        if err != nil || host == "" || strings.ContainsAny(host, " \t\r\n") {
                return false
        }
        n, err := strconv.Atoi(port)
        return err == nil && n >= 1 && n <= 65535
}

func validPeerNetFields(clientAllowed, dns, endpoint string, keepalive, mtu int) bool {
        if clientAllowed != "" && !validCIDRList(clientAllowed) {
                return false
        }
        if dns != "" && !strings.EqualFold(dns, "none") && !validDNSList(dns) {
                return false
        }
        if endpoint != "" && !validEndpoint(endpoint) {
                return false
        }
        if keepalive < 0 || keepalive > 65535 {
                return false
        }
        return mtu == 0 || (mtu >= 576 && mtu <= 9000)
}

func validInterface(i *store.Interface) bool {
        name := strings.TrimSpace(i.Name)
        if name == "" || len(name) > 32 || strings.ContainsAny(name, " \t\r\n") {
                return false
        }
        if i.ListenPort < 1 || i.ListenPort > 65535 {
                return false
        }
        if ip, _, err := net.ParseCIDR(i.Address); err != nil || ip.To4() == nil {
                return false
        }
        if _, _, err := net.ParseCIDR(i.IPv4CIDR); err != nil {
                return false
        }
        if i.AddressV6 != "" {
                if _, _, err := net.ParseCIDR(i.AddressV6); err != nil {
                        return false
                }
        }
        if i.MTU != 0 && (i.MTU < 576 || i.MTU > 9000) {
                return false
        }
        return noLineBreaks(i.H1, i.H2, i.H3, i.H4, i.I1, i.I2, i.I3, i.I4, i.I5)
}

// validDevice checks a Linux interface name (max 15 chars, no path separators):
// it is used in file paths (<device>.conf) and passed to ip/awg-quick.
func validDevice(d string) bool {
        if d == "" || len(d) > 15 || d == "." || d == ".." {
                return false
        }
        for _, r := range d {
                ok := r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' || r == '_' || r == '-' || r == '.'
                if !ok {
                        return false
                }
        }
        return true
}
