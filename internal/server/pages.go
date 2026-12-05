package server

import (
        "fmt"
        "html/template"
        "net"
        "net/http"
        "strconv"
        "time"

        "wgpanel/internal/auth"
        "wgpanel/internal/store"
        "wgpanel/internal/wg"
)

// Common fields shared by all page templates.
type Common struct {
        Title     string
        User      string
        CSRF      string
        Ifaces    []store.Interface
        CurID     int64
        Flash     string
        FlashErr  string
        FlashWarn string
}

type peerView struct {
        store.Peer
        Online      bool
        OnlineClass string
        MonthUsed   int64
        QuotaPct    float64
        ExpiresDate string
}

type summaryView struct {
        Online     int
        Total      int
        Disabled   int
        RxTotal    int64
        TxTotal    int64
        MonthTotal int64
}

type dashboardData struct {
        Common
        Cur        *store.Interface
        Peers      []peerView
        Sum        summaryView
        Chart      template.HTML
        Events     []store.Event
        SyncErr    string
        DefDNS     string
        DefMTU     int64
        DefKeep    int64
        DefAllowed string
        // ServerNow lets app.js compute handshake ages in SERVER time. The
        // browser clock can be minutes off (VM drift, wrong timezone clock),
        // which used to turn a 20-second-old handshake into "9m ago" while the
        // server-side green dot stayed correct.
        ServerNow int64
        // TcErr: per-user speed-limit (tc) failures of the current interface,
        // keyed by tunnel IPv4; the empty key marks a whole-tree failure.
        TcErr map[string]string
}

var flashOK = map[string]string{
        "created":   "Peer created and applied.",
        "updated":   "Peer updated and applied.",
        "enabled":   "Peer enabled and applied.",
        "disabled":  "Peer disabled and applied.",
        "deleted":   "Peer deleted and applied.",
        "reset":     "Traffic counters reset.",
        "saved":     "Settings saved.",
        "applied":   "Configuration applied to all interfaces.",
        "restarted": "Interface restarted — address, MTU and hooks are now active (users had to reconnect).",
}

var flashErr = map[string]string{
        "apply":     "Config apply failed — see dashboard banner.",
        "notfound":  "Requested item was not found.",
        "invalid":   "Invalid form input.",
        "dup":       "Duplicate key or IP.",
        "password":  "Password change failed (wrong current password or mismatch).",
        "forbidden": "Not allowed.",
}

func flashTexts(r *http.Request) (string, string, string) {
        ok := r.URL.Query().Get("ok")
        err := r.URL.Query().Get("err")
        warn := r.URL.Query().Get("warn")
        msg, msgErr, msgWarn := "", "", ""
        if ok != "" {
                msg = flashOK[ok]
        }
        if err != "" {
                if e, exists := flashErr[err]; exists {
                        msgErr = e
                } else {
                        // A dynamic message (validation errors name the exact
                        // conflict). It arrives URL-encoded, is stripped of
                        // control characters and capped by the redirect builder,
                        // and is HTML-escaped by the template — safe to show.
                        msgErr = "Error: " + err
                }
        }
        if warn != "" {
                msgWarn = "Warning: " + warn
        }
        return msg, msgErr, msgWarn
}

func (s *Server) common(r *http.Request, title string) Common {
        sc := fromCtx(r)
        ifaces, _ := s.Store.ListInterfaces()
        flash, flashErr, flashWarn := flashTexts(r)
        curID := int64(0)
        if v := r.URL.Query().Get("ifc"); v != "" {
                curID, _ = strconv.ParseInt(v, 10, 64)
        }
        if curID == 0 && len(ifaces) > 0 {
                curID = ifaces[0].ID
        }
        return Common{
                Title:     title,
                User:      sc.Username,
                CSRF:      sc.Session.CSRF,
                Ifaces:    ifaces,
                CurID:     curID,
                Flash:     flash,
                FlashErr:  flashErr,
                FlashWarn: flashWarn,
        }
}

func (s *Server) render(w http.ResponseWriter, page string, data any, status int) {
        t, ok := s.tpl[page]
        if !ok {
                http.Error(w, "template missing", http.StatusInternalServerError)
                return
        }
        w.Header().Set("Content-Type", "text/html; charset=utf-8")
        w.WriteHeader(status)
        if err := t.ExecuteTemplate(w, "layout", data); err != nil {
                s.Log.Printf("template %s: %v", page, err)
        }
}

func (s *Server) onlineThreshold() int64 {
        t, _ := s.Store.GetIntSetting(store.KeyOnlineThreshold, 180)
        if t < 30 {
                t = 30
        }
        return t
}

// buildPeerViews renders the per-peer rows. live (optional) is the current
// kernel dump of the interface: when present, the handshake time is read
// from the KERNEL, not from the poller's last DB write — a user who just
// connected shows up online within seconds instead of at the next poll.
func buildPeerViews(st *store.Store, peers []store.Peer, ym string, threshold int64, live map[string]wg.PeerDump) []peerView {
        now := time.Now().Unix()
        out := make([]peerView, 0, len(peers))
        for _, p := range peers {
                v := peerView{Peer: p}
                if d, ok := live[p.PublicKey]; ok && d.LastHandshake > 0 {
                        v.LastHandshake = d.LastHandshake
                }
                v.Online = v.Enabled == 1 && v.LastHandshake > 0 && now-v.LastHandshake < threshold
                if v.Online {
                        v.OnlineClass = "online"
                } else if v.Enabled == 0 {
                        v.OnlineClass = "disabled"
                } else if v.LastHandshake > 0 {
                        v.OnlineClass = "idle"
                } else {
                        v.OnlineClass = "never"
                }
                v.MonthUsed, _ = st.MonthUsage(p.ID, ym)
                if p.QuotaBytes > 0 {
                        v.QuotaPct = float64(v.MonthUsed) / float64(p.QuotaBytes) * 100
                        if v.QuotaPct > 100 {
                                v.QuotaPct = 100
                        }
                }
                if p.ExpiresAt != "" {
                        v.ExpiresDate = formatDate(p.ExpiresAt)
                }
                out = append(out, v)
        }
        return out
}

func (s *Server) handleDashboard(w http.ResponseWriter, r *http.Request) {
        common := s.common(r, "Dashboard")
        if len(common.Ifaces) == 0 {
                // fresh install: show a hint to import or create an interface
                common.Title = "Setup"
                s.render(w, "settings", settingsData{Common: common, Fresh: true}, http.StatusOK)
                return
        }
        cur, err := s.Store.GetInterface(common.CurID)
        if err != nil || cur == nil {
                http.Error(w, "interface not found", http.StatusNotFound)
                return
        }
        peers, err := s.Store.ListPeers(cur.ID)
        if err != nil {
                http.Error(w, err.Error(), http.StatusInternalServerError)
                return
        }
        now := time.Now()
        ym := now.Format("2006-01")
        threshold := s.onlineThreshold()
        views := buildPeerViews(s.Store, peers, ym, threshold, s.liveDumps()[cur.Device])

        sum := summaryView{Total: len(views)}
        for _, v := range views {
                if v.Online {
                        sum.Online++
                }
                if v.Enabled == 0 {
                        sum.Disabled++
                }
        }
        sum.RxTotal, sum.TxTotal, _ = s.Store.TotalsByInterface(cur.ID)
        sum.MonthTotal, _ = s.Store.MonthTotalByInterface(cur.ID, ym)

        since := now.AddDate(0, 0, -13).Format("2006-01-02")
        pts, _ := s.Store.DailySeriesByInterface(cur.ID, since)
        pts = store.FillDays(pts, 14, now)
        chart := dailySVG(pts, 720, 190)

        events, _ := s.Store.RecentEvents(12)
        syncErr, _ := s.Store.GetSetting(store.KeyLastSyncError, "")
        defDNS, _ := s.Store.GetSetting(store.KeyClientDNS, "")
        defMTU, _ := s.Store.GetIntSetting(store.KeyClientMTU, 0)
        defKeep, _ := s.Store.GetIntSetting(store.KeyClientKeepalive, 0)
        defAllowed, _ := s.Store.GetSetting(store.KeyClientAllowedIPs, "0.0.0.0/0")
        tcErr := s.Apply.TCStatus(cur.Device)
        if tcErr == nil {
                tcErr = map[string]string{} // never hand a nil map to the template
        }

        s.render(w, "index", dashboardData{
                Common:  common,
                Cur:     cur,
                Peers:   views,
                Sum:     sum,
                Chart:   chart,
                Events:  events,
                SyncErr: syncErr,
                DefDNS:  defDNS, DefMTU: defMTU, DefKeep: defKeep, DefAllowed: defAllowed,
                ServerNow: now.Unix(),
                TcErr:     tcErr,
        }, http.StatusOK)
}

// ---- peer page ----

type peerData struct {
        Common
        Peer      peerView
        Ifc       *store.Interface
        Chart     template.HTML
        Config    string
        MonthUsed int64
        Events    []store.Event
        DefMTU    int64
        DefKeep   int64
        // TcErr is this user's speed-limit (tc) rule failure, TcTreeErr a
        // whole-tree failure (affects every limited user); "" = limit applied.
        TcErr     string
        TcTreeErr string
}

func (s *Server) loadPeer(r *http.Request) (*store.Peer, *store.Interface, int, error) {
        id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
        if err != nil {
                return nil, nil, http.StatusBadRequest, fmt.Errorf("bad id")
        }
        p, err := s.Store.GetPeer(id)
        if err != nil || p == nil {
                return nil, nil, http.StatusNotFound, fmt.Errorf("peer not found")
        }
        ifc, err := s.Store.GetInterface(p.InterfaceID)
        if err != nil || ifc == nil {
                return nil, nil, http.StatusInternalServerError, fmt.Errorf("interface missing")
        }
        return p, ifc, 0, nil
}

func (s *Server) handlePeerPage(w http.ResponseWriter, r *http.Request) {
        p, ifc, status, err := s.loadPeer(r)
        if err != nil {
                http.Error(w, err.Error(), status)
                return
        }
        now := time.Now()
        ym := now.Format("2006-01")
        threshold := s.onlineThreshold()
        views := buildPeerViews(s.Store, []store.Peer{*p}, ym, threshold, s.liveDumps()[ifc.Device])
        v := views[0]

        since := now.AddDate(0, 0, -29).Format("2006-01-02")
        pts, _ := s.Store.DailySeriesByPeer(p.ID, since)
        pts = store.FillDays(pts, 30, now)
        chart := dailySVG(pts, 720, 190)

        conf := s.ClientConfig(ifc, p, r.Host)

        defMTU, _ := s.Store.GetIntSetting(store.KeyClientMTU, 0)
        defKeep, _ := s.Store.GetIntSetting(store.KeyClientKeepalive, 0)
        tc := s.Apply.TCStatus(ifc.Device)
        // "User details", not the peer name: the name is already the headline of
        // the header card right below; showing it twice pushed the page title out
        // of the topbar on phones.
        s.render(w, "peer", peerData{
                Common:    s.common(r, "User details"),
                Peer:      v,
                Ifc:       ifc,
                Chart:     chart,
                Config:    conf,
                MonthUsed: v.MonthUsed,
                DefMTU:    defMTU,
                DefKeep:   defKeep,
                TcErr:     tc[p.IPv4Address],
                TcTreeErr: tc[""],
        }, http.StatusOK)
}

// ---- login ----

type loginData struct {
        Common
        Error string
}

func (s *Server) handleLoginPage(w http.ResponseWriter, r *http.Request) {
        s.render(w, "login", loginData{Common: Common{Title: "Sign in"}}, http.StatusOK)
}

func clientIPStr(r *http.Request) string {
        host, _, err := net.SplitHostPort(r.RemoteAddr)
        if err != nil {
                return r.RemoteAddr
        }
        return host
}

func (s *Server) handleLoginPost(w http.ResponseWriter, r *http.Request) {
        ip := clientIPStr(r)
        if !s.limiter.Allow(ip) {
                s.render(w, "login", loginData{Common: Common{Title: "Sign in"}, Error: "Too many attempts. Try again later."}, http.StatusTooManyRequests)
                return
        }
        username := r.FormValue("username")
        password := r.FormValue("password")
        admin, err := s.Store.GetAdminByUsername(username)
        hash := dummyHash // always run one argon2 check so timing never reveals valid usernames
        if err == nil {
                hash = admin.PasswordHash
        }
        passOK := auth.VerifyPassword(password, hash)
        if err != nil || !passOK {
                s.limiter.Fail(ip)
                s.render(w, "login", loginData{Common: Common{Title: "Sign in"}, Error: "Wrong username or password."}, http.StatusUnauthorized)
                return
        }
        s.limiter.Success(ip)
        token := auth.RandomToken(32)
        csrf := auth.RandomToken(32)
        hours, _ := s.Store.GetIntSetting(store.KeySessionHours, 24)
        // Clamp on READ too: the write path caps the value, but a huge legacy
        // value from an older version would overflow hours*time.Hour below and
        // expire every new session instantly (nobody could log in).
        if hours < 1 {
                hours = 24
        }
        if hours > store.MaxSessionHours {
                hours = store.MaxSessionHours
        }
        if err := s.Store.CreateSession(token, admin.ID, csrf, time.Duration(hours)*time.Hour); err != nil {
                http.Error(w, err.Error(), http.StatusInternalServerError)
                return
        }
        if err := s.Store.CleanSessions(); err != nil {
                s.Log.Printf("clean sessions: %v", err)
        }
        http.SetCookie(w, &http.Cookie{
                Name:     sessionCookie,
                Value:    token,
                Path:     "/",
                HttpOnly: true,
                SameSite: http.SameSiteLaxMode,
                Secure:   r.TLS != nil,
                MaxAge:   int(hours * 3600),
        })
        http.Redirect(w, r, "/", http.StatusFound)
}

func (s *Server) handleLogout(w http.ResponseWriter, r *http.Request) {
        sc := fromCtx(r)
        _ = s.Store.DeleteSession(sc.Session.Token)
        http.SetCookie(w, &http.Cookie{Name: sessionCookie, Value: "", Path: "/", MaxAge: -1})
        http.Redirect(w, r, "/login", http.StatusFound)
}

// dummyHash is verified when the username does not exist (constant-ish login timing).
var dummyHash, _ = auth.HashPassword("wgpanel-timing-pad")
