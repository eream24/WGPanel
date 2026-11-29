package server

import (
        "context"
        "crypto/rand"
        "encoding/hex"
        "encoding/json"
        "fmt"
        "net/http"
        "strconv"
        "strings"
        "time"

        qrcode "github.com/skip2/go-qrcode"

        "wgpanel/internal/auth"
        "wgpanel/internal/poller"
        "wgpanel/internal/store"
        "wgpanel/internal/wg"
)

// contextWithValue carries the session into the request context.
func contextWithValue(r *http.Request, sc sessionCtx) context.Context {
        return context.WithValue(r.Context(), ctxKey{}, sc)
}

// qrcodeNew wraps the QR builder with the capacity fallback the PNG handler
// uses (AWG configs with long I1..I5 strings overflow Medium).
func qrcodeNew(conf string) (*qrcode.QRCode, error) {
        q, err := qrcode.New(conf, qrcode.Medium)
        if err != nil {
                q, err = qrcode.New(conf, qrcode.Low)
        }
        return q, err
}

// ---- wg-easy compatible REST API ----
//
// Same endpoints, request bodies and JSON field names as wg-easy v15.3 so
// existing scripts and integrations keep working against WGPanel:
//
//      GET    /api/session              session of the caller (401 when anonymous)
//      POST   /api/session              login {username,password,remember?} -> {status:"success"}
//      DELETE /api/session              logout
//      GET    /api/information          release / toolchain info
//      GET    /api/client               list clients (+live dump fields)
//      POST   /api/client               create {name, expiresAt?} -> {success:true, clientId}
//      GET    /api/client/{id}          one client (+endpoint from the live dump)
//      POST   /api/client/{id}          update (partial JSON, wg-easy field names)
//      DELETE /api/client/{id}          delete
//      POST   /api/client/{id}/enable   enable (422 when expired, like wg-easy)
//      POST   /api/client/{id}/disable  disable
//      POST   /api/client/{id}/generateOneTimeLink  -> {success, oneTimeLink}
//      GET    /api/client/{id}/configuration    client config download
//      GET    /api/client/{id}/qrcode.svg       QR code as SVG
//      GET    /cnf/{token}              one-time link config (public, expires)
//
// Authentication: HTTP Basic (username + password, exactly as documented by
// wg-easy) or the panel's session cookie. /api is CSRF-free like wg-easy;
// the session cookie is SameSite=Lax so foreign sites cannot ride it.
//
// Extras beyond the wg-easy shape (harmless additional fields, useful for
// tooling): "online" and "lastHandshake" on each client.

func apiError(w http.ResponseWriter, code int, statusMessage string) {
        w.Header().Set("Content-Type", "application/json")
        w.WriteHeader(code)
        _ = json.NewEncoder(w).Encode(map[string]any{
                "statusCode":    code,
                "statusMessage": statusMessage,
                "message":       statusMessage,
        })
}

func apiOK(w http.ResponseWriter, body any) {
        w.Header().Set("Content-Type", "application/json")
        _ = json.NewEncoder(w).Encode(body)
}

// apiAuth authenticates an /api request via session cookie or HTTP Basic.
func (s *Server) apiAuth(next http.HandlerFunc) http.HandlerFunc {
        return func(w http.ResponseWriter, r *http.Request) {
                if c, err := r.Cookie(sessionCookie); err == nil && c.Value != "" {
                        if sess, err := s.Store.GetSession(c.Value); err == nil && sess.ExpiresAt >= time.Now().Unix() {
                                if admin, err := s.Store.GetAdminByID(sess.AdminID); err == nil {
                                        ctx := contextWithValue(r, sessionCtx{Session: sess, Username: admin.Username, AdminID: admin.ID})
                                        next(w, r.WithContext(ctx))
                                        return
                                }
                        }
                }
                u, p, ok := r.BasicAuth()
                if ok {
                        ip := clientIPStr(r)
                        if !s.limiter.Allow(ip) {
                                apiError(w, http.StatusTooManyRequests, "Too many attempts. Try again later.")
                                return
                        }
                        admin, err := s.Store.GetAdminByUsername(u)
                        hash := dummyHash
                        if err == nil {
                                hash = admin.PasswordHash
                        }
                        if err == nil && auth.VerifyPassword(p, hash) {
                                s.limiter.Success(ip)
                                ctx := contextWithValue(r, sessionCtx{Username: admin.Username, AdminID: admin.ID})
                                next(w, r.WithContext(ctx))
                                return
                        }
                        s.limiter.Fail(ip)
                }
                apiError(w, http.StatusUnauthorized, "Not authenticated")
        }
}

// ---- session ----

func (s *Server) apiSessionGet(w http.ResponseWriter, r *http.Request) {
        sc := fromCtx(r)
        if sc.AdminID == 0 {
                apiError(w, http.StatusUnauthorized, "Not authenticated")
                return
        }
        apiOK(w, map[string]any{
                "id":       sc.AdminID,
                "role":     "admin",
                "username": sc.Username,
                "name":     sc.Username,
                "email":    nil,
        })
}

func (s *Server) apiSessionPost(w http.ResponseWriter, r *http.Request) {
        ip := clientIPStr(r)
        if !s.limiter.Allow(ip) {
                apiError(w, http.StatusTooManyRequests, "Too many attempts. Try again later.")
                return
        }
        var body struct {
                Username string `json:"username"`
                Password string `json:"password"`
                Remember bool   `json:"remember"`
        }
        if err := json.NewDecoder(r.Body).Decode(&body); err != nil || body.Username == "" || body.Password == "" {
                apiError(w, http.StatusUnauthorized, "Invalid username or password")
                return
        }
        admin, err := s.Store.GetAdminByUsername(body.Username)
        hash := dummyHash
        if err == nil {
                hash = admin.PasswordHash
        }
        if err != nil || !auth.VerifyPassword(body.Password, hash) {
                s.limiter.Fail(ip)
                apiError(w, http.StatusUnauthorized, "Invalid username or password")
                return
        }
        s.limiter.Success(ip)
        token := auth.RandomToken(32)
        csrf := auth.RandomToken(32)
        hours, _ := s.Store.GetIntSetting(store.KeySessionHours, 24)
        if hours < 1 {
                hours = 24
        }
        if hours > store.MaxSessionHours {
                hours = store.MaxSessionHours
        }
        if body.Remember {
                hours = 24 * 30
        }
        if err := s.Store.CreateSession(token, admin.ID, csrf, time.Duration(hours)*time.Hour); err != nil {
                apiError(w, http.StatusInternalServerError, err.Error())
                return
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
        apiOK(w, map[string]any{"status": "success"})
}

func (s *Server) apiSessionDelete(w http.ResponseWriter, r *http.Request) {
        sc := fromCtx(r)
        if sc.Session != nil {
                _ = s.Store.DeleteSession(sc.Session.Token)
        }
        http.SetCookie(w, &http.Cookie{Name: sessionCookie, Value: "", Path: "/", MaxAge: -1})
        apiOK(w, map[string]any{"status": "success"})
}

// ---- information ----

func (s *Server) apiInformation(w http.ResponseWriter, r *http.Request) {
        awg3ok, _ := s.Runner.AWG3Support()
        apiOK(w, map[string]any{
                "currentRelease":  s.Version,
                "latestRelease":   s.Version,
                "updateAvailable": false,
                "insecure":        r.TLS == nil,
                "isAwg":           s.Runner.AWG,
                "firewallEnabled": false,
                "awg3":            awg3ok,
        })
}

// ---- client JSON shape (wg-easy field names) ----

type otlJSON struct {
        ID        string `json:"id"`
        ExpiresAt string `json:"expiresAt"`
}

type wgEasyClient struct {
        ID                  int64     `json:"id"`
        Name                string    `json:"name"`
        Enabled             bool      `json:"enabled"`
        IPv4Address         string    `json:"ipv4Address"`
        IPv6Address         string    `json:"ipv6Address"`
        PublicKey           string    `json:"publicKey"`
        ExpiresAt           *string   `json:"expiresAt"`
        AllowedIps          []string  `json:"allowedIps"`
        ServerAllowedIps    []string  `json:"serverAllowedIps"`
        FirewallIps         *[]string `json:"firewallIps"`
        PersistentKeepalive int       `json:"persistentKeepalive"`
        MTU                 int       `json:"mtu"`
        JC                  *int      `json:"jC"`
        JMin                *int      `json:"jMin"`
        JMax                *int      `json:"jMax"`
        I1                  *string   `json:"i1"`
        I2                  *string   `json:"i2"`
        I3                  *string   `json:"i3"`
        I4                  *string   `json:"i4"`
        I5                  *string   `json:"i5"`
        Dns                 []string  `json:"dns"`
        ServerEndpoint      *string   `json:"serverEndpoint"`
        PreUp               string    `json:"preUp"`
        PostUp              string    `json:"postUp"`
        PreDown             string    `json:"preDown"`
        PostDown            string    `json:"postDown"`
        InterfaceID         string    `json:"interfaceId"`
        CreatedAt           string    `json:"createdAt"`
        UpdatedAt           string    `json:"updatedAt"`
        OneTimeLink         *otlJSON  `json:"oneTimeLink,omitempty"`
        // live values from `wg show dump` (null when the peer is not connected)
        LatestHandshakeAt *string `json:"latestHandshakeAt"`
        Endpoint          *string `json:"endpoint"`
        TransferRx        *int64  `json:"transferRx"`
        TransferTx        *int64  `json:"transferTx"`
        // WGPanel extras (not in wg-easy, consumed harmlessly)
        Online        bool  `json:"online"`
        LastHandshake int64 `json:"lastHandshake"`
}

// splitList turns the panel's comma-separated storage into wg-easy's arrays.
func splitList(s string) []string {
        if strings.TrimSpace(s) == "" {
                return nil
        }
        parts := strings.Split(s, ",")
        out := make([]string, 0, len(parts))
        for _, p := range parts {
                p = strings.TrimSpace(p)
                if p != "" {
                        out = append(out, p)
                }
        }
        return out
}

func strPtr(v string) *string {
        if v == "" {
                return nil
        }
        return &v
}

func intPtr(v int) *int {
        if v == 0 {
                return nil
        }
        return &v
}

func isoOrNil(s string) *string {
        if s == "" {
                return nil
        }
        if t, err := time.Parse(time.RFC3339, s); err == nil {
                out := t.UTC().Format("2006-01-02T15:04:05.000Z")
                return &out
        }
        return &s
}

// hostAddr strips the /prefix from a stored tunnel address.
func hostAddr(s string) string {
        if i := strings.IndexByte(s, '/'); i >= 0 {
                return s[:i]
        }
        return s
}

func (s *Server) toWGEasyClient(p *store.Peer, ifc *store.Interface, live map[string]wg.PeerDump, threshold int64) wgEasyClient {
        c := wgEasyClient{
                ID:                  p.ID,
                Name:                p.Name,
                Enabled:             p.Enabled == 1,
                IPv4Address:         hostAddr(p.IPv4Address),
                IPv6Address:         hostAddr(p.IPv6Address),
                PublicKey:           p.PublicKey,
                ExpiresAt:           isoOrNil(p.ExpiresAt),
                AllowedIps:          nil,
                ServerAllowedIps:    splitList(p.AllowedIPs),
                PersistentKeepalive: p.Keepalive,
                MTU:                 p.MTU,
                JC:                  intPtr(p.Jc),
                JMin:                intPtr(p.Jmin),
                JMax:                intPtr(p.Jmax),
                I1:                  strPtr(p.I1),
                I2:                  strPtr(p.I2),
                I3:                  strPtr(p.I3),
                I4:                  strPtr(p.I4),
                I5:                  strPtr(p.I5),
                Dns:                 splitList(p.Dns),
                ServerEndpoint:      strPtr(p.Endpoint),
                InterfaceID:         ifc.Device,
                CreatedAt:           isoStr(p.CreatedAt),
                UpdatedAt:           isoStr(p.UpdatedAt),
        }
        if p.ClientAllowedIPs != "" {
                c.AllowedIps = splitList(p.ClientAllowedIPs)
        }
        if token, exp := s.Store.GetOneTimeLinkByPeer(p.ID, time.Now().Unix()); token != "" {
                c.OneTimeLink = &otlJSON{
                        ID:        token,
                        ExpiresAt: time.Unix(exp, 0).UTC().Format("2006-01-02T15:04:05.000Z"),
                }
        }
        if d, ok := live[p.PublicKey]; ok {
                if d.LastHandshake > 0 {
                        iso := time.Unix(d.LastHandshake, 0).UTC().Format("2006-01-02T15:04:05.000Z")
                        c.LatestHandshakeAt = &iso
                        c.LastHandshake = d.LastHandshake
                        c.Online = p.Enabled == 1 && time.Now().Unix()-d.LastHandshake < threshold
                }
                if d.Endpoint != "" && d.Endpoint != "(none)" {
                        c.Endpoint = &d.Endpoint
                }
                c.TransferRx = &d.RxBytes
                c.TransferTx = &d.TxBytes
        } else if p.LastHandshake > 0 {
                iso := time.Unix(p.LastHandshake, 0).UTC().Format("2006-01-02T15:04:05.000Z")
                c.LatestHandshakeAt = &iso
                c.LastHandshake = p.LastHandshake
        }
        return c
}

// isoStr normalizes a stored timestamp to the wg-easy ISO shape.
func isoStr(s string) string {
        if t, err := time.Parse(time.RFC3339Nano, s); err == nil {
                return t.UTC().Format("2006-01-02T15:04:05.000Z")
        }
        if t, err := time.Parse("2006-01-02T15:04:05.000Z", s); err == nil {
                return t.UTC().Format("2006-01-02T15:04:05.000Z")
        }
        return s
}

// firstEnabledInterface mirrors wg-easy's single-interface model.
func (s *Server) firstEnabledInterface() *store.Interface {
        ifcs, err := s.Store.ListInterfaces()
        if err != nil || len(ifcs) == 0 {
                return nil
        }
        for i := range ifcs {
                if ifcs[i].Enabled == 1 {
                        return &ifcs[i]
                }
        }
        return &ifcs[0]
}

func (s *Server) apiClientList(w http.ResponseWriter, r *http.Request) {
        ifc := s.firstEnabledInterface()
        if ifc == nil {
                apiOK(w, []wgEasyClient{})
                return
        }
        peers, err := s.Store.ListPeers(ifc.ID)
        if err != nil {
                apiError(w, http.StatusInternalServerError, err.Error())
                return
        }
        filter := strings.ToLower(strings.TrimSpace(r.URL.Query().Get("filter")))
        live := s.liveDumps()[ifc.Device]
        threshold := s.onlineThreshold()
        out := make([]wgEasyClient, 0, len(peers))
        for i := range peers {
                p := &peers[i]
                if filter != "" {
                        hay := strings.ToLower(p.Name + " " + p.IPv4Address + " " + p.IPv6Address)
                        if !strings.Contains(hay, filter) {
                                continue
                        }
                }
                out = append(out, s.toWGEasyClient(p, ifc, live, threshold))
        }
        apiOK(w, out)
}

func (s *Server) apiClientGet(w http.ResponseWriter, r *http.Request) {
        p, ifc, code, err := s.apiLoadClient(r)
        if err != nil {
                apiError(w, code, err.Error())
                return
        }
        live := s.liveDumps()[ifc.Device]
        c := s.toWGEasyClient(p, ifc, live, s.onlineThreshold())
        apiOK(w, c)
}

// apiLoadClient resolves {id} to (peer, interface).
func (s *Server) apiLoadClient(r *http.Request) (*store.Peer, *store.Interface, int, error) {
        id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
        if err != nil {
                return nil, nil, http.StatusBadRequest, fmt.Errorf("Invalid client id")
        }
        p, err := s.Store.GetPeer(id)
        if err != nil || p == nil {
                return nil, nil, http.StatusNotFound, fmt.Errorf("Client not found")
        }
        ifc, err := s.Store.GetInterface(p.InterfaceID)
        if err != nil || ifc == nil {
                return nil, nil, http.StatusInternalServerError, fmt.Errorf("Interface not found")
        }
        return p, ifc, 0, nil
}

// apiClientCreate mirrors wg-easy's POST /api/client: {name, expiresAt?}.
func (s *Server) apiClientCreate(w http.ResponseWriter, r *http.Request) {
        ifc := s.firstEnabledInterface()
        if ifc == nil {
                apiError(w, http.StatusUnprocessableEntity, "No interface configured yet")
                return
        }
        var body struct {
                Name      string  `json:"name"`
                ExpiresAt *string `json:"expiresAt"`
        }
        if err := json.NewDecoder(r.Body).Decode(&body); err != nil || strings.TrimSpace(body.Name) == "" {
                apiError(w, http.StatusUnprocessableEntity, "Invalid client data (name is required)")
                return
        }
        name := strings.TrimSpace(body.Name)
        if len(name) > 64 {
                apiError(w, http.StatusUnprocessableEntity, "Name too long")
                return
        }
        expires := ""
        if body.ExpiresAt != nil && *body.ExpiresAt != "" {
                t, err := time.Parse(time.RFC3339, strings.ReplaceAll(*body.ExpiresAt, " ", "+"))
                if err != nil {
                        if t2, e2 := time.Parse("2006-01-02T15:04", *body.ExpiresAt); e2 == nil {
                                t = t2
                        } else if t3, e3 := time.Parse("2006-01-02", *body.ExpiresAt); e3 == nil {
                                t = t3
                        } else {
                                apiError(w, http.StatusUnprocessableEntity, "expiresAt must be an ISO timestamp")
                                return
                        }
                }
                expires = t.UTC().Format(time.RFC3339)
        }
        priv, err := wg.GeneratePrivateKey()
        if err != nil {
                apiError(w, http.StatusInternalServerError, err.Error())
                return
        }
        pub, _ := wg.PublicKeyFromPrivate(priv)
        if existing, _ := s.Store.GetPeerByPub(pub); existing != nil {
                apiError(w, http.StatusConflict, "Duplicate key")
                return
        }
        psk, err := wg.GeneratePSK()
        if err != nil {
                apiError(w, http.StatusInternalServerError, err.Error())
                return
        }
        ip, err := s.Store.NextFreeIPv4(ifc.ID, ifc.IPv4CIDR, ifc.Address)
        if err != nil {
                apiError(w, http.StatusUnprocessableEntity, err.Error())
                return
        }
        dns, _ := s.Store.GetSetting(store.KeyClientDNS, "")
        keep64, _ := s.Store.GetIntSetting(store.KeyClientKeepalive, 0)
        allowed, _ := s.Store.GetSetting(store.KeyClientAllowedIPs, "0.0.0.0/0")
        p := &store.Peer{
                InterfaceID:      ifc.ID,
                Name:             name,
                PublicKey:        pub,
                PrivateKey:       priv,
                PresharedKey:     psk,
                AllowedIPs:       ip,
                ClientAllowedIPs: allowed,
                IPv4Address:      strings.TrimSuffix(ip, "/32"),
                Dns:              dns,
                Keepalive:        int(keep64),
                Enabled:          1,
                ExpiresAt:        expires,
                LastRxRaw:        -1,
                LastTxRaw:        -1,
        }
        newID, err := s.Store.CreatePeer(p)
        if err != nil {
                apiError(w, http.StatusInternalServerError, err.Error())
                return
        }
        p.ID = newID
        s.Store.InsertEvent("peer.create", p.ID, p.Name+" — created via API ("+ip+")")
        if err := s.Apply.ReconcileInterface(ifc); err != nil {
                _ = s.Apply.RecordSyncError(map[string]error{ifc.Device: err})
        }
        apiOK(w, map[string]any{"success": true, "clientId": newID})
}

// apiClientUpdate mirrors wg-easy's POST /api/client/{id}: a JSON body with
// the wg-easy field names; every omitted field keeps its current value.
func (s *Server) apiClientUpdate(w http.ResponseWriter, r *http.Request) {
        p, ifc, code, err := s.apiLoadClient(r)
        if err != nil {
                apiError(w, code, err.Error())
                return
        }
        var body struct {
                Name                *string   `json:"name"`
                Enabled             *bool     `json:"enabled"`
                ExpiresAt           *string   `json:"expiresAt"` // null clears the expiry
                IPv4Address         *string   `json:"ipv4Address"`
                IPv6Address         *string   `json:"ipv6Address"`
                AllowedIps          *[]string `json:"allowedIps"`
                ServerAllowedIps    *[]string `json:"serverAllowedIps"`
                Dns                 *[]string `json:"dns"`
                MTU                 *int      `json:"mtu"`
                JC                  *int      `json:"jC"`
                JMin                *int      `json:"jMin"`
                JMax                *int      `json:"jMax"`
                I1                  *string   `json:"i1"`
                I2                  *string   `json:"i2"`
                I3                  *string   `json:"i3"`
                I4                  *string   `json:"i4"`
                I5                  *string   `json:"i5"`
                PersistentKeepalive *int      `json:"persistentKeepalive"`
                ServerEndpoint      *string   `json:"serverEndpoint"`
        }
        if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
                apiError(w, http.StatusUnprocessableEntity, "Invalid JSON body")
                return
        }
        applyStr := func(dst *string, v *string) bool {
                if v == nil {
                        return true
                }
                if len(*v) > 300 || strings.ContainsAny(*v, "\r\n") {
                        return false
                }
                *dst = strings.TrimSpace(*v)
                return true
        }
        applyInt := func(dst *int, v *int, lo, hi int) bool {
                if v == nil {
                        return true
                }
                if *v < lo || *v > hi {
                        return false
                }
                *dst = *v
                return true
        }
        if !applyStr(&p.Name, body.Name) || (p.Name == "" || len(p.Name) > 64) {
                apiError(w, http.StatusUnprocessableEntity, "Invalid name")
                return
        }
        if body.ExpiresAt != nil {
                if *body.ExpiresAt == "" {
                        p.ExpiresAt = ""
                } else if t, err := time.Parse(time.RFC3339, strings.ReplaceAll(*body.ExpiresAt, " ", "+")); err == nil {
                        p.ExpiresAt = t.UTC().Format(time.RFC3339)
                } else {
                        apiError(w, http.StatusUnprocessableEntity, "expiresAt must be an ISO timestamp or null")
                        return
                }
        }
        if body.IPv4Address != nil {
                v := strings.TrimSpace(*body.IPv4Address)
                if v != "" && !validCIDRList(hostAddrCIDR(v)) {
                        apiError(w, http.StatusUnprocessableEntity, "Invalid ipv4Address")
                        return
                }
                p.IPv4Address = hostAddr(v)
                p.AllowedIPs = replaceAddrInList(p.AllowedIPs, hostAddr(p.IPv4Address), hostAddr(v))
                p.IPv4Address = hostAddr(v)
        }
        if body.IPv6Address != nil {
                v := strings.TrimSpace(*body.IPv6Address)
                if v != "" && !validCIDRList(v+"/128") && !validCIDRList(v) {
                        apiError(w, http.StatusUnprocessableEntity, "Invalid ipv6Address")
                        return
                }
                p.IPv6Address = hostAddr(v)
        }
        if body.AllowedIps != nil {
                p.ClientAllowedIPs = strings.Join(*body.AllowedIps, ", ")
        }
        if body.ServerAllowedIps != nil {
                p.AllowedIPs = strings.Join(*body.ServerAllowedIps, ", ")
        }
        if body.Dns != nil {
                p.Dns = strings.Join(*body.Dns, ", ")
        }
        if !applyInt(&p.MTU, body.MTU, 0, 9000) ||
                !applyInt(&p.Keepalive, body.PersistentKeepalive, 0, 65535) ||
                !applyInt(&p.Jc, body.JC, 0, 128) ||
                !applyInt(&p.Jmin, body.JMin, 0, 1280) ||
                !applyInt(&p.Jmax, body.JMax, 0, 1280) {
                apiError(w, http.StatusUnprocessableEntity, "Invalid numeric field")
                return
        }
        for _, e := range []struct {
                dst *string
                v   *string
        }{{&p.I1, body.I1}, {&p.I2, body.I2}, {&p.I3, body.I3}, {&p.I4, body.I4}, {&p.I5, body.I5}} {
                if !applyStr(e.dst, e.v) {
                        apiError(w, http.StatusUnprocessableEntity, "Invalid I-value")
                        return
                }
        }
        if body.ServerEndpoint != nil {
                if !applyStr(&p.Endpoint, body.ServerEndpoint) || (p.Endpoint != "" && !validEndpoint(p.Endpoint)) {
                        apiError(w, http.StatusUnprocessableEntity, "Invalid serverEndpoint")
                        return
                }
        }
        if !validCIDRList(p.AllowedIPs) || !validPeerNetFields(p.ClientAllowedIPs, p.Dns, p.Endpoint, p.Keepalive, p.MTU) {
                apiError(w, http.StatusUnprocessableEntity, "Invalid network fields")
                return
        }
        others, _ := s.Store.ListPeers(ifc.ID)
        if _, err := checkPeerAllowedIPs(p, ifc, others); err != nil {
                apiError(w, http.StatusUnprocessableEntity, err.Error())
                return
        }
        if ifc.IsAWG == 1 {
                if msgs, _ := validateAWGClientOverride(ifc, p.Jc, p.Jmin, p.Jmax, p.I1, p.I2, p.I3, p.I4, p.I5, p.Cpad); len(msgs) > 0 {
                        apiError(w, http.StatusUnprocessableEntity, awgErrorsToFlash(msgs))
                        return
                }
        }
        if err := s.Store.UpdatePeerEditable(p); err != nil {
                apiError(w, http.StatusInternalServerError, err.Error())
                return
        }
        if body.Enabled != nil {
                if err := s.Store.SetPeerEnabled(p.ID, *body.Enabled); err != nil {
                        apiError(w, http.StatusInternalServerError, err.Error())
                        return
                }
                poller.ClearAutoDisableMarks(s.Store, p.ID)
                if *body.Enabled {
                        _, _ = s.Store.DB.Exec(`UPDATE peers SET last_rx_raw=-1, last_tx_raw=-1 WHERE id=?`, p.ID)
                }
        }
        s.Store.InsertEvent("peer.edit", p.ID, p.Name+" — updated via API")
        if err := s.Apply.ReconcileInterface(ifc); err != nil {
                _ = s.Apply.RecordSyncError(map[string]error{ifc.Device: err})
        }
        apiOK(w, map[string]any{"success": true})
}

// hostAddrCIDR turns "10.8.0.2" or "10.8.0.2/32" into a valid-CIDR string.
func hostAddrCIDR(v string) string {
        if strings.Contains(v, "/") {
                return v
        }
        return v + "/32"
}

func replaceAddrInList(list, oldHost, newHost string) string {
        if oldHost == newHost {
                return list
        }
        parts := strings.Split(list, ",")
        for i := range parts {
                p := strings.TrimSpace(parts[i])
                if hostAddr(p) == oldHost {
                        if strings.Contains(newHost, "/") {
                                parts[i] = newHost
                        } else if strings.Contains(p, "/") {
                                parts[i] = p[:strings.Index(p, "/")+1] + newHost
                        } else {
                                parts[i] = newHost
                        }
                }
        }
        return strings.Join(parts, ", ")
}

func (s *Server) apiClientDelete(w http.ResponseWriter, r *http.Request) {
        p, ifc, code, err := s.apiLoadClient(r)
        if err != nil {
                apiError(w, code, err.Error())
                return
        }
        if err := s.Store.DeletePeer(p.ID); err != nil {
                apiError(w, http.StatusInternalServerError, err.Error())
                return
        }
        poller.ClearAutoDisableMarks(s.Store, p.ID)
        s.Store.InsertEvent("peer.delete", 0, p.Name+" — deleted via API")
        if err := s.Apply.ReconcileInterface(ifc); err != nil {
                _ = s.Apply.RecordSyncError(map[string]error{ifc.Device: err})
        }
        apiOK(w, map[string]any{"success": true})
}

func (s *Server) apiClientEnable(enable bool) http.HandlerFunc {
        return func(w http.ResponseWriter, r *http.Request) {
                p, ifc, code, err := s.apiLoadClient(r)
                if err != nil {
                        apiError(w, code, err.Error())
                        return
                }
                if enable && p.ExpiresAt != "" {
                        if t, err := time.Parse(time.RFC3339, p.ExpiresAt); err == nil && time.Now().After(t) {
                                apiError(w, http.StatusUnprocessableEntity, "Client is expired. Please update the expiration date first.")
                                return
                        }
                }
                if err := s.Store.SetPeerEnabled(p.ID, enable); err != nil {
                        apiError(w, http.StatusInternalServerError, err.Error())
                        return
                }
                poller.ClearAutoDisableMarks(s.Store, p.ID)
                if enable {
                        _, _ = s.Store.DB.Exec(`UPDATE peers SET last_rx_raw=-1, last_tx_raw=-1 WHERE id=?`, p.ID)
                        s.Store.InsertEvent("peer.enable", p.ID, p.Name+" — enabled via API")
                } else {
                        s.Store.InsertEvent("peer.disable.manual", p.ID, p.Name+" — disabled via API")
                }
                if err := s.Apply.ReconcileInterface(ifc); err != nil {
                        _ = s.Apply.RecordSyncError(map[string]error{ifc.Device: err})
                }
                apiOK(w, map[string]any{"success": true})
        }
}

// apiClientOTL issues a fresh one-time link: {success:true, oneTimeLink:"/cnf/<token>"}.
func (s *Server) apiClientOTL(w http.ResponseWriter, r *http.Request) {
        p, _, code, err := s.apiLoadClient(r)
        if err != nil {
                apiError(w, code, err.Error())
                return
        }
        b := make([]byte, 16)
        if _, err := rand.Read(b); err != nil {
                apiError(w, http.StatusInternalServerError, err.Error())
                return
        }
        token := hex.EncodeToString(b)
        now := time.Now().Unix()
        exp := now + 3*60 // same lifetime as wg-easy's one-time links
        if err := s.Store.UpsertOneTimeLink(p.ID, token, now, exp); err != nil {
                apiError(w, http.StatusInternalServerError, err.Error())
                return
        }
        s.Store.CleanOneTimeLinks(now)
        s.Store.InsertEvent("peer.otl", p.ID, p.Name+" — one-time link issued (valid 3 minutes)")
        apiOK(w, map[string]any{"success": true, "oneTimeLink": "/cnf/" + token})
}

// handleOTLConfig serves a client config through a one-time link token
// (public endpoint, token expires; mirrors wg-easy's /cnf/<id>).
func (s *Server) handleOTLConfig(w http.ResponseWriter, r *http.Request) {
        token := r.PathValue("token")
        peerID := s.Store.GetOneTimeLink(token, time.Now().Unix())
        if peerID == 0 {
                http.Error(w, "This one-time link is invalid or has expired.", http.StatusNotFound)
                return
        }
        p, err := s.Store.GetPeer(peerID)
        if err != nil || p == nil {
                http.Error(w, "Client not found", http.StatusNotFound)
                return
        }
        ifc, err := s.Store.GetInterface(p.InterfaceID)
        if err != nil || ifc == nil {
                http.Error(w, "Interface not found", http.StatusInternalServerError)
                return
        }
        conf := s.ClientConfig(ifc, p, r.Host)
        w.Header().Set("Content-Type", "text/plain; charset=utf-8")
        w.Header().Set("Content-Disposition", contentDisposition(p.Name))
        _, _ = w.Write([]byte(conf))
}

func (s *Server) apiClientConfig(w http.ResponseWriter, r *http.Request) {
        p, _, code, err := s.apiLoadClient(r)
        if err != nil {
                apiError(w, code, err.Error())
                return
        }
        ifc, _ := s.Store.GetInterface(p.InterfaceID)
        if ifc == nil {
                apiError(w, http.StatusInternalServerError, "Interface not found")
                return
        }
        conf := s.ClientConfig(ifc, p, r.Host)
        w.Header().Set("Content-Disposition", fmt.Sprintf("attachment; filename=%q", cleanClientFilename(p.Name, p.ID)+".conf"))
        w.Header().Set("Content-Type", "application/octet-stream")
        _, _ = w.Write([]byte(conf))
}

// cleanClientFilename mirrors wg-easy's cleanClientFilename.
func cleanClientFilename(name string, id int64) string {
        var b strings.Builder
        for _, r := range name {
                if r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' ||
                        r == '_' || r == '=' || r == '+' || r == '.' || r == '-' {
                        b.WriteRune(r)
                } else {
                        b.WriteRune('-')
                }
        }
        out := b.String()
        for strings.Contains(out, "--") {
                out = strings.ReplaceAll(out, "--", "-")
        }
        out = strings.Trim(out, "-")
        if len(out) > 32 {
                out = out[:32]
        }
        out = strings.Trim(out, "-")
        if out == "" {
                out = strconv.FormatInt(id, 10)
        }
        return out
}

// qrSVG renders the config as a minimal SVG QR code (no external deps:
// the module matrix comes from skip2/go-qrcode's Bitmap()).
func qrSVG(conf string) (string, error) {
        qr, err := qrcodeNew(conf)
        if err != nil {
                return "", err
        }
        m := qr.Bitmap()
        n := len(m)
        var b strings.Builder
        b.WriteString(`<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 `)
        b.WriteString(strconv.Itoa(n) + " " + strconv.Itoa(n))
        b.WriteString(`" shape-rendering="crispEdges" stroke="none">`)
        b.WriteString(`<rect width="100%" height="100%" fill="#ffffff"/>`)
        b.WriteString(`<path fill="#000000" d="`)
        for y := 0; y < n; y++ {
                for x := 0; x < n; x++ {
                        if m[y][x] {
                                b.WriteString("M" + strconv.Itoa(x) + "," + strconv.Itoa(y) + "h1v1h-1z")
                        }
                }
        }
        b.WriteString(`"/></svg>`)
        return b.String(), nil
}

func (s *Server) apiClientQR(w http.ResponseWriter, r *http.Request) {
        p, _, code, err := s.apiLoadClient(r)
        if err != nil {
                apiError(w, code, err.Error())
                return
        }
        ifc, _ := s.Store.GetInterface(p.InterfaceID)
        if ifc == nil {
                apiError(w, http.StatusInternalServerError, "Interface not found")
                return
        }
        conf := s.ClientConfig(ifc, p, r.Host)
        svg, err := qrSVG(conf)
        if err != nil {
                apiError(w, http.StatusUnprocessableEntity, "This config is too large for a QR code - download the .conf file instead")
                return
        }
        w.Header().Set("Content-Type", "image/svg+xml")
        w.Header().Set("Cache-Control", "no-store")
        _, _ = w.Write([]byte(svg))
}
