package server

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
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

// isMaxBytesError reports whether a JSON decode failed because the request
// body exceeded the limit set with http.MaxBytesReader.
func isMaxBytesError(err error) bool {
	var m *http.MaxBytesError
	return errors.As(err, &m)
}

// apiAuth authenticates an /api request via session cookie or HTTP Basic.
func (s *Server) apiAuth(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if c, err := r.Cookie(sessionCookie); err == nil && c.Value != "" {
			if sess, err := s.Store.GetSession(c.Value); err == nil && sess.ExpiresAt >= time.Now().Unix() {
				if admin, err := s.Store.GetAdminByID(sess.AdminID); err == nil {
					// Cookie-authenticated state-changing requests need a
					// CSRF defence: an Origin that matches this host, or a
					// custom header a cross-site page cannot set. HTTP Basic
					// is exempt (a browser never attaches it silently).
					if !s.apiCookieCSRFOK(w, r) {
						return
					}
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

// apiCookieCSRFOK guards state-changing API requests that ride the session
// cookie. A cross-site page can make the browser send a "simple" POST with
// the cookie (SameSite=Lax still allows same-site requests, and two ports on
// one IP count as same-site). Two independent checks close that hole:
//
//   - if the browser sent an Origin, it must be exactly this host/scheme;
//   - otherwise a custom header (X-WGPanel-CSRF or X-Requested-With) is
//     required — a cross-origin page cannot set one without a CORS preflight,
//     which this server never grants.
//
// Safe methods (GET/HEAD/OPTIONS) and HTTP Basic requests are exempt.
func (s *Server) apiCookieCSRFOK(w http.ResponseWriter, r *http.Request) bool {
	switch r.Method {
	case http.MethodGet, http.MethodHead, http.MethodOptions:
		return true
	}
	if origin := r.Header.Get("Origin"); origin != "" {
		if !originAllowed(r, origin) {
			apiError(w, http.StatusForbidden, "Cross-origin request refused")
			return false
		}
		return true
	}
	if r.Header.Get("X-WGPanel-CSRF") == "" && r.Header.Get("X-Requested-With") == "" {
		apiError(w, http.StatusForbidden, "Missing CSRF header (send X-WGPanel-CSRF: 1, or use HTTP Basic auth)")
		return false
	}
	return true
}

// originAllowed compares an Origin header with the host the request was
// addressed to. X-Forwarded-Host/Proto are honoured for reverse proxies.
func originAllowed(r *http.Request, origin string) bool {
	u, err := url.Parse(origin)
	if err != nil || u.Host == "" {
		return false
	}
	reqHost := r.Host
	if fh := r.Header.Get("X-Forwarded-Host"); fh != "" {
		reqHost = strings.TrimSpace(strings.Split(fh, ",")[0])
	}
	if !strings.EqualFold(u.Host, reqHost) {
		return false
	}
	scheme := "http"
	if r.TLS != nil {
		scheme = "https"
	}
	if fp := r.Header.Get("X-Forwarded-Proto"); fp != "" {
		scheme = strings.ToLower(strings.TrimSpace(strings.Split(fp, ",")[0]))
	}
	return strings.EqualFold(u.Scheme, scheme)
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
	r.Body = http.MaxBytesReader(w, r.Body, 64<<10)
	if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
		if isMaxBytesError(err) {
			apiError(w, http.StatusRequestEntityTooLarge, "Request body too large")
			return
		}
		apiError(w, http.StatusUnauthorized, "Invalid username or password")
		return
	}
	if body.Username == "" || body.Password == "" {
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
	// WGPanel extras beyond the wg-easy shape (all optional):
	// per-user AmneziaWG 3.x client-side options.
	Cpad                     *string  `json:"contentPaddingAddition,omitempty"`
	RekeyAfterTime           *string  `json:"rekeyAfterTime,omitempty"`
	RekeyTimeout             *string  `json:"rekeyTimeout,omitempty"`
	RejectAfterTime          *string  `json:"rejectAfterTime,omitempty"`
	KeepaliveTimeout         *string  `json:"keepaliveTimeout,omitempty"`
	MaxHandshakeAttempts     *string  `json:"maxHandshakeAttempts,omitempty"`
	PersistentKeepaliveRange *string  `json:"persistentKeepaliveRange,omitempty"`
	Dns                      []string `json:"dns"`
	ServerEndpoint           *string  `json:"serverEndpoint"`
	PreUp                    string   `json:"preUp"`
	PostUp                   string   `json:"postUp"`
	PreDown                  string   `json:"preDown"`
	PostDown                 string   `json:"postDown"`
	InterfaceID              string   `json:"interfaceId"`
	CreatedAt                string   `json:"createdAt"`
	UpdatedAt                string   `json:"updatedAt"`
	OneTimeLink              *otlJSON `json:"oneTimeLink,omitempty"`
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

// isOwnHostRoute reports whether e is exactly the peer's own host route
// (10.7.0.2, 10.7.0.2/32, fd00::2/128). A broader prefix that happens to
// contain the address is a real extra route and must be kept.
func isOwnHostRoute(e, own string) bool {
	if own == "" || hostAddr(e) != own {
		return false
	}
	if i := strings.IndexByte(e, '/'); i >= 0 {
		p := e[i+1:]
		return p == "32" || p == "128"
	}
	return true
}

// serverAllowedIPs returns the peer's server-side AllowedIPs WITHOUT the
// user's own tunnel addresses. wg-easy's API treats the client /32 as
// implicit (the kernel list always contains it) and uses serverAllowedIps
// for the EXTRA routes only; including the /32 made the field differ from
// wg-easy and made a round-trip update fail the "must contain its own
// address" check.
func serverAllowedIPs(p *store.Peer) []string {
	all := splitList(p.AllowedIPs)
	out := make([]string, 0, len(all))
	for _, e := range all {
		if isOwnHostRoute(e, p.IPv4Address) || isOwnHostRoute(e, p.IPv6Address) {
			continue
		}
		out = append(out, e)
	}
	return out
}

// withOwnAddresses prepends the peer's own tunnel addresses to the extra
// server-side routes sent by a wg-easy API client (that field omits them).
func withOwnAddresses(extra []string, ipv4, ipv6 string) string {
	parts := make([]string, 0, len(extra)+2)
	if ipv4 != "" {
		parts = append(parts, ipv4+"/32")
	}
	if ipv6 != "" {
		parts = append(parts, ipv6+"/128")
	}
	for _, e := range extra {
		e = strings.TrimSpace(e)
		if e == "" {
			continue
		}
		if isOwnHostRoute(e, ipv4) || isOwnHostRoute(e, ipv6) {
			continue
		}
		parts = append(parts, e)
	}
	return strings.Join(parts, ", ")
}

func (s *Server) toWGEasyClient(p *store.Peer, ifc *store.Interface, live map[string]wg.PeerDump, threshold int64) wgEasyClient {
	c := wgEasyClient{
		ID:                       p.ID,
		Name:                     p.Name,
		Enabled:                  p.Enabled == 1,
		IPv4Address:              hostAddr(p.IPv4Address),
		IPv6Address:              hostAddr(p.IPv6Address),
		PublicKey:                p.PublicKey,
		ExpiresAt:                isoOrNil(p.ExpiresAt),
		AllowedIps:               nil,
		ServerAllowedIps:         serverAllowedIPs(p),
		PersistentKeepalive:      p.Keepalive,
		MTU:                      p.MTU,
		JC:                       intPtr(p.Jc),
		JMin:                     intPtr(p.Jmin),
		JMax:                     intPtr(p.Jmax),
		I1:                       strPtr(p.I1),
		I2:                       strPtr(p.I2),
		I3:                       strPtr(p.I3),
		I4:                       strPtr(p.I4),
		I5:                       strPtr(p.I5),
		Cpad:                     strPtr(p.Cpad),
		RekeyAfterTime:           strPtr(p.RekeyAfterTime),
		RekeyTimeout:             strPtr(p.RekeyTimeout),
		RejectAfterTime:          strPtr(p.RejectAfterTime),
		KeepaliveTimeout:         strPtr(p.KeepaliveTimeout),
		MaxHandshakeAttempts:     strPtr(p.MaxHsAttempts),
		PersistentKeepaliveRange: strPtr(p.KeepaliveRange),
		Dns:                      splitList(p.Dns),
		ServerEndpoint:           strPtr(p.Endpoint),
		InterfaceID:              ifc.Device,
		CreatedAt:                isoStr(p.CreatedAt),
		UpdatedAt:                isoStr(p.UpdatedAt),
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
		// WGPanel extras: per-user AWG 3.x client-side options
		Cpad                     *string `json:"contentPaddingAddition"`
		RekeyAfterTime           *string `json:"rekeyAfterTime"`
		RekeyTimeout             *string `json:"rekeyTimeout"`
		RejectAfterTime          *string `json:"rejectAfterTime"`
		KeepaliveTimeout         *string `json:"keepaliveTimeout"`
		MaxHandshakeAttempts     *string `json:"maxHandshakeAttempts"`
		PersistentKeepaliveRange *string `json:"persistentKeepaliveRange"`
	}
	r.Body = http.MaxBytesReader(w, r.Body, 256<<10)
	if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
		if isMaxBytesError(err) {
			apiError(w, http.StatusRequestEntityTooLarge, "Request body too large")
			return
		}
		apiError(w, http.StatusUnprocessableEntity, "Invalid client data (name is required)")
		return
	}
	if strings.TrimSpace(body.Name) == "" {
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
	if body.Cpad != nil {
		p.Cpad = strings.TrimSpace(*body.Cpad)
	}
	if body.RekeyAfterTime != nil {
		p.RekeyAfterTime = strings.TrimSpace(*body.RekeyAfterTime)
	}
	if body.RekeyTimeout != nil {
		p.RekeyTimeout = strings.TrimSpace(*body.RekeyTimeout)
	}
	if body.RejectAfterTime != nil {
		p.RejectAfterTime = strings.TrimSpace(*body.RejectAfterTime)
	}
	if body.KeepaliveTimeout != nil {
		p.KeepaliveTimeout = strings.TrimSpace(*body.KeepaliveTimeout)
	}
	if body.MaxHandshakeAttempts != nil {
		p.MaxHsAttempts = strings.TrimSpace(*body.MaxHandshakeAttempts)
	}
	if body.PersistentKeepaliveRange != nil {
		p.KeepaliveRange = strings.TrimSpace(*body.PersistentKeepaliveRange)
	}
	if ifc.IsAWG == 1 {
		if msgs, _ := validateAWGClientOverride(ifc, p); len(msgs) > 0 {
			apiError(w, http.StatusUnprocessableEntity, awgErrorsToFlash(msgs))
			return
		}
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
		Name             *string   `json:"name"`
		Enabled          *bool     `json:"enabled"`
		ExpiresAt        *string   `json:"expiresAt"` // null clears the expiry
		IPv4Address      *string   `json:"ipv4Address"`
		IPv6Address      *string   `json:"ipv6Address"`
		AllowedIps       *[]string `json:"allowedIps"`
		ServerAllowedIps *[]string `json:"serverAllowedIps"`
		Dns              *[]string `json:"dns"`
		MTU              *int      `json:"mtu"`
		JC               *int      `json:"jC"`
		JMin             *int      `json:"jMin"`
		JMax             *int      `json:"jMax"`
		I1               *string   `json:"i1"`
		I2               *string   `json:"i2"`
		I3               *string   `json:"i3"`
		I4               *string   `json:"i4"`
		I5               *string   `json:"i5"`
		// WGPanel extras (per-user AWG 3.x client-side options)
		Cpad                     *string `json:"contentPaddingAddition"`
		RekeyAfterTime           *string `json:"rekeyAfterTime"`
		RekeyTimeout             *string `json:"rekeyTimeout"`
		RejectAfterTime          *string `json:"rejectAfterTime"`
		KeepaliveTimeout         *string `json:"keepaliveTimeout"`
		MaxHandshakeAttempts     *string `json:"maxHandshakeAttempts"`
		PersistentKeepaliveRange *string `json:"persistentKeepaliveRange"`
		PersistentKeepalive      *int    `json:"persistentKeepalive"`
		ServerEndpoint           *string `json:"serverEndpoint"`
	}
	r.Body = http.MaxBytesReader(w, r.Body, 256<<10)
	if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
		if isMaxBytesError(err) {
			apiError(w, http.StatusRequestEntityTooLarge, "Request body too large")
			return
		}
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
		if v == "" || !validCIDRList(hostAddrCIDR(v)) {
			apiError(w, http.StatusUnprocessableEntity, "Invalid ipv4Address")
			return
		}
		// Replace the OLD address in the server-side list BEFORE
		// overwriting p.IPv4Address: the previous code read the new
		// value back, so replaceAddrInList was a no-op and every
		// address change died on the "must contain its own address"
		// check (the field-reported 422).
		oldHost := hostAddr(p.IPv4Address)
		newHost := hostAddr(v)
		if oldHost != "" && oldHost != newHost {
			p.AllowedIPs = replaceAddrInList(p.AllowedIPs, oldHost, newHost)
		}
		p.IPv4Address = newHost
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
		// wg-easy omits the client's own /32 from this field; add it
		// back so the stored kernel list keeps passing validation.
		p.AllowedIPs = withOwnAddresses(*body.ServerAllowedIps, p.IPv4Address, p.IPv6Address)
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
	}{
		{&p.I1, body.I1}, {&p.I2, body.I2}, {&p.I3, body.I3}, {&p.I4, body.I4}, {&p.I5, body.I5},
		{&p.Cpad, body.Cpad},
		{&p.RekeyAfterTime, body.RekeyAfterTime}, {&p.RekeyTimeout, body.RekeyTimeout},
		{&p.RejectAfterTime, body.RejectAfterTime}, {&p.KeepaliveTimeout, body.KeepaliveTimeout},
		{&p.MaxHsAttempts, body.MaxHandshakeAttempts}, {&p.KeepaliveRange, body.PersistentKeepaliveRange},
	} {
		if !applyStr(e.dst, e.v) {
			apiError(w, http.StatusUnprocessableEntity, "Invalid I-value or AWG 3.x option")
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
		if msgs, _ := validateAWGClientOverride(ifc, p); len(msgs) > 0 {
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
			} else if slash := strings.Index(p, "/"); slash >= 0 {
				// keep the prefix length, replace only the host part
				// ("10.7.0.2/32" -> "10.7.0.50/32")
				parts[i] = newHost + p[slash:]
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
	// SINGLE USE: wg-easy invalidates the link after the first download.
	// ConsumeOneTimeLink deletes the row and is atomic against concurrent
	// requests (the DELETE's affected-row count decides the winner).
	peerID := s.Store.ConsumeOneTimeLink(token, time.Now().Unix())
	if peerID == 0 {
		http.Error(w, "This one-time link is invalid, has expired or has already been used.", http.StatusNotFound)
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
