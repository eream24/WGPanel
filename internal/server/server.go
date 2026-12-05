// Package server implements the web UI and JSON API.
package server

import (
        "context"
        "html/template"
        "net/http"
        "strings"
        "sync"
        "time"

        "wgpanel/internal/apply"
        "wgpanel/internal/auth"
        "wgpanel/internal/poller"
        "wgpanel/internal/store"
        "wgpanel/internal/web"
        "wgpanel/internal/wg"
)

const sessionCookie = "wgpanel_session"

// Logger is the minimal logger interface.
type Logger interface {
        Printf(format string, args ...any)
}

// Server holds all dependencies of the web UI.
type Server struct {
        Store  *store.Store
        Runner *wg.Runner
        Apply  *apply.Applier
        Poller *poller.Poller
        Log    Logger
        // Version is the panel version, injected by main (wg-easy API /api/information).
        Version string

        tpl     map[string]*template.Template
        limiter *auth.LoginLimiter

        // live kernel dump cache (live.go): fresh handshake ages and online
        // dots without waiting for the poller
        liveMu sync.Mutex
        live   *liveSnapshot
}

// New builds the server and parses the embedded templates.
func New(st *store.Store, r *wg.Runner, ap *apply.Applier, pl *poller.Poller, log Logger) (*Server, error) {
        s := &Server{
                Store:   st,
                Runner:  r,
                Apply:   ap,
                Poller:  pl,
                Log:     log,
                limiter: auth.NewLoginLimiter(5, 10*time.Minute),
        }
        tpl, err := loadTemplates()
        if err != nil {
                return nil, err
        }
        s.tpl = tpl
        return s, nil
}

func loadTemplates() (map[string]*template.Template, error) {
        pages := []string{"index", "peer", "settings", "login"}
        sets := map[string]*template.Template{}
        for _, p := range pages {
                t, err := template.New("layout").Funcs(funcs).ParseFS(web.Templates(),
                        "layout.gohtml", p+".gohtml")
                if err != nil {
                        return nil, err
                }
                sets[p] = t
        }
        return sets, nil
}

var funcs = template.FuncMap{
        "formatBytes":    formatBytes,
        "formatSpeed":    formatSpeed,
        "formatDate":     formatDate,
        "formatDateTime": formatDateTime,
        "trimPort":       trimPort,
        "divf":           divf,
        "assetV":         func() string { return web.AssetsVersion },
}

// ctxKey carries the session through request context.
type ctxKey struct{}

type sessionCtx struct {
        Session  *store.Session
        Username string
        AdminID  int64
}

// Handler builds the full HTTP handler with all routes.
func (s *Server) Handler() http.Handler {
        mux := http.NewServeMux()

        // public
        mux.HandleFunc("GET /healthz", func(w http.ResponseWriter, r *http.Request) {
                w.WriteHeader(http.StatusOK)
                _, _ = w.Write([]byte("ok"))
        })
        mux.Handle("GET /static/", http.StripPrefix("/static/", cacheStatic(http.FileServer(http.FS(web.Static())))))

        mux.HandleFunc("GET /login", s.handleLoginPage)
        mux.HandleFunc("POST /login", s.handleLoginPost)
        mux.HandleFunc("POST /logout", s.requireAuth(s.handleLogout))

        // authed pages
        mux.HandleFunc("GET /{$}", s.requireAuth(s.handleDashboard))
        mux.HandleFunc("GET /peers/{id}", s.requireAuth(s.handlePeerPage))
        mux.HandleFunc("GET /peers/{id}/config", s.requireAuth(s.handlePeerConfig))
        mux.HandleFunc("GET /peers/{id}/qr.png", s.requireAuth(s.handlePeerQR))
        mux.HandleFunc("GET /settings", s.requireAuth(s.handleSettings))
        mux.HandleFunc("GET /settings/backup.db", s.requireAuth(s.handleBackup))
        mux.HandleFunc("GET /api/stats", s.requireAuth(s.handleAPIStats))

        // authed actions
        mux.HandleFunc("POST /peers/create", s.requireAuth(s.handlePeerCreate))
        mux.HandleFunc("POST /peers/{id}/edit", s.requireAuth(s.handlePeerEdit))
        mux.HandleFunc("POST /peers/{id}/enable", s.requireAuth(s.handlePeerEnable(true)))
        mux.HandleFunc("POST /peers/{id}/disable", s.requireAuth(s.handlePeerEnable(false)))
        mux.HandleFunc("POST /peers/{id}/delete", s.requireAuth(s.handlePeerDelete))
        mux.HandleFunc("POST /peers/{id}/reset-stats", s.requireAuth(s.handlePeerResetStats))
        mux.HandleFunc("POST /settings/general", s.requireAuth(s.handleSettingsGeneral))
        mux.HandleFunc("POST /settings/interface/{id}", s.requireAuth(s.handleSettingsInterface))
        mux.HandleFunc("POST /settings/interface/{id}/restart", s.requireAuth(s.handleInterfaceRestart))
        mux.HandleFunc("POST /settings/password", s.requireAuth(s.handleSettingsPassword))
        mux.HandleFunc("POST /settings/apply", s.requireAuth(s.handleSettingsApply))
        mux.HandleFunc("POST /interfaces/create", s.requireAuth(s.handleInterfaceCreate))

        // wg-easy compatible REST API (api_wgeasy.go) — Basic auth or session
        mux.HandleFunc("GET /api/session", s.apiAuth(s.apiSessionGet))
        mux.HandleFunc("POST /api/session", s.apiSessionPost)
        mux.HandleFunc("DELETE /api/session", s.apiAuth(s.apiSessionDelete))
        mux.HandleFunc("GET /api/information", s.apiInformation)
        mux.HandleFunc("GET /api/client", s.apiAuth(s.apiClientList))
        mux.HandleFunc("POST /api/client", s.apiAuth(s.apiClientCreate))
        mux.HandleFunc("GET /api/client/{id}", s.apiAuth(s.apiClientGet))
        mux.HandleFunc("POST /api/client/{id}", s.apiAuth(s.apiClientUpdate))
        mux.HandleFunc("DELETE /api/client/{id}", s.apiAuth(s.apiClientDelete))
        mux.HandleFunc("POST /api/client/{id}/enable", s.apiAuth(s.apiClientEnable(true)))
        mux.HandleFunc("POST /api/client/{id}/disable", s.apiAuth(s.apiClientEnable(false)))
        mux.HandleFunc("POST /api/client/{id}/generateOneTimeLink", s.apiAuth(s.apiClientOTL))
        mux.HandleFunc("GET /api/client/{id}/configuration", s.apiAuth(s.apiClientConfig))
        mux.HandleFunc("GET /api/client/{id}/qrcode.svg", s.apiAuth(s.apiClientQR))
        // one-time link config download (public, expiring token)
        mux.HandleFunc("GET /cnf/{token}", s.handleOTLConfig)

        return s.securityHeaders(mux)
}

func cacheStatic(next http.Handler) http.Handler {
        return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
                w.Header().Set("Cache-Control", "public, max-age=3600")
                next.ServeHTTP(w, r)
        })
}

func (s *Server) securityHeaders(next http.Handler) http.Handler {
        return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
                h := w.Header()
                h.Set("X-Frame-Options", "DENY")
                h.Set("X-Content-Type-Options", "nosniff")
                h.Set("Referrer-Policy", "same-origin")
                h.Set("Content-Security-Policy",
                        "default-src 'self'; img-src 'self' data:; style-src 'self'; script-src 'self'; frame-ancestors 'none'; base-uri 'self'")
                if !strings.HasPrefix(r.URL.Path, "/static/") {
                        h.Set("Cache-Control", "no-store")
                }
                next.ServeHTTP(w, r)
        })
}

// requireAuth validates the session cookie; POST requests additionally need
// a valid CSRF token.
func (s *Server) requireAuth(next http.HandlerFunc) http.HandlerFunc {
        return func(w http.ResponseWriter, r *http.Request) {
                c, err := r.Cookie(sessionCookie)
                if err != nil || c.Value == "" {
                        s.redirectLogin(w, r)
                        return
                }
                sess, err := s.Store.GetSession(c.Value)
                if err != nil || sess.ExpiresAt < time.Now().Unix() {
                        _ = s.Store.DeleteSession(c.Value)
                        s.redirectLogin(w, r)
                        return
                }
                if r.Method == http.MethodPost {
                        if r.FormValue("csrf") != sess.CSRF {
                                http.Error(w, "invalid CSRF token", http.StatusForbidden)
                                return
                        }
                }
                admin, err := s.Store.GetAdminByID(sess.AdminID)
                if err != nil {
                        s.redirectLogin(w, r)
                        return
                }
                ctx := context.WithValue(r.Context(), ctxKey{}, sessionCtx{
                        Session: sess, Username: admin.Username, AdminID: admin.ID,
                })
                next(w, r.WithContext(ctx))
        }
}

func (s *Server) redirectLogin(w http.ResponseWriter, r *http.Request) {
        http.Redirect(w, r, "/login", http.StatusFound)
}

func fromCtx(r *http.Request) sessionCtx {
        sc, _ := r.Context().Value(ctxKey{}).(sessionCtx)
        return sc
}
