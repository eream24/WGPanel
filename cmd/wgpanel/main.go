// wgpanel — persistent user management panel for WireGuard / AmneziaWG.
package main

import (
        "context"
        "crypto/rand"
        "encoding/base64"
        "errors"
        "flag"
        "fmt"
        "log/slog"
        "net"
        "net/http"
        "os"
        "os/signal"
        "path/filepath"
        "strconv"
        "syscall"
        "time"

        "wgpanel/internal/apply"
        "wgpanel/internal/auth"
        "wgpanel/internal/doctor"
        "wgpanel/internal/importer"
        "wgpanel/internal/poller"
        "wgpanel/internal/server"
        "wgpanel/internal/store"
        "wgpanel/internal/wg"
)

const version = "1.4.0"

type stdLogger struct{ l *slog.Logger }

func (s stdLogger) Printf(format string, args ...any) {
        s.l.Info(fmt.Sprintf(format, args...))
}

func logger() stdLogger {
        h := slog.NewTextHandler(os.Stdout, &slog.HandlerOptions{Level: slog.LevelInfo})
        return stdLogger{l: slog.New(h)}
}

func env(key, def string) string {
        if v := os.Getenv(key); v != "" {
                return v
        }
        return def
}

func main() {
        if len(os.Args) < 2 {
                usage()
                return
        }
        log := logger()
        switch os.Args[1] {
        case "serve":
                cmdServe(log)
        case "import":
                cmdImport(log)
        case "passwd":
                cmdPasswd(log)
        case "mock-seed":
                cmdMockSeed(log)
        case "doctor":
                cmdDoctor(log)
        case "version":
                fmt.Println("wgpanel " + version)
        default:
                usage()
        }
}

func usage() {
        fmt.Print(`wgpanel — persistent WireGuard / AmneziaWG user panel

Usage:
  wgpanel serve                         start the panel (default command for the container)
  wgpanel import [flags]                migrate users from wg-easy
      --wg-easy-db PATH                 path to wg-easy.db (default: <data-dir>/wg-easy.db)
      --conf PATH                       path to wg0.conf (default: <data-dir>/wg0.conf)
      --data-dir PATH                   panel data directory (default: /etc/wireguard)
      --force                           wipe existing panel rows before importing
  wgpanel passwd [flags]                set an admin password
      --user NAME --password PASS
  wgpanel mock-seed [flags]             create demo data (mock mode, for UI preview)
  wgpanel doctor                        diagnose why clients cannot connect:
                                        checks panel.db, wg0.conf, kernel device,
                                        listen port, peers/PSKs, module, hooks
  wgpanel version

Environment:
  WGPANEL_DATA_DIR      data directory (default /etc/wireguard)
  WGPANEL_LISTEN        panel listen address (default :51821)
  WGPANEL_POLL_SECONDS  stats poll interval (default 15)
  WGPANEL_WG_BIN        auto | wg | awg (default auto)
  WGPANEL_MOCK          1 = run without kernel access (demo/test)
  WGPANEL_AUTO_IMPORT   1 = auto-import wg-easy.db on first boot (default 1)
  WGPANEL_ADMIN_USER    first-run admin username (default admin)
  WGPANEL_ADMIN_PASSWORD first-run admin password (default: random, printed to log)

A successful (auto-)import writes the marker file <data-dir>/.panel-imported.
If panel.db is later lost or replaced by an empty database, auto-import will
NOT run again on the next boot (so old deleted users do not silently come
back) — restore panel.db from a backup, or run 'wgpanel import --force' to
re-import deliberately, or delete the marker to allow a fresh auto-import.
`)
}

func dataDir(flagDir string) string {
        if flagDir != "" {
                return flagDir
        }
        return env("WGPANEL_DATA_DIR", "/etc/wireguard")
}

func openStore(dir string) (*store.Store, error) {
        // First run: the data directory may not exist yet.
        if err := os.MkdirAll(dir, 0o700); err != nil {
                return nil, err
        }
        return store.Open(filepath.Join(dir, "panel.db"))
}

// ---- serve ----

func cmdServe(log stdLogger) {
        fs := flag.NewFlagSet("serve", flag.ExitOnError)
        dirFlag := fs.String("data-dir", "", "panel data directory")
        listen := fs.String("listen", "", "listen address")
        fs.Parse(os.Args[2:])

        dir := dataDir(*dirFlag)
        addr := *listen
        if addr == "" {
                addr = env("WGPANEL_LISTEN", ":51821")
        }
        mock := env("WGPANEL_MOCK", "") == "1"

        st, err := openStore(dir)
        if err != nil {
                log.Printf("open store: %v", err)
                os.Exit(1)
        }

        // auto-import on first boot
        autoImport := env("WGPANEL_AUTO_IMPORT", "1") != "0"
        if autoImport {
                if n, _ := st.CountInterfaces(); n == 0 {
                        wgEasy := filepath.Join(dir, "wg-easy.db")
                        marker := filepath.Join(dir, ".panel-imported")
                        if _, mErr := os.Stat(marker); mErr == nil {
                                // A previous import already happened but the panel DB no
                                // longer has any interface — panel.db was most likely lost
                                // or replaced (wrong mount, deleted, restored from scratch).
                                // NEVER silently re-import the old wg-easy database here:
                                // deleted users would come back and all counters reset.
                                log.Printf("WARNING: no interfaces in panel.db but %s exists — "+
                                        "the database was probably lost or mis-mounted. "+
                                        "Refusing to silently re-import old wg-easy users. "+
                                        "Restore panel.db from a backup (Settings → Download database backup), "+
                                        "or run 'wgpanel import --force' to re-import deliberately, "+
                                        "or delete %s to allow a fresh auto-import.", wgEasy, marker)
                        } else if _, sErr := os.Stat(wgEasy); sErr == nil {
                                log.Printf("no interfaces found; importing from %s ...", wgEasy)
                                sum, err := importer.Run(importer.Options{
                                        Store: st, WgEasyDB: wgEasy, WgConf: filepath.Join(dir, "wg0.conf"),
                                        Log: log,
                                })
                                if err != nil {
                                        log.Printf("auto-import failed: %v", err)
                                } else {
                                        log.Printf("import done: interfaces=%d peers=%d (enabled=%d, disabled=%d, conf-only=%d)",
                                                sum.Interfaces, sum.Peers, sum.PeersEnabled, sum.PeersDisabled, sum.ConfOnlyPeers)
                                        for _, w := range sum.Warnings {
                                                log.Printf("import warning: %s", w)
                                        }
                                        // remember the import so a later panel.db loss cannot
                                        // silently resurrect the old wg-easy state
                                        if wErr := os.WriteFile(marker, []byte("imported "+time.Now().UTC().Format(time.RFC3339)+"\n"), 0o600); wErr != nil {
                                                log.Printf("write import marker: %v", wErr)
                                        }
                                }
                        }
                }
        }

        // bootstrap admin
        if n, _ := st.CountAdmins(); n == 0 {
                user := env("WGPANEL_ADMIN_USER", "admin")
                pass := env("WGPANEL_ADMIN_PASSWORD", "")
                if pass == "" {
                        b := make([]byte, 12)
                        _, _ = rand.Read(b)
                        pass = base64.RawURLEncoding.EncodeToString(b)
                        log.Printf("no admin exists; generated password for %q: %s", user, pass)
                }
                hash, err := auth.HashPassword(pass)
                if err != nil {
                        log.Printf("hash password: %v", err)
                        os.Exit(1)
                }
                if _, err := st.CreateAdmin(user, hash); err != nil {
                        log.Printf("create admin: %v", err)
                        os.Exit(1)
                }
                log.Printf("admin %q created", user)
        }

        // wireguard runner
        var isAWG bool
        switch env("WGPANEL_WG_BIN", "auto") {
        case "awg":
                isAWG = true
        case "wg":
                isAWG = false
        default:
                isAWG, _ = wg.Detect()
        }
        if mock {
                isAWG = true
        }
        runner := wg.NewRunner(dir, isAWG, mock)
        log.Printf("wireguard toolchain: %s (mock=%v)", map[bool]string{true: "awg", false: "wg"}[isAWG], mock)

        ap := &apply.Applier{Store: st, Runner: runner, Log: log}

        // kernel readiness for AmneziaWG: without the out-of-tree amneziawg
        // module every 'ip link add type amneziawg' fails with "Unknown device
        // type". Warn once at startup with the exact host-side fix (QuickUp also
        // retries after modprobe).
        if isAWG && !mock {
                if err := wg.AWGKernelSupport(); err != nil {
                        log.Printf("WARNING: %v", err)
                }
        }

        // poll interval
        pollSec, _ := st.GetIntSetting(store.KeyPollSeconds, 0)
        if v, err := strconv.Atoi(env("WGPANEL_POLL_SECONDS", "")); err == nil && v > 0 {
                pollSec = int64(v)
        }
        if pollSec < 5 {
                pollSec = 15
        }

        pl := poller.New(st, runner, ap, time.Duration(pollSec)*time.Second, log)

        srv, err := server.New(st, runner, ap, pl, log)
        if err != nil {
                log.Printf("init server: %v", err)
                os.Exit(1)
        }
        srv.Version = version

        // bring interfaces up before serving
        fails, err := ap.BringUpAll()
        _ = ap.RecordSyncError(fails)
        if err != nil {
                log.Printf("bring up all: %v", err)
        }
        for dev, e := range fails {
                log.Printf("interface %s: %v", dev, e)
        }

        // mock mode: re-seed demo peers into the in-memory device so the UI
        // shows live data even after restarts (demo only, ignored otherwise).
        if mock {
                ifcs, _ := st.ListInterfaces()
                for i := range ifcs {
                        if ifcs[i].Enabled == 0 {
                                continue
                        }
                        peers, _ := st.ListPeers(ifcs[i].ID)
                        for j, p := range peers {
                                if p.Enabled == 1 {
                                        runner.MockSeedPeer(ifcs[i].Device, p.PublicKey, j%3 != 2)
                                }
                        }
                }
        }

        httpSrv := &http.Server{
                Addr:              addr,
                Handler:           srv.Handler(),
                ReadHeaderTimeout: 10 * time.Second,
        }
        // Bind BEFORE the poller starts and before "listening" is announced:
        // a port conflict is a fatal configuration error and must exit with
        // a non-zero code — the previous version fell through to the graceful
        // shutdown path and printed "stopped cleanly" with exit code 0, which
        // looked like a healthy container that had shut itself down.
        ln, err := net.Listen("tcp", addr)
        if err != nil {
                log.Printf("fatal: cannot listen on %s: %v — is another instance (or any service) already using this port?", addr, err)
                _ = st.Close()
                os.Exit(1)
        }

        pl.Start()

        errCh := make(chan error, 1)
        go func() {
                log.Printf("panel listening on %s", addr)
                errCh <- httpSrv.Serve(ln)
        }()

        var serveErr error
        sig := make(chan os.Signal, 1)
        signal.Notify(sig, syscall.SIGINT, syscall.SIGTERM)

        select {
        case s := <-sig:
                log.Printf("received %s — flushing final traffic poll ...", s)
        case err := <-errCh:
                if err != nil && !errors.Is(err, http.ErrServerClosed) {
                        serveErr = err
                        log.Printf("http server: %v", err)
                }
        }

        // graceful shutdown: capture the last interval of traffic, then flush.
        ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
        defer cancel()
        _ = httpSrv.Shutdown(ctx)
        pl.FinalPoll()
        pl.Stop()
        _ = st.Checkpoint()
        _ = st.Close()
        if serveErr != nil {
                // The HTTP listener died unexpectedly (port conflict at boot,
                // socket failure): report failure, not a clean stop.
                os.Exit(1)
        }
        log.Printf("stopped cleanly")
}

// ---- import ----

func cmdImport(log stdLogger) {
        fs := flag.NewFlagSet("import", flag.ExitOnError)
        dirFlag := fs.String("data-dir", "", "panel data directory")
        wgEasy := fs.String("wg-easy-db", "", "path to wg-easy.db")
        conf := fs.String("conf", "", "path to wg0.conf")
        force := fs.Bool("force", false, "wipe existing panel rows first")
        fs.Parse(os.Args[2:])

        dir := dataDir(*dirFlag)
        if *wgEasy == "" {
                *wgEasy = filepath.Join(dir, "wg-easy.db")
        }
        if *conf == "" {
                *conf = filepath.Join(dir, "wg0.conf")
        }
        st, err := openStore(dir)
        if err != nil {
                log.Printf("open store: %v", err)
                os.Exit(1)
        }
        defer st.Close()

        sum, err := importer.Run(importer.Options{
                Store: st, WgEasyDB: *wgEasy, WgConf: *conf, Force: *force, Log: log,
        })
        if err != nil {
                log.Printf("import failed: %v", err)
                os.Exit(1)
        }
        // even a manual import counts as "imported": a later panel.db loss must
        // not silently resurrect the old wg-easy state via auto-import
        marker := filepath.Join(dir, ".panel-imported")
        if wErr := os.WriteFile(marker, []byte("imported "+time.Now().UTC().Format(time.RFC3339)+" (manual)\n"), 0o600); wErr != nil {
                log.Printf("write import marker: %v", wErr)
        }
        log.Printf("import done: interfaces=%d peers=%d (enabled=%d, disabled=%d, conf-only=%d)",
                sum.Interfaces, sum.Peers, sum.PeersEnabled, sum.PeersDisabled, sum.ConfOnlyPeers)
        for _, w := range sum.Warnings {
                log.Printf("warning: %s", w)
        }
}

// ---- passwd ----

func cmdPasswd(log stdLogger) {
        fs := flag.NewFlagSet("passwd", flag.ExitOnError)
        dirFlag := fs.String("data-dir", "", "panel data directory")
        user := fs.String("user", "admin", "admin username")
        pass := fs.String("password", "", "new password")
        fs.Parse(os.Args[2:])

        if *pass == "" {
                log.Printf("--password is required")
                os.Exit(1)
        }
        st, err := openStore(dataDir(*dirFlag))
        if err != nil {
                log.Printf("open store: %v", err)
                os.Exit(1)
        }
        defer st.Close()
        hash, err := auth.HashPassword(*pass)
        if err != nil {
                log.Printf("hash: %v", err)
                os.Exit(1)
        }
        a, err := st.GetAdminByUsername(*user)
        if err != nil {
                if _, err := st.CreateAdmin(*user, hash); err != nil {
                        log.Printf("create admin: %v", err)
                        os.Exit(1)
                }
                log.Printf("admin %q created", *user)
                return
        }
        if err := st.UpdateAdminPassword(a.ID, hash); err != nil {
                log.Printf("update: %v", err)
                os.Exit(1)
        }
        log.Printf("password updated for %q", *user)
}

// ---- doctor ----

func cmdDoctor(log stdLogger) {
        fs := flag.NewFlagSet("doctor", flag.ExitOnError)
        dirFlag := fs.String("data-dir", "", "panel data directory")
        fs.Parse(os.Args[2:])
        code := doctor.Run(doctor.Options{
                DataDir:  dataDir(*dirFlag),
                Mock:     env("WGPANEL_MOCK", "") == "1",
                WGBinEnv: env("WGPANEL_WG_BIN", "auto"),
        })
        os.Exit(code)
}

// ---- mock seed (demo) ----

func cmdMockSeed(log stdLogger) {
        fs := flag.NewFlagSet("mock-seed", flag.ExitOnError)
        dirFlag := fs.String("data-dir", "", "panel data directory")
        fs.Parse(os.Args[2:])

        dir := dataDir(*dirFlag)
        st, err := openStore(dir)
        if err != nil {
                log.Printf("open store: %v", err)
                os.Exit(1)
        }
        defer st.Close()

        if n, _ := st.CountInterfaces(); n > 0 {
                log.Printf("interfaces already exist — mock-seed skipped")
                return
        }
        runner := wg.NewRunner(dir, true, true)
        priv, _ := wg.GeneratePrivateKey()
        pub, _ := wg.PublicKeyFromPrivate(priv)
        ifc := &store.Interface{
                Name: "wg0", Device: "wg0", ListenPort: 7745,
                PrivateKey: priv, PublicKey: pub,
                Address: "10.7.0.1/24", IPv4CIDR: "10.7.0.0/24",
                IsAWG: 1,
                Jc:    7, Jmin: 10, Jmax: 1000, S1: 128, S2: 56,
                // H1..H4 must not overlap (same constraint the settings form
                // enforces) — the demo data has to obey its own validation.
                H1: "769588", H2: "518495", H3: "246813", H4: "135797",
                Enabled: 1,
        }
        // demo third-line profile (the same fields a fresh 3.1 interface gets):
        // HeaderProtectionKey + ContentPaddingAddition, S values >= 12.
        if hpk, err := server.GenerateHPK(); err == nil {
                ifc.Hpk = hpk
        }
        ifc.Cpad = "32-128"
        if ifc.S3 < 12 {
                ifc.S3 = 32
        }
        if ifc.S4 < 12 {
                ifc.S4 = 17
        }
        ifcID, err := st.CreateInterface(ifc)
        if err != nil {
                log.Printf("create interface: %v", err)
                os.Exit(1)
        }
        _ = st.SetSetting(store.KeyEndpointHost, "10.7.0.1")

        type demo struct {
                name    string
                quotaGB int
                expiry  string
                enabled bool
                online  bool
        }
        demos := []demo{
                {"alice-office", 100, "", true, true},
                {"bob-phone", 50, "", true, true},
                {"carol-tablet", 0, "", true, true},
                {"dave-laptop", 200, "", true, false},
                {"eve-old", 0, "2025-01-01", true, false},
                {"frank-suspended", 0, "", false, false},
        }
        ip := 2
        for _, d := range demos {
                privP, _ := wg.GeneratePrivateKey()
                pubP, _ := wg.PublicKeyFromPrivate(privP)
                enabled := 0
                if d.enabled {
                        enabled = 1
                }
                var quota int64
                if d.quotaGB > 0 {
                        quota = int64(d.quotaGB) * 1024 * 1024 * 1024
                }
                expires := ""
                if d.expiry != "" {
                        t, _ := time.Parse("2006-01-02", d.expiry)
                        expires = t.Format("2006-01-02T15:04:05Z")
                }
                ipp := fmt.Sprintf("10.7.0.%d", ip)
                ip++
                p := &store.Peer{
                        InterfaceID: ifcID, Name: d.name,
                        PublicKey: pubP, PrivateKey: privP,
                        AllowedIPs: ipp + "/32", ClientAllowedIPs: "0.0.0.0/0",
                        IPv4Address: ipp,
                        Dns:         "1.1.1.1", Keepalive: 25,
                        Enabled: enabled, ExpiresAt: expires,
                        QuotaBytes: quota, LastRxRaw: -1, LastTxRaw: -1,
                }
                pid, err := st.CreatePeer(p)
                if err != nil {
                        log.Printf("create peer: %v", err)
                        continue
                }
                if d.enabled {
                        runner.MockSeedPeer("wg0", pubP, d.online)
                        // seed some historical traffic so the chart is not empty
                        now := time.Now()
                        for i := 13; i >= 0; i-- {
                                day := now.AddDate(0, 0, -i).Format("2006-01-02")
                                rx := int64(80+int(now.UnixNano())%220) * 1024 * 1024
                                tx := int64(20+int(now.UnixNano())%60) * 1024 * 1024
                                _ = st.UpsertTraffic(pid, day, rx, tx)
                        }
                        if d.online {
                                _ = st.UpsertTraffic(pid, now.Format("2006-01-02"), 512*1024*1024, 130*1024*1024)
                        }
                }
        }
        _ = st.SetSetting(store.KeyClientDNS, "1.1.1.1")
        _ = st.SetSetting(store.KeyClientKeepalive, "25")
        log.Printf("mock data seeded — start with WGPANEL_MOCK=1 and sign in")
}
