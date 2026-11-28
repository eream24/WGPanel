package wg

import (
        "context"
        "fmt"
        "os"
        "os/exec"
        "regexp"
        "strings"
        "sync"
        "time"
)

// Logger is the minimal logging interface used by the wg package.
type Logger interface {
        Printf(format string, args ...any)
}

// Runner executes the wg/awg binaries. In mock mode every kernel interaction
// is replaced by an in-memory fake, so the panel runs without NET_ADMIN
// (useful for demos, UI development and tests).
type Runner struct {
        AWG     bool // use awg / awg-quick instead of wg / wg-quick
        Mock    bool
        DataDir string

        mu      sync.Mutex
        mockDev map[string]*mockDevice

        // tc state: the last confirmed desired limit set per device, so repeated
        // reconciles are a no-op instead of a full teardown/rebuild.
        tcMu      sync.Mutex
        tcApplied map[string][]TcLimit
}

type mockDevice struct {
        exists bool
        peers  map[string]*mockPeer
}

type mockPeer struct {
        rx, tx int64
        hs     int64
}

// Timeouts for external commands. Without them a hung `awg show`, `ip` or
// syncconf would stall the poller, every web request and shutdown.
const (
        toShort = 5 * time.Second  // ip link, wg show dumps, probe commands
        toSync  = 15 * time.Second // syncconf
        toQuick = 60 * time.Second // wg-quick/awg-quick up/down (spawns daemon, iptables)
        toProbe = 10 * time.Second // modprobe
)

// Detect reports whether the awg toolchain (preferred) or plain wg is available.
func Detect() (isAWG bool, err error) {
        if _, err := exec.LookPath("awg"); err == nil {
                return true, nil
        }
        if _, err := exec.LookPath("wg"); err == nil {
                return false, nil
        }
        return false, fmt.Errorf("neither 'awg' nor 'wg' found in PATH")
}

// NewRunner creates a runner. awg selects the AmneziaWG toolchain.
func NewRunner(dataDir string, awg, mock bool) *Runner {
        return &Runner{AWG: awg, Mock: mock, DataDir: dataDir, mockDev: map[string]*mockDevice{}}
}

func (r *Runner) wgBin() string {
        if r.AWG {
                return "awg"
        }
        return "wg"
}

func (r *Runner) quickBin() string {
        if r.AWG {
                return "awg-quick"
        }
        return "wg-quick"
}

// ShowDump returns the current kernel state of a device.
func (r *Runner) ShowDump(device string) (*InterfaceDump, []PeerDump, error) {
        if r.Mock {
                return r.mockDump(device)
        }
        ctx, cancel := context.WithTimeout(context.Background(), toShort)
        defer cancel()
        out, err := exec.CommandContext(ctx, r.wgBin(), "show", device, "dump").Output()
        if err != nil {
                return nil, nil, fmt.Errorf("%s show %s dump failed: %w", r.wgBin(), device, err)
        }
        return ParseDump(string(out))
}

// DeviceExists reports whether the network device is present.
func (r *Runner) DeviceExists(device string) bool {
        if r.Mock {
                r.mu.Lock()
                defer r.mu.Unlock()
                d := r.mockDev[device]
                return d != nil && d.exists
        }
        ctx, cancel := context.WithTimeout(context.Background(), toShort)
        defer cancel()
        return exec.CommandContext(ctx, "ip", "link", "show", device).Run() == nil
}

// IsWGDevice reports whether the device speaks the WireGuard protocol
// (plain wg or AmneziaWG). Ordinary NICs (e.g. the container's eth0) answer
// with "Protocol not supported" — exactly what syncconf would hit — so this
// check turns a cryptic kernel error into a clear configuration hint.
func (r *Runner) IsWGDevice(device string) bool {
        if r.Mock {
                r.mu.Lock()
                defer r.mu.Unlock()
                d := r.mockDev[device]
                return d != nil && d.exists
        }
        ctx, cancel := context.WithTimeout(context.Background(), toShort)
        defer cancel()
        return exec.CommandContext(ctx, r.wgBin(), "show", device, "public-key").Run() == nil
}

// QuickUp brings the interface up via wg-quick/awg-quick (executes hooks).
func (r *Runner) QuickUp(device, confPath string) error {
        if r.Mock {
                r.mu.Lock()
                defer r.mu.Unlock()
                d := r.mockDev[device]
                if d == nil {
                        d = &mockDevice{peers: map[string]*mockPeer{}}
                        r.mockDev[device] = d
                }
                d.exists = true
                return nil
        }
        err := run(toQuick, r.quickBin(), "up", confPath)
        if err != nil && r.AWG && missingModuleError(err.Error()) {
                // The kernel rejected `ip link add ... type amneziawg` ("Unknown device
                // type") — the out-of-tree amneziawg module is not loaded. In a
                // privileged container with /lib/modules mounted we can load it from
                // here (same effect as running modprobe on the host) and retry once.
                if run(toProbe, "modprobe", "amneziawg") == nil {
                        err = run(toQuick, r.quickBin(), "up", confPath)
                }
        }
        if err != nil && r.AWG && missingModuleError(err.Error()) {
                err = fmt.Errorf("%w — the amneziawg kernel module is not available for the running host kernel; install it on the HOST (Ubuntu/Debian: amneziawg from ppa:amnezia/ppa, or build amneziawg-linux-kernel-module) and restart the container", err)
        }
        return err
}

// missingModuleError recognizes the kernel's reaction to a missing
// amneziawg/wireguard link type (seen verbatim in awg-quick's output:
// "Error: Unknown device type." followed by "Protocol not supported").
func missingModuleError(s string) bool {
        return strings.Contains(s, "Unknown device type") ||
                strings.Contains(s, "Protocol not supported")
}

// AWGKernelSupport verifies that the running kernel can create amneziawg
// links — the same condition wg-easy checks (`modinfo amneziawg`) before
// enabling its experimental AWG mode. It first tries to load the module
// (works in privileged containers with /lib/modules mounted, and on the
// host); if that is impossible, the awg-quick userspace fallback
// (amneziawg-go, shipped in the image like wg-easy does) still covers AWG —
// only when BOTH paths are unavailable does this return an error.
func AWGKernelSupport() error {
        if _, err := os.Stat("/sys/module/amneziawg"); err == nil {
                return nil // kernel module loaded
        }
        if run(toProbe, "modprobe", "amneziawg") == nil {
                return nil // loaded now
        }
        if _, err := exec.LookPath("amneziawg-go"); err == nil {
                // awg-quick prints "Falling back to slow userspace implementation"
                // and runs the interface entirely in userspace — no host changes
                // needed (this is exactly how wg-easy works on module-less hosts).
                return nil
        }
        return fmt.Errorf("kernel module amneziawg is not available and the userspace fallback binary 'amneziawg-go' is not in PATH — install the module on the HOST (Ubuntu/Debian: 'apt install amneziawg' from ppa:amnezia/ppa, needs linux-headers-$(uname -r)) or add amneziawg-go to the image, then restart the container")
}

// DeleteDevice removes the kernel device directly (no hooks, no route
// cleanup): the last-resort path when the quick script cannot bring the
// interface down (e.g. its config file was lost) and a restart must not
// leave a stale device behind.
func (r *Runner) DeleteDevice(device string) error {
        if r.Mock {
                r.mu.Lock()
                defer r.mu.Unlock()
                if d := r.mockDev[device]; d != nil {
                        d.exists = false
                }
                return nil
        }
        return run(toShort, "ip", "link", "del", "dev", device)
}

// QuickDown tears the interface down. confPath must be the FULL path to the
// config file the device was brought up with: wg-quick/awg-quick accept a
// path, but a bare device name would make awg-quick look under its single
// hardcoded directory /etc/amnezia/amneziawg — not where the panel keeps its
// configs (see QuickSearchDir).
func (r *Runner) QuickDown(device, confPath string) error {
        if r.Mock {
                r.mu.Lock()
                defer r.mu.Unlock()
                if d := r.mockDev[device]; d != nil {
                        d.exists = false
                }
                return nil
        }
        return run(toQuick, r.quickBin(), "down", confPath)
}

// QuickSearchDir is the ONE directory the quick scripts search when invoked
// with a bare interface name (verified against the tool sources; there is no
// environment variable to change it):
//
//      awg-quick -> /etc/amnezia/amneziawg   (amneziawg-tools, hardcoded)
//      wg-quick  -> /etc/wireguard           (wireguard-tools)
//
// A bare name is therefore only resolvable if a file (or symlink) exists
// there; the panel keeps that link in sync via the apply package.
func (r *Runner) QuickSearchDir() string {
        if r.AWG {
                return "/etc/amnezia/amneziawg"
        }
        return "/etc/wireguard"
}

// SyncConf applies a stripped config to a running interface without
// restarting it (existing sessions stay connected).
func (r *Runner) SyncConf(device, strippedPath string) error {
        if r.Mock {
                return nil
        }
        return run(toSync, r.wgBin(), "syncconf", device, strippedPath)
}

// TcLimit is one per-user bandwidth limit (Mbps on the tunnel interface).
type TcLimit struct {
        IPv4  string // peer tunnel address, e.g. 10.7.0.5 (no prefix)
        IPv6  string // optional
        Mbps  int
        SeqNo int // unique class/filter sequence number (>= 1)
}

// TcResult carries the outcome of a speed-limit sync. TreeErr marks a
// whole-tree failure (root qdisc / ingress / catch-all) that affects every
// user; UserErr holds per-rule failures keyed by tunnel IPv4 — every other
// user keeps its limit when one rule is rejected.
type TcResult struct {
        TreeErr string
        UserErr map[string]string
}

// Clean reports that every desired limit is live in the kernel.
func (res TcResult) Clean() bool { return res.TreeErr == "" && len(res.UserErr) == 0 }

// ApplySpeedLimits syncs the per-user tc shaping tree on the tunnel device
// with the desired limits:
//   - download (server -> user, egress): HTB class per user = smooth shaping,
//     each class carries an fq_codel child queue (low latency under load)
//   - upload (user -> server, ingress): u32 police = drops above the rate
//
// It is a NO-OP when the kernel already carries exactly the wanted tree.
// The poller reconciles interfaces on every auto-disable/enable and the
// previous version tore the whole tree down and rebuilt it every single
// time — dropped shaped packets for nothing and reset the class statistics
// even when nothing had changed. Now a rebuild only happens when the desired
// set differs from the last applied one or a read-only kernel check shows
// the tree was wiped (device recreated, qdiscs flushed by hand).
// With no limits the qdiscs are removed entirely (fully unlimited, the
// default). Mock mode is a no-op. The tc binary lives in iproute2, which
// the image ships.
func (r *Runner) ApplySpeedLimits(device string, limits []TcLimit) TcResult {
        if r.Mock {
                return TcResult{}
        }
        if _, err := exec.LookPath("tc"); err != nil {
                return TcResult{TreeErr: "tc not found (iproute2) — per-user speed limits are not applied"}
        }

        r.tcMu.Lock()
        defer r.tcMu.Unlock()

        // ONE read-only kernel snapshot for the whole sync: the idempotence
        // probe and (if a rebuild is needed) the ownership checks below share
        // it, so a clean sync costs exactly one `tc qdisc show`.
        show := tcQdiscShow(device)
        if tcEqual(r.tcApplied[device], limits) && show != "" && tcShowMatches(show, len(limits)) {
                // Desired set unchanged and the kernel tree is intact.
                return TcResult{}
        }

        res := r.rebuildTcTree(device, limits, show)
        if res.Clean() {
                if r.tcApplied == nil {
                        r.tcApplied = map[string][]TcLimit{}
                }
                r.tcApplied[device] = append([]TcLimit(nil), limits...)
        }
        return res
}

// tcClassID is the HTB class minor id of per-user rule number seq.
// Minor must stay inside 16 bits (tc classids/handles are 16-bit fields —
// verified against the iproute2 sources): 0x1000+seq <= 0xFFFF for
// seq <= 0xEFFF.
func tcClassID(seq int) string { return fmt.Sprintf("1:%x", 0x1000+seq) }

// tcFqHandle is the fq_codel child qdisc handle of per-user rule seq.
// The handle is the MAJOR number alone and must fit 16 bits: 0x8000+seq
// <= 0xFFFF for seq <= 0x7FFF. (The previous version built "88001:" by
// string-gluing a '8' in front of the hex — a 20-bit number tc rejects,
// so every per-user rule failed and NO user filter was ever installed.)
func tcFqHandle(seq int) string { return fmt.Sprintf("%x:", 0x8000+seq) }

// tcQdiscShow returns `tc qdisc show dev X` output; on any failure it
// returns "", which callers treat as "unknown tree — do not modify".
func tcQdiscShow(device string) string {
        ctx, cancel := context.WithTimeout(context.Background(), toShort)
        defer cancel()
        out, err := exec.CommandContext(ctx, "tc", "qdisc", "show", "dev", device).Output()
        if err != nil {
                return ""
        }
        return string(out)
}

// tcClassShow returns `tc class show dev X` output (same failure contract
// as tcQdiscShow).
func tcClassShow(device string) string {
        ctx, cancel := context.WithTimeout(context.Background(), toShort)
        defer cancel()
        out, err := exec.CommandContext(ctx, "tc", "class", "show", "dev", device).Output()
        if err != nil {
                return ""
        }
        return string(out)
}

// htbDefaultOurs matches the panel's own root HTB signature. The catch-all
// classid minor is 0x1000, and iproute2 prints the HTB default differently
// across versions: old versions print it as plain hex ("default 1000"),
// newer versions print it with an 0x prefix ("default 0x1000" — print_0xhex
// with "%#llx" in q_htb.c). Matching ONLY the old spelling made the cleanup
// believe a freshly printed panel tree belonged to someone else, so the
// last removed speed limit left the root HTB (and the user's class and
// filter) in place until the container was restarted.
var htbDefaultOurs = regexp.MustCompile(`default (?:0x)?1000\b`)

// tcRootIsOurs recognizes the shaping tree the panel builds as its own,
// in two steps:
//
//  1. the root qdisc must be an HTB whose default class minor is 0x1000
//     (old iproute2 prints "default 1000", new iproute2 "default 0x1000");
//  2. `tc class show` must contain the panel's catch-all fingerprint:
//     class 1:1000 at rate 10Gbit (an admin HTB that coincidentally uses
//     default 1000 but shapes a different rate is NOT matched — and an
//     unreadable class list is treated as "not ours", never deleted).
//
// An empty qdisc snapshot (tc failed) is also "not ours" — unknown means
// do-not-modify.
func tcRootIsOurs(show, device string) bool {
        if !strings.Contains(show, "qdisc htb") || !htbDefaultOurs.MatchString(show) {
                return false
        }
        cls := strings.ToLower(tcClassShow(device))
        if cls == "" {
                return false
        }
        return strings.Contains(cls, "class htb 1:1000") && strings.Contains(cls, "rate 10gbit")
}

// rebuildTcTree tears the shaping tree down and recreates it from limits.
// show is a pre-fetched `tc qdisc show` snapshot ("" = unknown) — the single
// kernel read the whole sync uses.
// Per-rule failures never abort the loop — every other user keeps its limit
// and the failing rule is reported back for the UI badge.
//
// With ZERO desired limits it only removes the tree the panel itself built:
// qdiscs the admin installed via PostUp hooks (their own root HTB with a
// different default class, CAKE, netem, an own ingress rule ...) must
// survive a panel that runs with no per-user limits.
func (r *Runner) rebuildTcTree(device string, limits []TcLimit, show string) TcResult {
        res := TcResult{UserErr: map[string]string{}}

        if len(limits) == 0 {
                // The panel owns the tree when it remembers applying limits in
                // THIS process, or when the kernel snapshot carries the panel's
                // own signature (also across restarts, and across old/new
                // iproute2 output formats). Anything else — a foreign HTB with a
                // different default class, CAKE, netem — belongs to the admin's
                // own PostUp setup and must never be touched.
                remembered := len(r.tcApplied[device]) > 0
                rootOurs := remembered || tcRootIsOurs(show, device)
                hasIngress := strings.Contains(show, "qdisc ingress")
                // The panel always pairs ingress with its root tree, so either a
                // remembered applied set or the root signature marks ingress ours.
                ingressOurs := remembered || rootOurs
                if rootOurs {
                        _ = run(toShort, "tc", "qdisc", "del", "dev", device, "root")
                }
                if ingressOurs && hasIngress {
                        _ = run(toShort, "tc", "qdisc", "del", "dev", device, "ingress")
                }
                return res
        }

        // Limits wanted: the panel owns root + ingress — full rebuild so
        // removed per-user rules disappear too.
        _ = run(toShort, "tc", "qdisc", "del", "dev", device, "root")
        _ = run(toShort, "tc", "qdisc", "del", "dev", device, "ingress")
        if err := run(toShort, "tc", "qdisc", "replace", "dev", device, "root", "handle", "1:", "htb", "default", "1000"); err != nil {
                res.TreeErr = fmt.Sprintf("tc qdisc root: %v", err)
                return res
        }
        // The root replace implicitly deleted any child qdiscs of the previous
        // tree; the catch-all and per-user classes are (re)created below.
        // catch-all class for unshaped traffic (no user limit = full line rate)
        if err := run(toShort, "tc", "class", "add", "dev", device, "parent", "1:", "classid", "1:1000", "htb", "rate", "10gbit", "ceil", "10gbit"); err != nil {
                res.TreeErr = fmt.Sprintf("tc class default: %v", err)
                return res
        }
        if err := run(toShort, "tc", "qdisc", "add", "dev", device, "handle", "ffff:", "ingress"); err != nil {
                res.TreeErr = fmt.Sprintf("tc ingress: %v", err)
                return res
        }
        // fq_codel under the catch-all class too: unshaped users keep the full
        // line rate but get sane queueing instead of a bare pfifo.
        if err := run(toShort, "tc", "qdisc", "add", "dev", device, "parent", "1:1000", "handle", "8000:", "fq_codel"); err != nil {
                res.TreeErr = fmt.Sprintf("tc fq_codel catch-all: %v", err)
                return res
        }
        for _, l := range limits {
                if err := r.applyTcRule(device, l); err != nil {
                        res.UserErr[l.IPv4] = err.Error()
                }
        }
        return res
}

// applyTcRule installs the shaping rules of ONE user: HTB class + fq_codel
// child queue (download) and ingress police (upload).
func (r *Runner) applyTcRule(device string, l TcLimit) error {
        classID := tcClassID(l.SeqNo)
        handle := tcFqHandle(l.SeqNo)
        rate := fmt.Sprintf("%dmbit", l.Mbps)
        if err := run(toShort, "tc", "class", "add", "dev", device, "parent", "1:", "classid", classID, "htb", "rate", rate, "ceil", rate); err != nil {
                return fmt.Errorf("tc class %s: %w", classID, err)
        }
        // fq_codel under every class: with small limits a plain pfifo queue
        // builds long bufferbloat delays; fq_codel keeps latency low.
        if err := run(toShort, "tc", "qdisc", "add", "dev", device, "parent", classID, "handle", handle, "fq_codel"); err != nil {
                return fmt.Errorf("tc fq_codel %s: %w", classID, err)
        }
        if l.IPv4 != "" {
                if err := run(toShort, "tc", "filter", "add", "dev", device, "parent", "1:", "protocol", "ip", "prio", "1",
                        "u32", "match", "ip", "dst", l.IPv4+"/32", "flowid", classID); err != nil {
                        return fmt.Errorf("tc filter dst %s: %w", l.IPv4, err)
                }
                if err := run(toShort, "tc", "filter", "add", "dev", device, "parent", "ffff:", "protocol", "ip", "prio", "1",
                        "u32", "match", "ip", "src", l.IPv4+"/32", "police", "rate", rate, "burst", "256k", "drop", "flowid", ":1"); err != nil {
                        return fmt.Errorf("tc police src %s: %w", l.IPv4, err)
                }
        }
        if l.IPv6 != "" {
                if err := run(toShort, "tc", "filter", "add", "dev", device, "parent", "1:", "protocol", "ipv6", "prio", "1",
                        "u32", "match", "ip6", "dst", l.IPv6+"/128", "flowid", classID); err != nil {
                        return fmt.Errorf("tc filter dst6 %s: %w", l.IPv6, err)
                }
        }
        return nil
}

// tcEqual reports whether two desired limit sets are the same shaping plan
// (order-independent; every IPv4 appears at most once).
func tcEqual(a, b []TcLimit) bool {
        if len(a) != len(b) {
                return false
        }
        m := make(map[string]TcLimit, len(a))
        for _, l := range a {
                m[l.IPv4] = l
        }
        for _, l := range b {
                prev, ok := m[l.IPv4]
                if !ok || prev.Mbps != l.Mbps || prev.IPv6 != l.IPv6 {
                        return false
                }
        }
        return true
}

// tcShowMatches reports whether the output of `tc qdisc show dev X` already
// carries exactly the wanted tree: one root HTB, one fq_codel child per
// per-user class plus the catch-all child, and the ingress qdisc — or, for
// zero limits, no shaping at all.
func tcShowMatches(out string, want int) bool {
        if want == 0 {
                return !strings.Contains(out, "htb") && !strings.Contains(out, "ingress")
        }
        return strings.Count(out, "qdisc htb") == 1 &&
                strings.Count(out, "qdisc fq_codel") == want+1 &&
                strings.Contains(out, "qdisc ingress")
}

// WriteTempConf writes content to a temp file for syncconf and returns its path.
func WriteTempConf(content string) (path string, cleanup func(), err error) {
        f, err := os.CreateTemp("", "wgpanel-sync-*.conf")
        if err != nil {
                return "", func() {}, err
        }
        if _, err := f.WriteString(content); err != nil {
                f.Close()
                os.Remove(f.Name())
                return "", func() {}, err
        }
        if err := f.Close(); err != nil {
                os.Remove(f.Name())
                return "", func() {}, err
        }
        name := f.Name()
        return name, func() { os.Remove(name) }, nil
}

func run(timeout time.Duration, name string, args ...string) error {
        ctx, cancel := context.WithTimeout(context.Background(), timeout)
        defer cancel()
        cmd := exec.CommandContext(ctx, name, args...)
        out, err := cmd.CombinedOutput()
        if err != nil {
                if ctx.Err() == context.DeadlineExceeded {
                        return fmt.Errorf("%s %s: timed out after %s", name, strings.Join(args, " "), timeout)
                }
                return fmt.Errorf("%s %s: %v: %s", name, strings.Join(args, " "), err, strings.TrimSpace(string(out)))
        }
        return nil
}

// ---- mock internals ----

func (r *Runner) mockDump(device string) (*InterfaceDump, []PeerDump, error) {
        r.mu.Lock()
        defer r.mu.Unlock()
        d := r.mockDev[device]
        if d == nil || !d.exists {
                return nil, nil, fmt.Errorf("mock: device %s does not exist", device)
        }
        now := time.Now().Unix()
        var peers []PeerDump
        for pub, mp := range d.peers {
                if mp.hs > 0 {
                        // keep "active" mock peers online and growing
                        mp.hs = now
                        mp.rx += int64(20000 + time.Now().UnixNano()%400000)
                        mp.tx += int64(4000 + time.Now().UnixNano()%90000)
                }
                peers = append(peers, PeerDump{
                        PublicKey:     pub,
                        PresharedKey:  "(none)",
                        Endpoint:      "(none)",
                        AllowedIPs:    "",
                        LastHandshake: mp.hs,
                        RxBytes:       mp.rx,
                        TxBytes:       mp.tx,
                        CountersOK:    true,
                })
        }
        return &InterfaceDump{PrivateKey: "mock", PublicKey: "mock", ListenPort: 51820}, peers, nil
}

// MockSeedPeer registers a peer in the fake device state (tests/demo).
// The device is brought up if it does not exist yet.
func (r *Runner) MockSeedPeer(device, pubkey string, online bool) {
        r.mu.Lock()
        defer r.mu.Unlock()
        d := r.mockDev[device]
        if d == nil {
                d = &mockDevice{peers: map[string]*mockPeer{}}
                r.mockDev[device] = d
        }
        d.exists = true
        mp := d.peers[pubkey]
        if mp == nil {
                mp = &mockPeer{}
                d.peers[pubkey] = mp
        }
        if online {
                mp.hs = time.Now().Unix()
        }
}

// MockBump pre-loads counters for a mock peer (tests).
func (r *Runner) MockBump(device, pubkey string, rx, tx int64) {
        r.mu.Lock()
        defer r.mu.Unlock()
        if d := r.mockDev[device]; d != nil {
                if mp := d.peers[pubkey]; mp != nil {
                        mp.rx += rx
                        mp.tx += tx
                }
        }
}

// MockSetCounters sets exact raw counters of a mock peer (tests).
func (r *Runner) MockSetCounters(device, pubkey string, rx, tx int64) {
        r.mu.Lock()
        defer r.mu.Unlock()
        if d := r.mockDev[device]; d != nil {
                if mp := d.peers[pubkey]; mp != nil {
                        mp.rx = rx
                        mp.tx = tx
                }
        }
}

// MockRemovePeer drops a peer from the fake device (tests).
func (r *Runner) MockRemovePeer(device, pubkey string) {
        r.mu.Lock()
        defer r.mu.Unlock()
        if d := r.mockDev[device]; d != nil {
                delete(d.peers, pubkey)
        }
}
