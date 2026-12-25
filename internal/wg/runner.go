package wg

import (
        "bytes"
        "context"
        "errors"
        "fmt"
        "io"
        "os"
        "os/exec"
        "regexp"
        "strconv"
        "strings"
        "sync"
        "syscall"
        "time"

        "wgpanel/internal/proc"
)

// packageLogger receives the rare fork/exec diagnostics (set by cmd/wgpanel
// with the panel's own logger so everything lands in `docker logs`).
var packageLogger Logger = discardLogger{}

// SetLogger installs the logger used for fork/exec EAGAIN diagnostics.
func SetLogger(l Logger) {
        if l == nil {
                packageLogger = discardLogger{}
                return
        }
        packageLogger = l
}

type discardLogger struct{}

func (discardLogger) Printf(string, ...any) {}

// ---- child process execution ----
//
// Every external command runs through runCmd, which provides the two
// guarantees the "fork/exec /usr/bin/awg-quick: resource temporarily
// unavailable" incident class needs:
//
//  1. Each attempt starts the child via proc.StartWait, so the PID-1 zombie
//     reaper can prove the child is being collected by us and never races
//     with os/exec for its exit status.
//  2. A fork/exec EAGAIN (a MOMENTARY task-limit hit — the child never
//     started) is retried with a short backoff instead of failing the whole
//     apply/poll cycle. A command that RAN and exited non-zero is never
//     retried — retrying real command failures would repeat real mistakes.

var execBackoff = []time.Duration{150 * time.Millisecond, 350 * time.Millisecond, 750 * time.Millisecond}

// startWaitFn is the start/wait hook runCmd uses; tests replace it to
// simulate fork/exec EAGAIN without real resource exhaustion.
var startWaitFn = proc.StartWait

var eagainDiagOnce sync.Once

type timeoutError struct{ timeout time.Duration }

func (e *timeoutError) Error() string { return "timed out after " + e.timeout.String() }

func isTimeout(err error) bool {
        var te *timeoutError
        return errors.As(err, &te)
}

// runCmd executes name with args under timeout, writing stdout to stdoutW and
// stderr to stderrW (nil = discard). Every attempt builds a fresh command.
// Returns a *timeoutError when the deadline killed the child — normalized
// explicitly here, because os/exec reports a deadline kill as a plain
// "signal: killed" *ExitError (the ctx error loses to the exit error in
// Cmd.Wait), and callers MUST be able to tell "the command never finished"
// apart from "the command ran and exited non-zero" (see DeviceExists:
// the killed case must NOT read as "the device is absent").
// execWaitDelay bounds how long Wait() keeps waiting for the output pipes after the
// command itself has finished (see runCmd).
const execWaitDelay = 3 * time.Second

func runCmd(timeout time.Duration, stdoutW, stderrW io.Writer, name string, args ...string) error {
        for attempt := 0; ; attempt++ {
                ctx, cancel := context.WithTimeout(context.Background(), timeout)
                cmd := exec.CommandContext(ctx, name, args...)
                // A background child that inherited our stdout/stderr (amneziawg-go started with
                // LOG_LEVEL set, or a PostUp hook that leaves a process running) keeps the capture
                // pipes open forever. Without WaitDelay Wait() never returned, the apply froze and
                // at boot the panel never started serving. The timeout could not help either.
                cmd.WaitDelay = execWaitDelay
                if stdoutW != nil {
                        cmd.Stdout = stdoutW
                }
                if stderrW != nil {
                        cmd.Stderr = stderrW
                }
                err := startWaitFn(cmd)
                cancel()
                // Classify the outcome of a run that the deadline overlapped:
                //   - process finished successfully → success, even if the
                //     deadline raced with its exit or the leftover pipe had to
                //     be cut (ErrWaitDelay): the command DID complete.
                //   - process did NOT finish → timeoutError: the deadline
                //     killed it (possibly with WaitDelay cutting the pipes it
                //     left behind). A plain *ExitError("signal: killed") here
                //     is the deadline kill, never a real result.
                // A run that never started (fork/exec failure) has no
                // ProcessState and keeps its original error.
                if cmd.ProcessState != nil && ctx.Err() == context.DeadlineExceeded {
                        if cmd.ProcessState.Success() {
                                err = nil
                        } else {
                                err = &timeoutError{timeout}
                        }
                } else if errors.Is(err, exec.ErrWaitDelay) && cmd.ProcessState != nil && cmd.ProcessState.Success() {
                        // The command itself succeeded; only the leftover pipe had to be cut.
                        err = nil
                }
                if !proc.IsForkEAGAIN(err) || attempt >= len(execBackoff) {
                        if proc.IsForkEAGAIN(err) {
                                eagainDiagOnce.Do(func() {
                                        packageLogger.Printf("fork/exec still failing after %d retries (%v) — the panel cannot create child processes right now. Environment: %s. If this repeats, raise the container task limit (docker run --pids-limit) or check the host ulimit -u / LXC pids.max",
                                                attempt, err, proc.DiagnoseFork())
                                })
                        }
                        return err
                }
                packageLogger.Printf("fork/exec %s failed with EAGAIN (attempt %d/%d) — transient task-limit hit, retrying: %v",
                        name, attempt+1, len(execBackoff)+1, err)
                time.Sleep(execBackoff[attempt])
        }
}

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

        // toolchain version detection (AWG3Support), computed once
        awg3Once    sync.Once
        awg3OK      bool
        awg3Version string

        // tc state: the last confirmed desired limit set per device, so repeated
        // reconciles are a no-op instead of a full teardown/rebuild.
        tcMu      sync.Mutex
        tcApplied map[string][]TcLimit
        tcLast    map[string]TcResult // last build result per device: returned unchanged while the kernel tree is already correct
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

// awgVersionRe extracts the major version from the toolchain banner, e.g.
// "amneziawg-tools v3.1.20260812 — the third line". Note the packaging
// version of the Debian/Ubuntu packages is meaningless (always 1.0.x);
// only `awg --version` answers reliably.
var awgVersionRe = regexp.MustCompile(`v?(\d+)\.\d+`)

// AWG3Support reports whether the toolchain understands the third-line
// (AWG 3.x) parameters — HeaderProtectionKey, ContentPaddingAddition, the
// randomized timers, RandomTrailers and DisableCookies. An older `awg
// setconf` REJECTS unknown keys, so the panel must never write them unless
// the major version is 3+. The result is detected once and cached.
func (r *Runner) AWG3Support() (ok bool, version string) {
        r.awg3Once.Do(func() {
                switch {
                case r.Mock:
                        r.awg3OK, r.awg3Version = true, "mock (pretends 3.1)"
                case !r.AWG:
                        r.awg3OK, r.awg3Version = false, "wg (plain WireGuard)"
                default:
                        var out bytes.Buffer
                        err := runCmd(toShort, &out, nil, "awg", "--version")
                        v := strings.TrimSpace(out.String())
                        if err != nil {
                                r.awg3OK, r.awg3Version = false, "unknown ("+v+")"
                                break
                        }
                        m := awgVersionRe.FindStringSubmatch(v)
                        major := 0
                        if m != nil {
                                major, _ = strconv.Atoi(m[1])
                        }
                        r.awg3OK = major >= 3
                        r.awg3Version = v
                }
        })
        return r.awg3OK, r.awg3Version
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
        var out bytes.Buffer
        err := runCmd(toShort, &out, nil, r.wgBin(), "show", device, "dump")
        if err != nil {
                if isTimeout(err) {
                        return nil, nil, fmt.Errorf("%s show %s dump failed: timed out after %s", r.wgBin(), device, toShort)
                }
                return nil, nil, fmt.Errorf("%s show %s dump failed: %w", r.wgBin(), device, err)
        }
        return ParseDump(out.String())
}

// DeviceExists reports whether the network device is present.
//
// The error is load-bearing: "the ip command could not even be started" MUST
// NOT be read as "the device is gone". The bool-only version the panel used
// before v1.4.1 did exactly that — during a fork/exec EAGAIN burst every
// reconcile concluded the interface was missing and tried to re-create it
// (awg-quick up) on top of the already-broken environment, producing the
// misleading "quick up wg0: ... resource temporarily unavailable" banner.
// A non-zero exit means the command RAN and the device is simply absent.
func (r *Runner) DeviceExists(device string) (bool, error) {
        if r.Mock {
                r.mu.Lock()
                defer r.mu.Unlock()
                d := r.mockDev[device]
                return d != nil && d.exists, nil
        }
        err := runCmd(toShort, nil, nil, "ip", "link", "show", device)
        if err == nil {
                return true, nil
        }
        var ee *exec.ExitError
        switch {
        case isTimeout(err):
                return false, fmt.Errorf("ip link show %s: %w", device, err)
        case errors.As(err, &ee) && killedBySignal(ee):
                // The command was killed by a signal (OOM kill, external kill) — it
                // never got to answer, so the kernel state is unknown. Reporting
                // "device absent" here would make a reconcile re-create an interface
                // that may still exist.
                return false, fmt.Errorf("ip link show %s: command killed by a signal — kernel state unknown", device)
        case errors.As(err, &ee):
                return false, nil // ran fine; the device is absent
        default:
                return false, fmt.Errorf("ip link show %s: %w", device, err)
        }
}

// IsWGDevice reports whether the device speaks the WireGuard protocol
// (plain wg or AmneziaWG). Ordinary NICs (e.g. the container's eth0) answer
// with "Protocol not supported" — exactly what syncconf would hit — so this
// check turns a cryptic kernel error into a clear configuration hint.
// See DeviceExists for why the error return matters.
func (r *Runner) IsWGDevice(device string) (bool, error) {
        if r.Mock {
                r.mu.Lock()
                defer r.mu.Unlock()
                d := r.mockDev[device]
                return d != nil && d.exists, nil
        }
        err := runCmd(toShort, nil, nil, r.wgBin(), "show", device, "public-key")
        if err == nil {
                return true, nil
        }
        var ee *exec.ExitError
        switch {
        case isTimeout(err):
                return false, fmt.Errorf("%s show %s public-key: %w", r.wgBin(), device, err)
        case errors.As(err, &ee) && killedBySignal(ee):
                return false, fmt.Errorf("%s show %s public-key: command killed by a signal — kernel state unknown", r.wgBin(), device)
        case errors.As(err, &ee):
                return false, nil // ran fine; not a WireGuard/AmneziaWG device
        default:
                return false, fmt.Errorf("%s show %s public-key: %w", r.wgBin(), device, err)
        }
}

// killedBySignal reports whether an ExitError is a process that was killed
// by a signal (OOM kill, deadline kill, external SIGKILL) instead of exiting
// on its own. A killed command never produced a real answer, so callers must
// treat the world state as unknown — not as "the command ran and said no".
func killedBySignal(ee *exec.ExitError) bool {
        ws, ok := ee.Sys().(syscall.WaitStatus)
        return ok && ws.Signaled()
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
                // Desired set unchanged and the kernel tree is intact. Report the result of
                // the build that produced it, so single-user failures stay visible without
                // the tree being torn down and rebuilt again.
                return r.tcLast[device]
        }

        res := r.rebuildTcTree(device, limits, show)
        if res.TreeErr == "" {
                // The tree itself was built. Even if single user rules failed, remember what
                // was applied: the kernel check above (qdisc count) decides whether a rebuild
                // is really needed. Recording only fully clean builds made ONE failing user
                // rebuild — and briefly un-shape — everybody's limits on every reconcile.
                if r.tcApplied == nil {
                        r.tcApplied = map[string][]TcLimit{}
                }
                if r.tcLast == nil {
                        r.tcLast = map[string]TcResult{}
                }
                r.tcApplied[device] = append([]TcLimit(nil), limits...)
                if res.Clean() {
                        delete(r.tcLast, device)
                } else {
                        r.tcLast[device] = res
                }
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
        var out bytes.Buffer
        if err := runCmd(toShort, &out, nil, "tc", "qdisc", "show", "dev", device); err != nil {
                return ""
        }
        return out.String()
}

// tcClassShow returns `tc class show dev X` output (same failure contract
// as tcQdiscShow).
func tcClassShow(device string) string {
        var out bytes.Buffer
        if err := runCmd(toShort, &out, nil, "tc", "class", "show", "dev", device); err != nil {
                return ""
        }
        return out.String()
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
        var combined bytes.Buffer
        err := runCmd(timeout, &combined, &combined, name, args...)
        if err != nil {
                if isTimeout(err) {
                        return fmt.Errorf("%s %s: timed out after %s", name, strings.Join(args, " "), timeout)
                }
                return fmt.Errorf("%s %s: %v: %s", name, strings.Join(args, " "), err, strings.TrimSpace(combined.String()))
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

// MockRemoveDevice drops the fake device again so that ShowDump fails for it
// (test helper: drives the dump-failure code paths in live.go/poller).
func (r *Runner) MockRemoveDevice(device string) {
        r.mu.Lock()
        defer r.mu.Unlock()
        if d := r.mockDev[device]; d != nil {
                d.exists = false
        }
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
