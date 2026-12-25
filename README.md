# WGPanel

A self-hosted user-management panel for **WireGuard / AmneziaWG** servers, written in Go.
Designed as a drop-in replacement for wg-easy with one key difference: **traffic counters are
persistent** — they survive container restarts, interface restarts and peer re-adds, because they
are accumulated as deltas into a WAL-backed SQLite database that lives on your volume.

## Why WGPanel instead of a wg-easy fork?

| | wg-easy 15.x | WGPanel |
|---|---|---|
| Traffic counters | live-only, lost on container restart | persistent (delta accumulation + reset detection) |
| Storage | DB for config, counters in process memory | single `panel.db` (SQLite, WAL) on the volume |
| Peer changes | supported | supported **without** dropping other users (`wg syncconf`) |
| AmneziaWG | experimental env flags | native: `awg` toolchain + Jc/Jmin/Jmax/S1..S4/H1..H4/I1..I5 |
| Quarantine | n/a | quota/expiry → **disable only**, never auto-delete |
| Binary | Node.js app | single static Go binary, all UI assets embedded (no CDN) |

## Core guarantees

1. **No automatic deletion, ever.** Quota exhaustion or expiry only *disables* a peer
   (it is removed from the kernel interface but the row, keys and stats stay in the DB).
   Only an admin can delete a user, and the UI asks for confirmation.
2. **No client-side changes during migration.** Keys, PSKs, IPs, endpoints and AWG parameters
   are imported verbatim from `wg0.conf` + `wg-easy.db`, so existing clients reconnect unchanged.
3. **Graceful shutdown.** On `SIGTERM` (docker stop) the poller runs one final collection, so at
   most one poll interval of traffic (default 15 s) can ever be lost — even on SIGKILL (WAL).

## Architecture

```
┌─ container ──────────────────────────────────────────────┐
│  wgpanel (PID 1, Go binary)                              │
│  ├─ HTTP server  :51821/tcp  UI + JSON API (sessions,    │
│  │                              argon2id, CSRF, CSP)     │
│  ├─ poller       every N s: awg show wg0 dump →         │
│  │               delta accumulation → panel.db (WAL)     │
│  │               quota/expiry checks → auto-disable      │
│  └─ applier      generates wg0.conf, applies via         │
│                  awg syncconf (no interface restart)     │
├─ volume: /etc/wireguard                                  │
│    panel.db   ← persistent counters + config             │
│    wg0.conf   ← generated file (used by awg-quick up)    │
│    wg-easy.db ← (left untouched after import)            │
└──────────────────────────────────────────────────────────┘
```

The counter math (see `internal/wg/dump.go`):

```
delta = cur >= lastRaw ? cur - lastRaw   // normal growth
      : cur                              // kernel counters were reset
```

`lastRaw < 0` means "no baseline yet" (after import or when a peer re-appears), so the first
sighting sets the baseline and does not count pre-existing traffic.

## What's new in v1.4.0 — UI responsiveness & accessibility

A dedicated UI review (Chromium 158 headless, 320–1920 px widths, light + dark themes,
40 test users) drove these fixes:

- **No more horizontal overflow.** The two-column peer layout uses shrinkable
  `minmax(0, 1fr)` tracks (the client-config card no longer leaves the window on
  1024–1366 px laptops), form grids collapse fluidly (`auto-fit`), event messages,
  user names and inline code wrap anywhere, and the settings checkbox rows wrap
  inside their card.
- **Mobile shell.** Below 960 px the sidebar becomes a compact horizontal header
  (~55 px tall instead of a 257 px block that ate a third of the screen in portrait
  and two thirds in landscape); the add-user popover becomes a centered, scrollable
  modal (it used to open inside the narrow header row and inflate it to ~2200 px);
  the users table keeps a sticky **User** column while the remaining columns scroll
  horizontally.
- **The empty yellow bar is gone.** The clock-skew banner carries the `hidden`
  attribute, but `.flash { display: flex }` outranked it — a 24 px empty strip sat
  on top of every page. `[hidden] { display: none !important; }` wins now.
- **Touch targets ≥ 44 px and text ≥ 12 px on phones.** Row buttons (View / Disable
  / Delete, Log out) were 30 px tall, username links 16 px, checkboxes 13×16; badges,
  table headers, IP lines and chart axis text were 10–11.5 px.
- **WCAG AA contrast in light AND dark mode.** The amber Disable button was 2.35:1,
  the "disabled" badge 3.4:1, muted text 4.14:1 and the light end of the primary
  gradient 3.6:1 for white text. All soft-button/badge pairs, muted text, links and
  both gradient stops were re-tinted so every text pair is ≥ 4.5:1 in both themes;
  disabled rows dim via text color instead of opacity, so badges and buttons keep
  full contrast.
- **Theme follows the OS.** The default now tracks `prefers-color-scheme` (live),
  an explicit toggle choice is still remembered and wins.
- **RTL-safe names.** `dir="auto"` on user names, notes and event messages so
  Persian/Arabic names mixed with Latin text and punctuation render correctly.
- **Traffic chart.** The legend no longer overlaps the top gridline ("4.5 TB" label);
  on narrow screens the chart scrolls horizontally instead of shrinking its labels
  to ~5 px.
- **Peer page.** The title shows "User details" (the user name appeared twice), the
  status card shows a one-line "never" instead of a wrapping "never connected", and
  the header card now has the same bottom spacing as every other card.

## What's new in v1.4.1 — config sync self-healing & PID-1 hygiene

v1.4.0 changed ONLY the UI (the whole backend was byte-identical to v1.3.0, verified
by diffing both release binaries). The "config apply failed ... fork/exec
/usr/bin/awg-quick: resource temporarily unavailable" incident was an environment
condition (the panel process momentarily unable to create child processes) that the
panel's architecture turned into a PERMANENT outage. v1.4.1 makes the panel survive
that class of failure instead of merely displaying it:

- **fork/exec EAGAIN retry with backoff.** Every external command (`awg-quick`,
  `ip`, `tc`, `awg show`, ...) is retried up to 4 times (150/350/750 ms) when the
  fork itself failed with "resource temporarily unavailable" — a momentary task-limit
  hit no longer fails the whole apply or poll cycle. A command that RAN and exited
  non-zero is never retried.
- **Self-healing config sync.** An interface whose apply failed is now parked and
  retried by the poller (every minute, error-deduplicated in the log, recovery
  logged) until the kernel is in sync again. Previously ONE failed apply left the
  kernel out of sync until the admin happened to click something again — that is why
  a new user could not connect and a disabled user was not removed.
- **Honest live status.** While dumps fail, the last good snapshot is served for at
  most 90 seconds; past that the panel falls back to database values instead of
  presenting hours-old handshake data as live (the stuck-orange-dot bug). Fresh data
  flows within 3 seconds of the dumps working again.
- **No more "quick up" on unknown state.** If even `ip link show` cannot be started,
  the panel no longer misreads that as "device missing" and tries to re-create the
  interface on top of the broken environment — it reports the real problem and waits
  for the retry.
- **PID-1 zombie reaper.** The container runs the panel as PID 1 (no init/tini);
  children that outlive their parent (the userspace amneziawg-go daemon awg-quick
  leaves behind, stray PostUp processes) were never reaped and eroded the task
  budget until EVERY fork/exec failed with EAGAIN. The reaper collects them. Panel
  children started via os/exec are registered, and process creation and the reaper's
  /proc scan are mutually exclusive (a spawn lock, v1.4.3): the reaper can never see a
  child that is still being started. (v1.4.1/v1.4.2 registered the PID only after
  `Start()` returned, so 0.3–6% of very short commands lost their exit status to the
  reaper and failed with `waitid: no child processes`.)
- **Diagnostics.** The first persistent EAGAIN logs a one-line environment snapshot
  (`threads=... rlimit_nproc=... cgroup_pids_max=... orphan_zombies_reaped=...`) so
  `docker logs` shows whether the task limit is the real cause.

## What's new in v1.4.2 — UI fixes

- AWG confirmation row in Settings wraps inside its card on phones (the page was 637px wide).
- Offline users show an honest grey dot; the clock-skew banner is gone (times come from the
  server clock); chart colours are download = indigo / upload = orange.
- Adding a user while viewing the second interface creates it on that interface.

## What's new in v1.4.3 — fixes found by testing imported users

- **Imported users with a speed limit no longer show "limit failed".** wg-easy stores an
  `ipv6_address` for every client, even with `DISABLE_IPV6`. The panel installed an IPv6 tc
  filter for it as the LAST step of the rule; on an IPv4-only host that step failed after the
  IPv4 limit was already live, so the badge said "limit failed" and the speed was hidden.
  IPv6 filters are now only created when the interface itself has an IPv6 address.
- **No more full tc rebuild on every sync.** A tree that was built is remembered even when one
  user's rule failed, so a persistent per-user failure stays visible but no longer tears down
  and re-creates every user's shaping on each reconcile; the warning is logged once.
- **Reaper race fixed** (see the PID-1 reaper note above): no more random
  `waitid: no child processes` on short commands.
- **No more hang on background children.** A child that keeps the output pipe open (amneziawg-go
  with `LOG_LEVEL` set, a PostUp hook that leaves a process running) could freeze an apply —
  at boot the panel never started serving. Output pipes are now cut 3 s after the command ends.
- **A vanished interface comes back.** If an enabled interface loses its kernel device while the
  panel runs (amneziawg-go killed, `ip link del`), the poller queues a reconcile; failures keep
  retrying once a minute. Disable the interface in Settings to keep it down on purpose.
- Add-user dialog: visible Close/Cancel, dimmed backdrop, pinned action bar, focus returns to the
  button, page behind does not scroll (`role="dialog"`); resizing the window across the 960px
  line while the dialog is open now updates the scroll lock instead of freezing it.
- User page no longer overflows 320–360px phones (long public key wraps); touch targets are sized
  by `pointer: coarse` too, so tablets and landscape phones get 44px controls.
- **Timeouts are now honest** (found by a line-by-line re-review after the fixes above).
  `runCmd` documented a timeout error but os/exec reports a deadline kill as a plain
  "signal: killed" exit error, so `ip link show <dev>` being killed by its deadline was read as
  "the command ran fine and the device is absent" — and a reconcile re-created an interface on
  top of unknown kernel state. Deadline kills are now normalized to the timeout error, and a
  device probe killed by ANY signal (OOM kill included) reports "kernel state unknown" instead
  of "device absent".
- The applier rejects a nil interface with an error instead of panicking deep inside reconcile.

## Features


- Dashboard: online users, live per-user speed (bytes/s between polls), lifetime totals,
  month totals, 14-day SVG traffic chart, recent audit events
  (direction semantics: `down` = server→user = the server's tx counter, `up` = user→server = rx)
- Users: create (auto key generation or bring-your-own key), edit, enable/disable, delete,
  per-user QR code, config download/copy, reset traffic stats
- Quotas: monthly quota in GB (per calendar month, from `traffic_daily`) — auto-disable when
  reached; the quota bar turns amber at 90% and red at 100%
- Expiry: per-user date — auto-disable after it passes; renewing the expiry (or raising or
  removing the quota) of an auto-disabled user re-enables it automatically — manually disabled
  users are never touched
- Speed limits: optional per-user bandwidth cap in Mbit/s (`tc` HTB class per user with an
  `fq_codel` child queue for server→user, ingress policing for user→server); 0/empty = unlimited
  (default). Applied idempotently — an unchanged tree is only probed, never rebuilt — and
  failures are logged as a badge without breaking the tunnel. With no limits defined the panel
  removes ONLY its own tree; qdiscs from your PostUp hooks (CAKE, netem, your own HTB/ingress)
  are left alone
- Multi-interface support (e.g. run a parallel `wg1` for testing before switching production)
- AmneziaWG: interface-level obfuscation params + per-client overrides (Jc/Jmin/Jmax/I1..I5),
  client configs include the params for the AmneziaWG app. AmneziaWG 3.x is supported:
  HeaderProtectionKey, ContentPaddingAddition, the five randomized timers, RandomTrailers and
  DisableCookies on the interface, plus **per-user client-side** ContentPaddingAddition,
  RekeyAfterTime/RekeyTimeout, RejectAfterTime, KeepaliveTimeout, MaxHandshakeAttempts and a
  PersistentKeepalive range (`22-30`) written only into that user's config. Changing a
  must-match parameter (S1–S4, H1–H4, HeaderProtectionKey, RandomTrailers) on an interface
  that has users requires an explicit confirmation checkbox. I-values accept the AWG 2.0 tag
  syntax; odd-length hex and sizes above the u16 bound are refused, sizes above a typical MTU
  warn about fragmentation.
- wg-easy compatible REST API: `GET/POST/DELETE /api/session`, `GET /api/information`,
  `GET/POST /api/client`, `GET/POST/DELETE /api/client/{id}`, enable/disable,
  `generateOneTimeLink` (single-use `GET /cnf/{token}`), configuration download and
  `qrcode.svg`. Authentication: HTTP Basic or the panel session cookie. Cookie-authenticated
  state-changing requests require a matching `Origin` or the `X-WGPanel-CSRF` header (a
  cross-site page cannot set either); HTTP Basic is exempt. JSON bodies are size-limited.
- Hooks: PreUp/PostUp/PreDown/PostDown preserved and executed by awg-quick (your `postup.sh`
  keeps working — mount it and reference it in the PostUp hook as before)
- Import from wg-easy v15 (exact schema: `clients_table`, `interfaces_table`, `hooks_table`,
  `user_configs_table`) + live `wg0.conf`, including peers that exist only in the conf.
  A marker file (`.panel-imported`) prevents a silent re-import if panel.db is ever lost —
  restore the DB, run `wgpanel import --force`, or delete the marker to re-import
- REST-ish JSON endpoint `/api/stats` for automation; login-protected, English UI, dark theme
- Security: argon2id password hashing, server-side sessions (HttpOnly cookie), CSRF tokens on
  every POST, login rate limiting (5 failed attempts per source IP → 10 min lock; attempts are
  counted when the password check finishes, so a burst of PARALLEL requests can exceed the
  limit — keep the panel on a trusted network, see "Deployment"), strict CSP, no external requests;
  panel.db and its WAL sidecars are forced to 0600 (they contain every private key and PSK)
- Timezone: expiry dates, daily traffic buckets and the monthly quota window all follow the
  container timezone (`TZ`, e.g. `Asia/Tehran` — see run.sh); set `-e TZ=...` in your docker args
- Database backup download (`VACUUM INTO` — consistent snapshot), daily-rollup pruning
  (default: keep everything — 0; set "Keep daily stats (days)" in Settings to enable pruning)
- Versioned schema migrations (`PRAGMA user_version`, v1 = baseline, v2 = speed limits,
  v3 = AWG 3.x + one-time links, v4 = per-user AWG 3 client options) — old databases migrate
  automatically on startup

## Build

```bash
docker build -t wgpanel:latest .       # or simply ./run.sh (BUILD=true)
```

The build stage **prefers the prebuilt binary** already in this folder
(`wgpanel-linux-amd64` / `wgpanel-linux-arm64`) and copies it into the image as-is —
updating that file and re-running `./run.sh` is enough, no Go toolchain involved.
Only a source-only checkout (binary removed) falls back to compiling with Go.

> **Pitfall:** the committed `wgpanel-linux-amd64` is a convenience copy. After changing any
> source file rebuild it (command below) or delete it — otherwise Docker keeps using the old
> binary (a fresh `git clone` gives every file the same timestamp, so the build cannot tell
> that the binary is older than the sources). `./wgpanel-linux-amd64 version` shows what it is.

Or build the binary locally (needs Go 1.26+, `wireguard-tools`/`amneziawg-tools`
installed for runtime):

```bash
CGO_ENABLED=0 go build -o wgpanel-linux-amd64 ./cmd/wgpanel
```

## Deployment (same topology as your wg-easy container)

`run.sh` has **no subcommands and no switches**. It runs top-to-bottom and everything
is controlled by variables at the top of the file. Set your password there, then:

```bash
./run.sh
```

Variables you may want to change:

| Variable | Default | Meaning |
|---|---|---|
| `ADMIN_PASSWORD` | (empty, required) | web UI login for the first boot |
| `ADMIN_USER` | `admin` | web UI username |
| `CONFIG_DIR` | `/var/docker/wg-easy/config` | holds `wg0.conf` + `wg-easy.db` (+`panel.db`) |
| `LOG_DIR` | `/var/docker/wg-easy/log` | mounted to `/var/log/wireguard`; `""` = skip |
| `POSTUP` | `/var/docker/wg-easy/postup.sh` | your rules, executed unchanged; `""` = skip |
| `BUILD` | `true` | `docker build` before start; set `false` to reuse the image |
| `RECREATE` | `true` | remove an existing `wgpanel` container first |
| `AUTO_IMPORT` | `true` | automatic first-boot migration (see below) |
| `RESET_PANEL_DB` | `false` | archive `panel.db` once and re-import from scratch (also clears the `.panel-imported` marker so auto-import can actually run again) |
| `VPN_NETWORK` / `VPN_IP` | `VPN` / `172.20.20.10` | docker network / static IP |
| `WG_PORT` / `UI_PORT` | `7745` / `51821` | UDP (unchanged) / TCP web panel |
| `OLD_CONTAINER` | `wg-easy` | conflict guard; keep it stopped for rollback |
| `SHOW_LOGS` | `true` | follow logs after start (Ctrl+C detaches only) |

The `docker run` reproduces your wg-easy setup exactly: privileged, network `VPN`,
IP `172.20.20.10`, `udp/7745` forwarded, `/lib/modules`, `/dev/net/tun`, conntrack sysctls,
`/var/docker/wg-easy/config` mounted to `/etc/wireguard`, `postup.sh` mounted to `/postup.sh`.
The panel UI additionally listens on `tcp/51821` (mapped — change with `WGPANEL_LISTEN`).

> **Security:** `run.sh` publishes the UI port on ALL host interfaces over plain HTTP, which is
> meant for a trusted LAN only. Otherwise bind it to one address (`-p 127.0.0.1:51821:51821/tcp`
> or your LAN IP) or put a TLS reverse proxy in front. The session cookie is only marked `Secure`
> when the panel itself terminates TLS.

### Config paths & running awg-quick by hand

The canonical config file lives in the panel data dir (the mounted volume):
`/etc/wireguard/wg0.conf`. The panel regenerates that file on every change and
always invokes the quick scripts with this **full path** — exactly like wg-easy
(`wg-quick up /etc/wireguard/wg0.conf`). A full path works because `wg-quick`
/ `awg-quick` use the argument as-is when it contains a slash.

`awg-quick` called with a **bare** name (`awg-quick up wg0`) is different:
amneziawg-tools hardcodes exactly one search directory —
`/etc/amnezia/amneziawg` (plain `wg-quick` uses `/etc/wireguard`), and there is
no environment variable to widen it. Without a file there you get
``wg-quick: `/etc/amnezia/amneziawg/wg0.conf' does not exist``.

To make bare-name commands work anyway, the panel maintains compatibility
symlinks on every reconcile and logs them (`quick alias: ... -> ...`):

```
/etc/amnezia/amneziawg/wg0.conf -> /etc/wireguard/wg0.conf
```

Both scripts canonicalize the file with `readlink -f` before using it, so with
the symlink in place every bare-name command still operates on the canonical
volume file and is safe inside the container:

```bash
awg-quick show wg0     # live state (same as: awg show wg0)
awg-quick down wg0     # manual teardown (panel re-ups the device on restart)
awg-quick up wg0       # manual bring-up — fails with "already exists" if up
```

Two caveats:

- `awg-quick save wg0` would overwrite the canonical file with the *running*
  state (comments and peer names are lost). Avoid it — the panel is the source
  of truth and regenerates the file on the next change anyway.
- While the interface is up (normal panel operation), `awg-quick up wg0`
  fails with "wg0 already exists" — expected, not a misconfiguration.

### AWG runtime modes: kernel module or userspace fallback

AmneziaWG interfaces can run two ways, and `awg-quick` chooses automatically
(verbatim from amneziawg-tools `add_if()`):

```bash
if ! ip link add "$INTERFACE" type amneziawg; then
    [[ -e /sys/module/amneziawg ]] || ! command -v amneziawg-go >/dev/null && exit $?
    echo "[!] Missing WireGuard (Amnezia VPN) kernel module. Falling back to slow userspace implementation."
    amneziawg-go "$INTERFACE"
fi
```

- **Kernel mode** — needs the out-of-tree `amneziawg` module on the **host**
  (fast, low CPU). The container shares the host kernel, so no Docker image
  can provide it.
- **Userspace mode** — `awg-quick` runs `amneziawg-go` from PATH (this image
  ships it, exactly like wg-easy does). Zero host-side changes; the tradeoff
  is lower throughput / higher CPU. The log line `[!] Missing ... Falling
  back to slow userspace implementation.` is **expected** in this mode, not
  an error.

This explains why wg-easy worked on a host where
`modinfo amneziawg` fails: its image contains `amneziawg-go` and it ran the
tunnel in userspace all along. Verify with:

```bash
docker logs wg-easy 2>&1 | grep -i "falling back"
```

Check the host (only relevant if you want kernel mode / maximum performance):

```bash
lsmod | grep amneziawg        # loaded?
modinfo amneziawg             # installed for the RUNNING kernel?
uname -r
```

- **Installed but not loaded** (typical after a kernel update): run
  `modprobe amneziawg` on the host — or just restart the panel container:
  it is privileged and mounts `/lib/modules`, so the panel loads the module
  itself and retries the bring-up.
- **Not installed**: install it on the host (DKMS rebuilds automatically on
  kernel updates):
  ```bash
  # Ubuntu
  sudo apt install -y software-properties-common gnupg2 linux-headers-$(uname -r)
  sudo add-apt-repository ppa:amnezia/ppa
  sudo apt-get install -y amneziawg          # includes amneziawg-dkms

  # Debian (official README path; Debian 12 removed apt-key — build manually there)
  sudo apt-key adv --keyserver keyserver.ubuntu.com --recv-keys 57290828
  echo "deb https://ppa.launchpadcontent.net/amnezia/ppa/ubuntu focal main" | sudo tee /etc/apt/sources.list.d/amnezia.list
  sudo apt update && sudo apt-get install -y amneziawg

  # any distro — manual build
  sudo apt install -y linux-headers-$(uname -r) git make gcc
  git clone --depth 1 https://github.com/amnezia-vpn/amneziawg-linux-kernel-module
  cd amneziawg-linux-kernel-module/src && make && sudo make install && sudo depmod -a
  sudo modprobe amneziawg
  ```
  If the DKMS build fails for your kernel version, build manually from git
  master (the PPA packages often lag behind brand-new kernels).

The panel diagnoses this for you:

- at startup it logs `WARNING: …` only when BOTH paths are unavailable
  (no kernel module and no `amneziawg-go` in PATH);
- when `awg-quick up` fails with "Unknown device type", it runs
  `modprobe amneziawg` and retries once, then surfaces a clear error on the
  dashboard banner instead of the raw kernel message.

Plain WireGuard interfaces need none of this (`wireguard` is in-tree since
kernel 5.6).

### Automatic migration (AUTO_IMPORT)

The check runs **inside the container on every boot**, so it survives restarts:

1. `WGPANEL_AUTO_IMPORT` env is on (run.sh sends `1` when `AUTO_IMPORT=true`), and
2. the panel DB has **no interfaces** (= never imported / freshly reset), and
3. `wg-easy.db` exists in the mounted config dir.

Only when all three hold, the import runs — once. Afterwards the panel has data,
`wg-easy.db` is left untouched, and later restarts skip the check silently.
`run.sh` also makes a one-time host-side backup `wg-easy.db.before-import` before the
very first import. Watch the summary: `docker logs -f wgpanel` →
`import done: interfaces=1 peers=5 (enabled=..., disabled=..., conf-only=...)`.

For a clean re-migration set `RESET_PANEL_DB=true` for one run: `panel.db` is archived
(`panel.db.backup-<timestamp>`) and re-imported from `wg-easy.db`. Traffic history resets
to zero. Keys/PSKs/IPs are unchanged. The `.panel-imported` marker is removed too, so the
fresh auto-import really happens. Set it back to `false` afterwards.

A manual `docker exec wgpanel /app/wgpanel import --force --wg-easy-db /etc/wireguard/wg-easy.db --conf /etc/wireguard/wg0.conf`
still works for surgical re-imports.

### What the importer preserves

- server: private/public key, listen port, IPv4 pool, MTU, AWG obfuscation params
- the kernel device is the interface **name** (`wg0`). wg-easy v15 stores something
  else in its `device` column — the **egress NIC** used by its iptables NAT template
  (`-o {{device}} -j MASQUERADE`, typically `eth0`). The importer reports this as a
  warning and never syncs onto the egress NIC (that fails with "Protocol not supported").
- hook lines still containing unresolved wg-easy templates (`{{ipv4Cidr}}`,
  `{{device}}`, …) are dropped — the resolved rules are imported from `wg0.conf`
- per peer: name, keypair, PSK, AllowedIPs (kernel side, taken from `wg0.conf` — authoritative),
  client-side AllowedIPs (`server_allowed_ips`), DNS, MTU, keepalive, endpoint override,
  enabled flag, expiry, creation timestamp
- hooks: `hooks_table` rows merged with `PostUp/…` lines found in `wg0.conf` (deduplicated)
- defaults: `user_configs_table` host / DNS / MTU / keepalive / AllowedIPs become panel defaults
- clients present in `wg-easy.db` but missing from `wg0.conf` are imported with their DB
  `enabled` flag; peers only present in `wg0.conf` are imported as named peers

> Note: wg-easy v15 stores **no** traffic history in its database (you verified this yourself).
> Therefore imported users start at 0 bytes — the counters then accumulate continuously
> from the first poll onward.

### Zero-risk parallel trial (optional, recommended)

1. In Settings → Add interface create `wg1` with pool `10.8.2.0/24` and a different UDP port.
2. Add one test user, connect a client, watch counters accumulate; restart the container and
   verify the numbers survive.
3. Once confident: stop wg-easy, then run the import (or let auto-import do it) and restart
   the panel with `wg0` enabled.

### Rollback

The importer never writes to `wg-easy.db` or your original `wg0.conf`… except `wg0.conf`
itself is regenerated by the panel (that is its job). Keep a pristine copy before switching:

```bash
cp /var/docker/wg-easy/config/wg0.conf /var/docker/wg-easy/config/wg0.conf.orig
```

Rollback = `docker stop wgpanel && docker start wg-easy` (the old container regenerates its
state from its own DB, which was never touched).

## Environment variables

| Variable | Default | Meaning |
|---|---|---|
| `WGPANEL_DATA_DIR` | `/etc/wireguard` | panel DB + interface conf files |
| `WGPANEL_LISTEN` | `:51821` | panel UI listen address |
| `WGPANEL_POLL_SECONDS` | `15` | counter poll interval (5–300, also editable in UI) |
| `WGPANEL_WG_BIN` | `auto` | `auto` (awg preferred), `wg`, or `awg` |
| `WGPANEL_AUTO_IMPORT` | `1` | import wg-easy.db on first boot if panel DB empty |
| `WGPANEL_ADMIN_USER` | `admin` | first-run admin username |
| `WGPANEL_ADMIN_PASSWORD` | random (printed to log) | first-run admin password |
| `WGPANEL_MOCK` | `0` | `1` = run without kernel access (demo/testing) |

## CLI

```
wgpanel serve                                   # run the panel
wgpanel import [flags]                          # migrate from wg-easy
wgpanel passwd --user admin --password X        # reset an admin password
wgpanel doctor                                  # diagnose "clients cannot connect"
wgpanel mock-seed --data-dir DIR                # demo data for UI preview
wgpanel version
```

### Diagnosing connection problems (`wgpanel doctor`)

When the tunnel stops working after a rebuild, run the built-in diagnosis —
it walks the whole connection chain and prints the FIRST broken link with a
FIX hint for every finding:

```bash
docker exec wgpanel /app/wgpanel doctor
```

It checks, in order:

1. `panel.db` — present, opens, schema version, interface/peer counts; detects
   the "panel.db lost + auto-import refused" state explicitly
2. toolchain — `awg`/`wg` present, `WGPANEL_WG_BIN` override sane; flags an
   AWG interface served by the plain `wg` binary (syncconf would reject it)
3. kernel module — `amneziawg`/`wireguard` loaded (or the `amneziawg-go`
   userspace fallback available); this is the classic `"Unknown device type"`
   cause after a HOST reboot
4. `wg0.conf` — regenerated vs database: server private key, listen port,
   every enabled peer present, per-peer PSKs identical, hook targets exist
   and are executable
5. running device — exists, is a WireGuard/AmneziaWG device, its live public
   key and listen port match the database, every enabled user is registered
   in the kernel, handshake counts
6. `tc` — speed-limit tree present when limits are configured

Exit code: `0` = no failures, `1+` = number of FAIL findings (CI/scriptable).


## Demo without a server

```bash
wgpanel mock-seed --data-dir /tmp/wgdemo
WGPANEL_MOCK=1 WGPANEL_DATA_DIR=/tmp/wgdemo WGPANEL_LISTEN=:8080 \
WGPANEL_ADMIN_PASSWORD=demo ./wgpanel serve
# open http://localhost:8080 (admin / demo)
```

## Development

```bash
go test ./...      # unit tests: dump parser, conf generator/parser, importer
                   # (tested against the verbatim wg-easy v15 schema), poller
                   # delta/reset/quota/expiry, quick-search-dir aliasing,
                   # server auth+CRUD+CSRF, store
go vet ./...
```

Project layout:

```
cmd/wgpanel/           CLI entry
internal/wg/           dump parser, conf generator/parser, keygen, exec runner (+mock)
internal/store/        SQLite (WAL) schema & queries
internal/poller/       delta accumulation, quota/expiry enforcement
internal/apply/        conf generation + syncconf/quick-up reconciliation
internal/importer/     wg-easy migration
internal/server/       HTTP UI + API (auth, CSRF, charts, QR)
internal/auth/         argon2id + login rate limiter
internal/web/          embedded templates & static assets
```

## Security notes

- The panel serves plain HTTP by design (internal network). Put it behind your reverse proxy
  with TLS if you expose it beyond the management network — session cookies switch to
  `Secure` automatically when served over TLS.
- Client private keys are stored in `panel.db` (same as wg-easy does) so configs can be
  re-downloaded. Protect the volume accordingly; backup downloads are login-protected.
- All assets are served same-origin; the page makes no external requests (CSP `default-src 'self'`).
