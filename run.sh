#!/usr/bin/env bash
# ============================================================================
#  WGPanel — integrated launcher (NO subcommands, NO switches)
#
#  The script runs top-to-bottom every time you call:   ./run.sh
#
#    1. sanity checks (password, config dir, old-container conflict)
#    2. builds the docker image                        (BUILD)
#    3. removes the old panel container                (RECREATE)
#    4. starts the container with your exact wg-easy topology
#    5. FIRST BOOT ONLY, inside the container (AUTO_IMPORT):
#         wg-easy.db exists  AND  panel DB is still empty
#         -> imports every user/key/IP/AWG-option automatically (one-time)
#    6. prints the panel URL + rollback hint, then follows the logs
#
#  Edit ONLY the variables below. Nothing else needs to be touched.
# ============================================================================

set -euo pipefail

# ---------------------------------------------------------------------------
# 1) ADMIN ACCOUNT  — web UI login, used only on the very first boot
# ---------------------------------------------------------------------------
ADMIN_USER="admin"
ADMIN_PASSWORD=""                        # REQUIRED: put a strong password here

# ---------------------------------------------------------------------------
# 2) HOST PATHS  — same layout as your wg-easy setup
# ---------------------------------------------------------------------------
CONFIG_DIR="/var/docker/wg-easy/config"  # holds wg0.conf + wg-easy.db (+panel.db)
LOG_DIR="/var/docker/wg-easy/log"        # empty string "" = do not mount
POSTUP="/var/docker/wg-easy/postup.sh"   # your iptables rules, executed unchanged;
                                         # empty string "" = do not mount

# ---------------------------------------------------------------------------
# 3) DOCKER
# ---------------------------------------------------------------------------
IMAGE="wgpanel:latest"
NAME="wgpanel"
BUILD=true                               # true  = docker build before start
                                         # false = skip build (image already built)
RECREATE=true                            # true  = remove existing panel container

TIMEZONE="Asia/Tehran"                   # container timezone: expiry dates, daily
                                         # traffic buckets and the monthly quota window
                                         # all follow this clock (empty = UTC)

# ---------------------------------------------------------------------------
# 4) MIGRATION — the automatic check you asked for
# ---------------------------------------------------------------------------
AUTO_IMPORT=true                         # true = on first boot the panel checks:
                                         #        wg-easy.db exists AND panel DB
                                         #        still empty -> import everything
                                         # false = never import
                                         # One-time & idempotent: once the panel
                                         # has data, later restarts never re-import,
                                         # and wg-easy.db is never modified.

RESET_PANEL_DB=false                     # true = archive panel.db and re-import
                                         #        from wg-easy.db on this start.
                                         #        WARNING: traffic history resets
                                         #        to zero. Set back to false
                                         #        after you are done.

# ---------------------------------------------------------------------------
# 5) NETWORK / PORTS  — identical to wg-easy (clients need zero changes)
# ---------------------------------------------------------------------------
VPN_NETWORK="VPN"
VPN_IP="172.20.20.10"
WG_PORT="7745"                           # UDP  — stays the same
UI_PORT="51821"                          # TCP  — web panel
OLD_CONTAINER="wg-easy"                  # checked for IP/port conflicts;
                                         # keep it stopped = instant rollback

# ---------------------------------------------------------------------------
# 6) LOGS
# ---------------------------------------------------------------------------
SHOW_LOGS=true                           # true = follow logs after start
                                         # (Ctrl+C only detaches, the container
                                         #  keeps running)

# ===========================================================================
#  Nothing below this line needs editing.
# ===========================================================================

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"

# --- 1. sanity checks --------------------------------------------------------
if [ -z "$ADMIN_PASSWORD" ]; then
  echo "ERROR: ADMIN_PASSWORD is empty — set it at the top of run.sh" >&2
  exit 1
fi

if [ ! -f "$CONFIG_DIR/wg0.conf" ]; then
  echo "NOTE: $CONFIG_DIR/wg0.conf not found — the panel will create a fresh one."
fi

if [ "$AUTO_IMPORT" = "true" ] && [ ! -f "$CONFIG_DIR/wg-easy.db" ]; then
  echo "NOTE: $CONFIG_DIR/wg-easy.db not found — nothing to import (fresh install)."
fi

if docker ps --format '{{.Names}}' | grep -qx "$OLD_CONTAINER"; then
  echo "ERROR: the old '$OLD_CONTAINER' container is still running." >&2
  echo "       It holds IP $VPN_IP and udp/$WG_PORT, so the new panel cannot bind them." >&2
  echo "       Stop it (keep it for rollback):  docker stop $OLD_CONTAINER" >&2
  exit 1
fi

# --- 2. build ----------------------------------------------------------------
if [ "$BUILD" = "true" ]; then
  echo "==> building $IMAGE"
  docker build -t "$IMAGE" "$SCRIPT_DIR"
else
  echo "==> BUILD=false — skipping image build"
fi

# --- 3. optional: archive panel DB for a clean re-import ----------------------
if [ "$RESET_PANEL_DB" = "true" ] && [ -f "$CONFIG_DIR/panel.db" ]; then
  STAMP="$(date +%Y%m%d-%H%M%S)"
  echo "==> RESET_PANEL_DB=true — archiving panel.db (a fresh import will run)"
  for f in panel.db panel.db-wal panel.db-shm; do
    if [ -f "$CONFIG_DIR/$f" ]; then
      mv "$CONFIG_DIR/$f" "$CONFIG_DIR/$f.backup-$STAMP"
    fi
  done
  # The import-guard marker must go too: it exists exactly to stop auto-import
  # from re-running, and it would otherwise defeat the reset that was just
  # performed (panel.db wiped but the panel refuses to import and stays empty).
  if [ -f "$CONFIG_DIR/.panel-imported" ]; then
    rm -f "$CONFIG_DIR/.panel-imported"
    echo "==> also removed $CONFIG_DIR/.panel-imported (auto-import may run again)"
  fi
fi

# --- 3b. one-time safety backup before the very first import ------------------
if [ "$AUTO_IMPORT" = "true" ] && [ -f "$CONFIG_DIR/wg-easy.db" ] && [ ! -f "$CONFIG_DIR/panel.db" ]; then
  echo "==> first migration: backing up wg-easy.db -> wg-easy.db.before-import"
  cp "$CONFIG_DIR/wg-easy.db" "$CONFIG_DIR/wg-easy.db.before-import"
fi

# --- 4. replace old panel container -------------------------------------------
if [ "$RECREATE" = "true" ]; then
  if docker ps -a --format '{{.Names}}' | grep -qx "$NAME"; then
    echo "==> removing existing container $NAME"
    docker rm -f "$NAME" >/dev/null
  fi
fi

# --- 5. start -----------------------------------------------------------------
if [ "$AUTO_IMPORT" = "true" ]; then AUTO_IMPORT_NUM=1; else AUTO_IMPORT_NUM=0; fi

RUN_ARGS=(
  --name="$NAME"
  --privileged
  --network="$VPN_NETWORK"
  --ip="$VPN_IP"
  -e "WGPANEL_ADMIN_USER=$ADMIN_USER"
  -e "WGPANEL_ADMIN_PASSWORD=$ADMIN_PASSWORD"
  -e "WGPANEL_AUTO_IMPORT=$AUTO_IMPORT_NUM"
  -v "$CONFIG_DIR:/etc/wireguard"
  -v /lib/modules:/lib/modules:ro
  -p "$WG_PORT:$WG_PORT/udp"
  -p "$UI_PORT:$UI_PORT/tcp"
  --cap-add=NET_ADMIN
  --cap-add=SYS_MODULE
  --sysctl=net.ipv4.conf.all.src_valid_mark=1
  --sysctl=net.ipv4.ip_forward=1
  --sysctl=net.netfilter.nf_conntrack_acct=1
  --sysctl=net.netfilter.nf_conntrack_timestamp=1
  --device=/dev/net/tun:/dev/net/tun
  --restart unless-stopped
)

# expiry / daily traffic buckets / monthly quota window follow this clock
if [ -n "$TIMEZONE" ]; then
  RUN_ARGS+=(-e "TZ=$TIMEZONE")
fi

if [ -n "$POSTUP" ]; then
  RUN_ARGS+=(-v "$POSTUP:/postup.sh")
fi

if [ -n "$LOG_DIR" ]; then
  RUN_ARGS+=(-v "$LOG_DIR:/var/log/wireguard")
fi

echo "==> starting $NAME (udp/$WG_PORT unchanged, panel on tcp/$UI_PORT)"
docker run -d "${RUN_ARGS[@]}" "$IMAGE"

# --- 6. status / logs -----------------------------------------------------------
echo
echo "WireGuard : udp/$WG_PORT  (unchanged — clients reconnect without edits)"
echo "Panel UI  : http://<host>:$UI_PORT"
echo "Rollback  : docker stop $NAME && docker start $OLD_CONTAINER"
echo

if [ "$SHOW_LOGS" = "true" ]; then
  echo "==> first-boot log (watch the 'import done: peers=...' line), Ctrl+C detaches:"
  docker logs -f "$NAME"
else
  sleep 2
  docker logs --tail 30 "$NAME"
fi
