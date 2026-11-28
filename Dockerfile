# syntax=docker/dockerfile:1
#
# WGPanel — persistent WireGuard / AmneziaWG user panel
# Build:  docker build -t wgpanel:latest .     (or just ./run.sh)
# Run:    see run.sh
#
# Panel binary: the build stage uses the precompiled binary from this folder
# (wgpanel-linux-amd64 / wgpanel-linux-arm64) when it exists, so updating
# that file and re-running ./run.sh is enough — no Go toolchain needed.
# If the binary is missing (source-only checkout) it compiles from source.

# ---- panel binary (prebuilt if present, else compiled) ----
FROM golang:1.26-alpine AS build
WORKDIR /src
COPY . .
RUN set -eux; mkdir -p /out; \
    case "$(uname -m)" in \
      x86_64)  prebuilt="wgpanel-linux-amd64" ;; \
      aarch64) prebuilt="wgpanel-linux-arm64" ;; \
      *)       prebuilt="" ;; \
    esac; \
    if [ -n "$prebuilt" ] && [ -f "$prebuilt" ]; then \
      cp "$prebuilt" /out/wgpanel; \
    else \
      go mod download; \
      CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o /out/wgpanel ./cmd/wgpanel; \
    fi

# ---- AmneziaWG tools (awg / awg-quick), same version wg-easy pins ----
FROM alpine:3.21 AS awg-tools
ARG AWGTOOLS_BRANCH=v3.1.20260812
RUN apk add --no-cache git build-base linux-headers \
 && git clone --depth 1 --branch "${AWGTOOLS_BRANCH}" https://github.com/amnezia-vpn/amneziawg-tools.git /tmp/awg \
 && make -C /tmp/awg/src \
 && mkdir -p /out \
 && cp /tmp/awg/src/awg /tmp/awg/src/awg-quick /out/

# ---- amneziawg-go (userspace fallback, exactly what wg-easy ships) ----
# On hosts without the amneziawg kernel module, awg-quick automatically runs
# this binary instead of 'ip link add type amneziawg' — same behavior as
# wg-easy, zero host-side changes.
FROM golang:1.26-alpine AS awg-go
ARG AWGGO_BRANCH=v3.1.20260828
RUN apk add --no-cache git \
 && git clone --depth 1 --branch "${AWGGO_BRANCH}" https://github.com/amnezia-vpn/amneziawg-go.git /tmp/awg-go \
 && cd /tmp/awg-go \
 && printf 'package main\n\nconst Version = "%s"\n' "${AWGGO_BRANCH}" > version.go \
 && CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o /out/amneziawg-go .

# ---- runtime ----
FROM alpine:3.21
RUN apk add --no-cache \
      iptables ip6tables iproute2 wireguard-tools \
      bash curl nano net-tools iputils-ping conntrack-tools \
      kmod ca-certificates tzdata \
 && rm -rf /etc/amnezia/amneziawg \
 && mkdir -p /etc/amnezia \
 && ln -s /etc/wireguard /etc/amnezia/amneziawg

COPY --from=awg-tools /out/awg /usr/bin/awg
COPY --from=awg-tools /out/awg-quick /usr/bin/awg-quick
COPY --from=awg-go /out/amneziawg-go /usr/bin/amneziawg-go
COPY --from=build /out/wgpanel /app/wgpanel

ENV WGPANEL_DATA_DIR=/etc/wireguard \
    WGPANEL_LISTEN=:51821 \
    WGPANEL_POLL_SECONDS=15 \
    WGPANEL_WG_BIN=auto \
    WGPANEL_AUTO_IMPORT=1

EXPOSE 51821/tcp
HEALTHCHECK --interval=30s --timeout=5s --start-period=10s \
  CMD wget -qO- "http://127.0.0.1:51821/healthz" || exit 1

WORKDIR /etc/wireguard
ENTRYPOINT ["/app/wgpanel"]
CMD ["serve"]
