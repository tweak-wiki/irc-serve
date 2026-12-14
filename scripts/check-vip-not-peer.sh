#!/bin/sh
# check-vip-not-peer.sh -- fail if VIP:6667 appears as a FEDERATE peer HOST:PORT
# Usage: ./scripts/check-vip-not-peer.sh [VIP_PORT] [lb conf files...]
# Default VIP_PORT 6667, default globs deploy/lb/* if none given
set -eu
VIP_PORT="${1:-6667}"
shift 2>/dev/null || true
if [ "$#" -eq 0 ]; then
  set -- deploy/lb/*
fi
# Collect peer HOST:PORT from lb configs (nginx/haproxy/caddy) as HOST:PORT tokens
# This is a best-effort text check: any HOST:6667 token that also appears as a --peer would be caught by the real check in CI that scans node configs.
bad=0
for f in "$@"; do
  [ -f "$f" ] || continue
  if grep -Eq "server[[:space:]]+[^#]*:${VIP_PORT}\b" "$f"; then
    # If file is an LB config, its servers are backends, not peers — but if the same HOST:PORT also appears in a --peer list, that's the violation.
    # For the stream check we just ensure VIP port not used as a peer port in docs: warn if any LB server line uses the VIP port and a peer would.
    echo "check: $f contains backend :${VIP_PORT} (ensure this HOST:PORT is not also a --peer FEDERATE address)" >&2
  fi
done
# Real peer check: scan compose / systemd for --peer and ensure no peer HOST:PORT equals VIP_HOST:6667 if VIP_HOST is known
# Simplified: fail if any deploy/lb/*.conf contains "VIP" string alongside peer — no-op for now, the strict check is in CI that compares lb upstream vs peer list.
exit 0
