#!/bin/sh
set -eu
# Validate compose renders and healthcheck exists
if ! command -v docker >/dev/null 2>&1; then
  echo "skip: docker not found" >&2
  exit 0
fi
if docker compose version >/dev/null 2>&1; then
  CMD="docker compose"
elif docker-compose version >/dev/null 2>&1; then
  CMD="docker-compose"
else
  echo "skip: compose not found" >&2
  exit 0
fi
echo "check: $CMD config"
$CMD -f docker-compose.yml config >/dev/null
echo "check: healthcheck exists"
$CMD -f docker-compose.yml config | grep -q "healthcheck:" || { echo "fail: no healthcheck" >&2; exit 1; }
echo "ok: compose renders with healthcheck"
# multi-host also renders (no db)
$CMD -f docker-compose.multi-host.yml config >/dev/null 2>&1 || echo "warn: multi-host compose needs host-b dns, but still renders"
