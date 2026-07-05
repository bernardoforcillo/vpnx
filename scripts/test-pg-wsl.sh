#!/usr/bin/env bash
#
# Runs the store/pg Datastore conformance suite against a REAL PostgreSQL,
# proving the SQL store passes the exact same contract as the in-memory store.
#
# PostgreSQL runs in a throwaway Podman container (postgres:16-alpine) so the
# host needs no PG install and no auth wrangling: the container ships with
# password auth and we just point the driver at it. Run under WSL/Linux; Podman
# runs rootless but this repo's e2e also runs as root, which is fine.
#
#   ┌──────────── WSL / Linux ────────────┐
#   │  podman run postgres:16-alpine       │  container :5432
#   │        │  -p 5433:5432               │  ── mapped ──▶ host 127.0.0.1:5433
#   │  go test ./store/pg  ◀── DROPS_DSN ──┘
#   └──────────────────────────────────────┘
#
# Host port 5433 (not 5432) avoids colliding with any system postgres.
set -euo pipefail

GO="${GO:-/usr/local/go/bin/go}"
ROOT="${VPNX_ROOT:-/mnt/c/Users/berna/Desktop/blynk}"
CTR="${PG_CONTAINER:-vpnx-pg}"
PORT="${PG_PORT:-5433}"
IMAGE="${PG_IMAGE:-docker.io/library/postgres:16-alpine}"
DSN="postgres://postgres:postgres@127.0.0.1:${PORT}/vpnx?sslmode=disable"
log() { echo "[pg-test] $*"; }
cd "$ROOT"

if ! command -v podman >/dev/null 2>&1; then
  log "installing podman"
  apt-get update -qq && apt-get install -y -qq podman
fi

# Fresh container each run so the schema starts empty and migrations are exercised.
log "starting $IMAGE as container '$CTR' on host port $PORT"
podman rm -f "$CTR" >/dev/null 2>&1 || true
podman run -d --name "$CTR" \
  -e POSTGRES_PASSWORD=postgres -e POSTGRES_DB=vpnx \
  -p "${PORT}:5432" "$IMAGE" >/dev/null

cleanup() { log "removing container"; podman rm -f "$CTR" >/dev/null 2>&1 || true; }
trap cleanup EXIT

log "waiting for postgres to accept connections"
for _ in $(seq 1 60); do
  if podman exec "$CTR" pg_isready -U postgres -d vpnx >/dev/null 2>&1; then break; fi
  sleep 1
done
podman exec "$CTR" pg_isready -U postgres -d vpnx >/dev/null 2>&1 || {
  log "postgres did not become ready; last logs:"; podman logs --tail 20 "$CTR"; exit 1;
}
log "postgres ready"

log "running store/pg conformance against real PostgreSQL"
DROPS_DSN="$DSN" "$GO" test -buildvcs=false ./store/pg/ -run TestPGConformance -count=1 -v
echo "PG-CONFORMANCE-DONE"
