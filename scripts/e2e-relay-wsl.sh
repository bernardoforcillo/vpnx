#!/usr/bin/env bash
#
# Real relay-only + SINGLE-PORT test (run under WSL/Linux AS ROOT). Two nodes have
# their DIRECT path to each other BLOCKED — the only way they can exchange
# WireGuard packets is through the relay (WireGuard-over-TCP). The relay is served
# by vpnxd on the SAME port as the control plane (:8080), so a node needs only
# that one port. They form a tunnel purely via the relay and ping across the mesh.
#
#   nsA ─┐   (direct A↔B DROPPED by iptables)   ┌─ nsB
#        ├──────── br-hub 10.0.0.0/24 ──────────┤
#        │   vpnxd :8080  (control + /relay, one port)  @ 10.0.0.254
#   node A ══HTTP/TCP══▶ /relay ◀══HTTP/TCP══ node B   (WireGuard packets by key)
set -euo pipefail

GO="${GO:-/usr/local/go/bin/go}"
ROOT="${VPNX_ROOT:-/mnt/c/Users/berna/Desktop/blynk}"
AUTHKEY="e2e-key"
PIDS=()

log() { echo "[e2e-relay] $*"; }

cleanup() {
  log "cleaning up"
  for p in "${PIDS[@]:-}"; do kill "$p" 2>/dev/null || true; done
  for ns in nsA nsB; do
    ip netns pids "$ns" 2>/dev/null | xargs -r kill 2>/dev/null || true
    ip netns del "$ns" 2>/dev/null || true
  done
  ip link del br-hub 2>/dev/null || true
}
trap cleanup EXIT

cd "$ROOT"

need=""
command -v ping >/dev/null 2>&1 || need="$need iputils-ping"
command -v iptables >/dev/null 2>&1 || need="$need iptables"
[ -n "$need" ] && { log "installing:$need"; apt-get update -qq && apt-get install -y -qq $need; }

log "building server and agent (linux)"
"$GO" build -buildvcs=false -o /tmp/vpnxd ./cmd/vpnxd
"$GO" build -buildvcs=false -o /tmp/vpnx-agent ./cmd/vpnx-agent

log "hub bridge"
ip link add br-hub type bridge
ip addr add 10.0.0.254/24 dev br-hub
ip link set br-hub up

setup_node() { # ns addr hostveth blockip
  local ns=$1 addr=$2 host=$3 block=$4
  ip netns add "$ns"
  ip link add "$host" type veth peer name "${host}p"
  ip link set "$host" master br-hub; ip link set "$host" up
  ip link set "${host}p" netns "$ns"
  ip netns exec "$ns" ip addr add "${addr}/24" dev "${host}p"
  ip netns exec "$ns" ip link set "${host}p" up
  ip netns exec "$ns" ip link set lo up
  # Block ALL direct traffic to/from the other node — only the relay path is left.
  ip netns exec "$ns" iptables -A OUTPUT -d "$block" -j DROP
  ip netns exec "$ns" iptables -A INPUT -s "$block" -j DROP
}
setup_node nsA 10.0.0.1 vethA 10.0.0.2
setup_node nsB 10.0.0.2 vethB 10.0.0.1

log "starting control server WITH the relay on the same port (single-port mode)"
/tmp/vpnxd -listen 10.0.0.254:8080 -auth-key "$AUTHKEY" -network-name e2e -relay >/tmp/vpnxd.log 2>&1 &
PIDS+=($!)
sleep 1

log "verifying A cannot reach B directly (should fail)"
if ip netns exec nsA ping -c1 -W1 10.0.0.2 >/dev/null 2>&1; then
  log "WARNING: direct path not blocked — test would be meaningless"; exit 1
fi
log "confirmed: no direct path A↔B"

log "launching agents in RELAY-ONLY mode"
ip netns exec nsA /tmp/vpnx-agent -server http://10.0.0.254:8080 -auth-key "$AUTHKEY" \
  -relay http://10.0.0.254:8080/relay -iface wg0 -listen-port 51820 -hostname node-a >/tmp/agent-a.log 2>&1 &
ip netns exec nsB /tmp/vpnx-agent -server http://10.0.0.254:8080 -auth-key "$AUTHKEY" \
  -relay http://10.0.0.254:8080/relay -iface wg0 -listen-port 51820 -hostname node-b >/tmp/agent-b.log 2>&1 &

log "waiting for tunnel addresses"
get_ip() { ip netns exec "$1" ip -4 -o addr show dev wg0 2>/dev/null | awk '{print $4}' | cut -d/ -f1; }
A_IP=""; B_IP=""
for _ in $(seq 1 30); do
  A_IP=$(get_ip nsA || true); B_IP=$(get_ip nsB || true)
  [ -n "$A_IP" ] && [ -n "$B_IP" ] && break
  sleep 0.5
done
[ -n "$A_IP" ] && [ -n "$B_IP" ] || { log "no tunnel addrs"; cat /tmp/agent-a.log; exit 1; }
log "A mesh IP=$A_IP  B mesh IP=$B_IP"

log "ping A -> B THROUGH THE RELAY (direct is blocked)"
ok=0
for _ in $(seq 1 30); do
  if ip netns exec nsA ping -c1 -W1 "$B_IP" >/dev/null 2>&1; then ok=1; break; fi
  sleep 1
done
if [ "$ok" = 1 ]; then
  ip netns exec nsA ping -c 3 -W 2 "$B_IP"
  echo "E2E-RELAY-OK"
else
  log "relay tunnel failed."; echo "--- a ---"; cat /tmp/agent-a.log; echo "--- b ---"; cat /tmp/agent-b.log; echo "--- server ---"; cat /tmp/vpnxd.log
  exit 1
fi
