#!/usr/bin/env bash
#
# Real two-node WireGuard end-to-end test, to be run under WSL (or any Linux) AS
# ROOT. It proves the whole product path: a control server coordinates two real
# vpnx agents that bring up a genuine encrypted WireGuard tunnel and ping
# across it.
#
# Topology (all on one host, isolated with network namespaces):
#
#     nsA (10.0.0.1)        init netns          nsB (10.0.0.2)
#     wg0 100.64.0.x          br0               wg0 100.64.0.y
#         │              10.0.0.254 : vpnxd      │
#     vethAp ── vethA ──────┤ bridge ├────── vethB ── vethBp
#
# The veths + bridge are the "underlay internet" carrying WireGuard's encrypted
# UDP; the wg0 interfaces are the encrypted overlay we ping across.
set -euo pipefail

GO="${GO:-/usr/local/go/bin/go}"
ROOT="${VPNX_ROOT:-/mnt/c/Users/berna/Desktop/blynk}"
AUTHKEY="e2e-key"
SRV_PID=""

log() { echo "[e2e] $*"; }

cleanup() {
  log "cleaning up"
  [ -n "$SRV_PID" ] && kill "$SRV_PID" 2>/dev/null || true
  ip netns pids nsA 2>/dev/null | xargs -r kill 2>/dev/null || true
  ip netns pids nsB 2>/dev/null | xargs -r kill 2>/dev/null || true
  ip netns del nsA 2>/dev/null || true
  ip netns del nsB 2>/dev/null || true
  ip link del br0 2>/dev/null || true
}
trap cleanup EXIT

cd "$ROOT"

# ping (iputils) may be absent on a minimal Ubuntu; install it if needed.
command -v ping >/dev/null 2>&1 || { log "installing iputils-ping"; apt-get update -qq && apt-get install -y -qq iputils-ping; }

log "building server and agent (linux)"
# -buildvcs=false: the repo lives on /mnt/c and we run as root, so git's VCS
# stamping fails on ownership checks; we don't need the stamp for the test.
"$GO" build -buildvcs=false -o /tmp/vpnxd ./cmd/vpnxd
"$GO" build -buildvcs=false -o /tmp/vpnx-agent ./cmd/vpnx-agent

log "setting up underlay bridge + namespaces"
ip link add br0 type bridge
ip addr add 10.0.0.254/24 dev br0
ip link set br0 up

setup_ns() { # ns  underlay_ip  hostveth
  local ns=$1 addr=$2 host=$3
  ip netns add "$ns"
  ip link add "$host" type veth peer name "${host}p"
  ip link set "$host" master br0
  ip link set "$host" up
  ip link set "${host}p" netns "$ns"
  ip netns exec "$ns" ip addr add "${addr}/24" dev "${host}p"
  ip netns exec "$ns" ip link set "${host}p" up
  ip netns exec "$ns" ip link set lo up
}
setup_ns nsA 10.0.0.1 vethA
setup_ns nsB 10.0.0.2 vethB

log "starting control server on 10.0.0.254:8080"
/tmp/vpnxd -listen 0.0.0.0:8080 -auth-key "$AUTHKEY" -network-name e2e >/tmp/vpnxd.log 2>&1 &
SRV_PID=$!
sleep 1

log "launching agents in each namespace"
ip netns exec nsA /tmp/vpnx-agent -server http://10.0.0.254:8080 -auth-key "$AUTHKEY" \
  -iface wg0 -listen-port 51820 -advertise 10.0.0.1 -hostname nodeA >/tmp/agentA.log 2>&1 &
ip netns exec nsB /tmp/vpnx-agent -server http://10.0.0.254:8080 -auth-key "$AUTHKEY" \
  -iface wg0 -listen-port 51820 -advertise 10.0.0.2 -hostname nodeB >/tmp/agentB.log 2>&1 &

log "waiting for tunnel addresses to appear"
get_ip() { ip netns exec "$1" ip -4 -o addr show dev wg0 2>/dev/null | awk '{print $4}' | cut -d/ -f1; }
A_IP=""; B_IP=""
for _ in $(seq 1 30); do
  A_IP=$(get_ip nsA || true)
  B_IP=$(get_ip nsB || true)
  [ -n "$A_IP" ] && [ -n "$B_IP" ] && break
  sleep 0.5
done
if [ -z "$A_IP" ] || [ -z "$B_IP" ]; then
  log "tunnel did not come up. agent logs:"; echo "--- A ---"; cat /tmp/agentA.log; echo "--- B ---"; cat /tmp/agentB.log
  exit 1
fi
log "A tunnel IP=$A_IP  B tunnel IP=$B_IP"

log "ping A -> B across the encrypted tunnel"
if ip netns exec nsA ping -c 3 -W 2 "$B_IP"; then
  log "handshake check:"; ip netns exec nsA ip -o addr show dev wg0
  echo "E2E-TUNNEL-OK"
else
  log "ping failed. agent logs:"; echo "--- A ---"; cat /tmp/agentA.log; echo "--- B ---"; cat /tmp/agentB.log
  exit 1
fi
