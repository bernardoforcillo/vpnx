#!/usr/bin/env bash
#
# Real MagicDNS end-to-end test (run under WSL/Linux AS ROOT). Two nodes join the
# mesh; one resolves the OTHER by its MagicDNS name (via /etc/resolv.conf →
# the agent's local resolver) and pings it across the tunnel.
#
#   nsA (node-a)                              nsB (node-b)
#   /etc/resolv.conf → 127.0.0.1:53            wg0 100.64.0.y
#   agent resolver: node-b.vpnx.internal → 100.64.0.y
#        │  ping node-b.vpnx.internal (name!) ──▶ tunnel ──▶ nsB
#
# Per-netns /etc/resolv.conf isolation comes from `ip netns exec`, which
# bind-mounts /etc/netns/<ns>/resolv.conf over /etc/resolv.conf.
set -euo pipefail

GO="${GO:-/usr/local/go/bin/go}"
ROOT="${VPNX_ROOT:-/mnt/c/Users/berna/Desktop/blynk}"
AUTHKEY="e2e-key"
SRV_PID=""

log() { echo "[e2e-dns] $*"; }

cleanup() {
  log "cleaning up"
  [ -n "$SRV_PID" ] && kill "$SRV_PID" 2>/dev/null || true
  for ns in nsA nsB; do
    ip netns pids "$ns" 2>/dev/null | xargs -r kill 2>/dev/null || true
    ip netns del "$ns" 2>/dev/null || true
  done
  ip link del br0 2>/dev/null || true
  rm -rf /etc/netns/nsA /etc/netns/nsB
}
trap cleanup EXIT

cd "$ROOT"

command -v ping >/dev/null 2>&1 || { log "installing iputils-ping"; apt-get update -qq && apt-get install -y -qq iputils-ping; }

log "building server and agent (linux)"
"$GO" build -buildvcs=false -o /tmp/vpnxd ./cmd/vpnxd
"$GO" build -buildvcs=false -o /tmp/vpnx-agent ./cmd/vpnx-agent

log "underlay bridge + namespaces (with isolated resolv.conf)"
ip link add br0 type bridge
ip addr add 10.0.0.254/24 dev br0
ip link set br0 up

setup_underlay() { # ns  addr  hostveth
  local ns=$1 addr=$2 host=$3
  ip netns add "$ns"
  # Give this netns its own /etc/resolv.conf so the agent's write is isolated.
  mkdir -p "/etc/netns/$ns"
  : > "/etc/netns/$ns/resolv.conf"
  ip link add "$host" type veth peer name "${host}p"
  ip link set "$host" master br0
  ip link set "$host" up
  ip link set "${host}p" netns "$ns"
  ip netns exec "$ns" ip addr add "${addr}/24" dev "${host}p"
  ip netns exec "$ns" ip link set "${host}p" up
  ip netns exec "$ns" ip link set lo up
}
setup_underlay nsA 10.0.0.1 vethA
setup_underlay nsB 10.0.0.2 vethB

log "starting control server (MagicDNS on by default)"
/tmp/vpnxd -listen 0.0.0.0:8080 -auth-key "$AUTHKEY" -network-name e2e >/tmp/vpnxd.log 2>&1 &
SRV_PID=$!
sleep 1

log "launching agents with -dns"
ip netns exec nsA /tmp/vpnx-agent -server http://10.0.0.254:8080 -auth-key "$AUTHKEY" \
  -iface wg0 -listen-port 51820 -advertise 10.0.0.1 -hostname node-a -dns >/tmp/agent-a.log 2>&1 &
ip netns exec nsB /tmp/vpnx-agent -server http://10.0.0.254:8080 -auth-key "$AUTHKEY" \
  -iface wg0 -listen-port 51820 -advertise 10.0.0.2 -hostname node-b -dns >/tmp/agent-b.log 2>&1 &

log "waiting for resolv.conf to point at the local resolver"
ok=0
for _ in $(seq 1 40); do
  if grep -q "nameserver 127.0.0.1" /etc/netns/nsA/resolv.conf 2>/dev/null; then ok=1; break; fi
  sleep 0.5
done
[ "$ok" = 1 ] || { log "resolv.conf not configured"; cat /tmp/agent-a.log; exit 1; }
log "nsA resolv.conf:"; sed 's/^/    /' /etc/netns/nsA/resolv.conf

log "waiting for node-b.vpnx.internal to resolve + become reachable"
ok=0
for _ in $(seq 1 40); do
  if ip netns exec nsA getent hosts node-b.vpnx.internal >/dev/null 2>&1; then ok=1; break; fi
  sleep 0.5
done
if [ "$ok" != 1 ]; then
  log "name never resolved. logs:"; echo "--- a ---"; cat /tmp/agent-a.log; echo "--- b ---"; cat /tmp/agent-b.log
  exit 1
fi
log "resolved: $(ip netns exec nsA getent hosts node-b.vpnx.internal)"

log "ping node-b BY NAME across the tunnel"
if ip netns exec nsA ping -c 3 -W 2 node-b.vpnx.internal; then
  echo "E2E-DNS-OK"
else
  log "ping by name failed."; echo "--- a ---"; cat /tmp/agent-a.log
  exit 1
fi
