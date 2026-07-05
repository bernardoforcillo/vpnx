#!/usr/bin/env bash
#
# Real subnet-routing end-to-end test (run under WSL/Linux AS ROOT). It proves a
# mesh client can reach a host that lives on a private subnet behind a vpnx
# "subnet router" node — the Kubernetes-connector pattern.
#
#   nsA (client)          init netns           nsR (subnet router)      nsS (service)
#   wg0 100.64.0.x          br0                 wg0 100.64.0.y           10.99.0.10
#   route 10.99/24 ─────────┤bridge├──── mesh ── advertises 10.99.0.0/24
#        │              10.0.0.254 : vpnxd        │  ip_forward + MASQUERADE  │
#        └───── ping 10.99.0.10 ──▶ (tunnel) ──▶ nsR ──── forwards + SNAT ───▶ nsS
#
# The client has no direct path to 10.99.0.0/24; it only reaches it because nsR
# advertises that CIDR into the mesh and routes/NATs for it.
set -euo pipefail

GO="${GO:-/usr/local/go/bin/go}"
ROOT="${VPNX_ROOT:-/mnt/c/Users/berna/Desktop/blynk}"
AUTHKEY="e2e-key"
SRV_PID=""

log() { echo "[e2e-subnet] $*"; }

cleanup() {
  log "cleaning up"
  [ -n "$SRV_PID" ] && kill "$SRV_PID" 2>/dev/null || true
  for ns in nsA nsR nsS; do
    ip netns pids "$ns" 2>/dev/null | xargs -r kill 2>/dev/null || true
    ip netns del "$ns" 2>/dev/null || true
  done
  ip link del br0 2>/dev/null || true
}
trap cleanup EXIT

cd "$ROOT"

# Dependencies: ping (iputils) and iptables may be absent on minimal Ubuntu.
need_pkg=""
command -v ping >/dev/null 2>&1 || need_pkg="$need_pkg iputils-ping"
command -v iptables >/dev/null 2>&1 || need_pkg="$need_pkg iptables"
if [ -n "$need_pkg" ]; then
  log "installing:$need_pkg"
  apt-get update -qq && apt-get install -y -qq $need_pkg
fi

log "building server and agent (linux)"
"$GO" build -buildvcs=false -o /tmp/vpnxd ./cmd/vpnxd
"$GO" build -buildvcs=false -o /tmp/vpnx-agent ./cmd/vpnx-agent

log "underlay bridge + client/router namespaces"
ip link add br0 type bridge
ip addr add 10.0.0.254/24 dev br0
ip link set br0 up

setup_underlay() { # ns  addr  hostveth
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
setup_underlay nsA 10.0.0.1 vethA
setup_underlay nsR 10.0.0.2 vethR

log "service network behind the router (nsR 10.99.0.254 <-> nsS 10.99.0.10)"
ip netns add nsS
ip link add rsvc type veth peer name svc
ip link set rsvc netns nsR
ip link set svc netns nsS
ip netns exec nsR ip addr add 10.99.0.254/24 dev rsvc
ip netns exec nsR ip link set rsvc up
ip netns exec nsS ip addr add 10.99.0.10/24 dev svc
ip netns exec nsS ip link set svc up
ip netns exec nsS ip link set lo up
ip netns exec nsS ip route add default via 10.99.0.254

log "starting control server (auto-approve routes) on 10.0.0.254:8080"
/tmp/vpnxd -listen 0.0.0.0:8080 -auth-key "$AUTHKEY" -network-name e2e -auto-approve-routes >/tmp/vpnxd.log 2>&1 &
SRV_PID=$!
sleep 1

log "launching client (nsA) and subnet router (nsR)"
ip netns exec nsA /tmp/vpnx-agent -server http://10.0.0.254:8080 -auth-key "$AUTHKEY" \
  -iface wg0 -listen-port 51820 -advertise 10.0.0.1 -hostname client >/tmp/agent-client.log 2>&1 &
ip netns exec nsR /tmp/vpnx-agent -server http://10.0.0.254:8080 -auth-key "$AUTHKEY" \
  -iface wg0 -listen-port 51820 -advertise 10.0.0.2 -hostname router \
  -advertise-routes 10.99.0.0/24 >/tmp/agent-router.log 2>&1 &

log "waiting for the client to install the subnet route via the mesh"
have_route() { ip netns exec nsA ip route show 2>/dev/null | grep -q "10.99.0.0/24 dev wg0"; }
ok=0
for _ in $(seq 1 40); do
  if have_route; then ok=1; break; fi
  sleep 0.5
done
if [ "$ok" != 1 ]; then
  log "client never installed the route. logs:"; echo "--- client ---"; cat /tmp/agent-client.log; echo "--- router ---"; cat /tmp/agent-router.log
  exit 1
fi
log "client routing table:"; ip netns exec nsA ip route show | sed 's/^/    /'

log "ping from client (nsA) to service (10.99.0.10) behind the router"
if ip netns exec nsA ping -c 3 -W 2 10.99.0.10; then
  echo "E2E-SUBNET-OK"
else
  log "FAILED. router forwarding/NAT state:"
  ip netns exec nsR sysctl net.ipv4.ip_forward
  ip netns exec nsR iptables -t nat -S
  echo "--- router log ---"; cat /tmp/agent-router.log
  exit 1
fi
