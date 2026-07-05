#!/usr/bin/env bash
#
# Real double-NAT traversal test (run under WSL/Linux AS ROOT). Two nodes each
# sit behind their OWN NAT router and have NO direct route to each other. They
# discover their public endpoints via STUN, exchange them through the control
# plane, and form a DIRECT WireGuard tunnel by hole-punching through both NATs
# (persistent keepalive), then ping across the mesh.
#
#            ┌──────── public segment (br-net 100.64.200.0/24) ────────┐
#            │   vpnxd + vpnx-stun @ 100.64.200.254            │
#   nsA ── nsRA(100.64.200.1) ──┤                         ├── nsRB(100.64.200.2) ── nsB
#   192.168.1.10  MASQUERADE     └─────────────────────────┘   MASQUERADE  192.168.2.10
#            └── no direct path A↔B; only via each router's NAT ──┘
#
# STUN tells nsA it is 100.64.200.1:51820 and nsB it is 100.64.200.2:51820;
# each configures the other's reflexive endpoint + keepalive → direct tunnel.
set -euo pipefail

GO="${GO:-/usr/local/go/bin/go}"
ROOT="${VPNX_ROOT:-/mnt/c/Users/berna/Desktop/blynk}"
AUTHKEY="e2e-key"
PIDS=()

log() { echo "[e2e-nat] $*"; }

cleanup() {
  log "cleaning up"
  for p in "${PIDS[@]:-}"; do kill "$p" 2>/dev/null || true; done
  for ns in nsA nsB nsRA nsRB; do
    ip netns pids "$ns" 2>/dev/null | xargs -r kill 2>/dev/null || true
    ip netns del "$ns" 2>/dev/null || true
  done
  ip link del br-net 2>/dev/null || true
}
trap cleanup EXIT

cd "$ROOT"

need=""
command -v ping >/dev/null 2>&1 || need="$need iputils-ping"
command -v iptables >/dev/null 2>&1 || need="$need iptables"
[ -n "$need" ] && { log "installing:$need"; apt-get update -qq && apt-get install -y -qq $need; }

log "building server, agent, stun (linux)"
"$GO" build -buildvcs=false -o /tmp/vpnxd ./cmd/vpnxd
"$GO" build -buildvcs=false -o /tmp/vpnx-agent ./cmd/vpnx-agent
"$GO" build -buildvcs=false -o /tmp/vpnx-stun ./cmd/vpnx-stun

log "public segment"
ip link add br-net type bridge
ip addr add 100.64.200.254/24 dev br-net
ip link set br-net up

# make_site NODE ROUTER PUBIP PRIVNET PRIVGW NODEIP PUBVETH NODEVETH
make_site() {
  local node=$1 router=$2 pubip=$3 privnet=$4 privgw=$5 nodeip=$6 pv=$7 nv=$8
  ip netns add "$router"; ip netns add "$node"
  # router <-> public bridge
  ip link add "$pv" type veth peer name "${pv}b"
  ip link set "${pv}b" master br-net; ip link set "${pv}b" up
  ip link set "$pv" netns "$router"
  ip netns exec "$router" ip addr add "${pubip}/24" dev "$pv"
  ip netns exec "$router" ip link set "$pv" up
  ip netns exec "$router" ip link set lo up
  # router <-> node (private)
  ip link add "${nv}r" type veth peer name "$nv"
  ip link set "${nv}r" netns "$router"; ip link set "$nv" netns "$node"
  ip netns exec "$router" ip addr add "${privgw}/24" dev "${nv}r"
  ip netns exec "$router" ip link set "${nv}r" up
  ip netns exec "$node" ip addr add "${nodeip}/24" dev "$nv"
  ip netns exec "$node" ip link set "$nv" up
  ip netns exec "$node" ip link set lo up
  ip netns exec "$node" ip route add default via "$privgw"
  # NAT: masquerade the private subnet out the public interface
  ip netns exec "$router" sysctl -qw net.ipv4.ip_forward=1
  ip netns exec "$router" iptables -t nat -A POSTROUTING -s "$privnet" -o "$pv" -j MASQUERADE
}
make_site nsA nsRA 100.64.200.1 192.168.1.0/24 192.168.1.1 192.168.1.10 raPub aEth
make_site nsB nsRB 100.64.200.2 192.168.2.0/24 192.168.2.1 192.168.2.10 rbPub bEth

log "starting control server + STUN on 100.64.200.254"
/tmp/vpnxd -listen 100.64.200.254:8080 -auth-key "$AUTHKEY" -network-name e2e \
  -stun-servers 100.64.200.254:3478 >/tmp/vpnxd.log 2>&1 &
PIDS+=($!)
/tmp/vpnx-stun -listen 100.64.200.254:3478 >/tmp/stun.log 2>&1 &
PIDS+=($!)
sleep 1

log "launching agents (each behind its own NAT), STUN endpoint discovery"
ip netns exec nsA /tmp/vpnx-agent -server http://100.64.200.254:8080 -auth-key "$AUTHKEY" \
  -stun 100.64.200.254:3478 -iface wg0 -listen-port 51820 -hostname node-a >/tmp/agent-a.log 2>&1 &
ip netns exec nsB /tmp/vpnx-agent -server http://100.64.200.254:8080 -auth-key "$AUTHKEY" \
  -stun 100.64.200.254:3478 -iface wg0 -listen-port 51820 -hostname node-b >/tmp/agent-b.log 2>&1 &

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

log "hole-punching + ping A -> B across the double NAT (may take ~10-30s to converge)"
ok=0
for _ in $(seq 1 40); do
  if ip netns exec nsA ping -c1 -W1 "$B_IP" >/dev/null 2>&1; then ok=1; break; fi
  sleep 1
done
if [ "$ok" = 1 ]; then
  ip netns exec nsA ping -c 3 -W 2 "$B_IP"
  echo "E2E-NAT-OK"
else
  log "traversal failed. logs:"; echo "--- a ---"; cat /tmp/agent-a.log; echo "--- b ---"; cat /tmp/agent-b.log
  echo "--- nsRA nat ---"; ip netns exec nsRA iptables -t nat -S
  exit 1
fi
