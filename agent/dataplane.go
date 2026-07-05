// Package agent is the vpnx node agent: the client that runs on each device,
// talks to the control plane, and drives a WireGuard tunnel from the network map.
//
// The agent's logic is deliberately split from the tunnel technology behind a
// DataPlane interface, mirroring the SDK philosophy of the control plane. This
// lets the whole orchestration (register → stream map → apply peers → report
// endpoints) be unit-tested against a fake backend, cross-platform, with no
// privileges — while a real wireguard-go backend is a thin, swappable adapter.
//
//   control plane ──(ConnectRPC NetworkMap)──▶ Agent ──▶ DataPlane
//                                               │           │
//                                     register/stream   Up/SetAddresses/SetPeers
//                                                           │
//                                          ┌────────────────┴───────────────┐
//                                          ▼                                ▼
//                                    fake (tests)                  wireguard-go (real)
package agent

import (
	"context"
	"net/netip"
)

// DataPlane is the tunnel backend the agent drives. Implementations configure a
// local WireGuard device and reconcile its peer set to match the network map.
//
// The agent calls these in order: Up once at startup, SetAddresses once the
// control plane has assigned tunnel addresses, then SetPeers on every map update.
type DataPlane interface {
	// Up creates and starts the local WireGuard device with the given private
	// key, listening on the given UDP port (0 = choose a free port). It returns
	// the actual port, which the agent advertises so peers can reach it.
	Up(ctx context.Context, privateKey [32]byte, listenPort uint16) (actualPort uint16, err error)

	// SetAddresses assigns the node's mesh addresses to the device interface
	// (e.g. 100.64.0.5/32). Traffic to these lands on the tunnel.
	SetAddresses(ctx context.Context, addrs []netip.Prefix) error

	// SetPeers reconciles the device's peers to EXACTLY the given set: peers not
	// listed are removed, new ones added, existing ones updated.
	SetPeers(ctx context.Context, peers []PeerConfig) error

	// EnableSubnetRouting configures the host to act as a subnet router for the
	// given CIDRs: forward packets and masquerade (SNAT) mesh traffic so hosts on
	// those subnets can reply. A backend with nothing to do may no-op.
	EnableSubnetRouting(ctx context.Context, routes []netip.Prefix) error

	// Close tears the device down and releases its resources.
	Close() error
}

// PeerConfig is everything the data plane needs to reach one peer over WireGuard.
type PeerConfig struct {
	// PublicKey is the peer's WireGuard public key.
	PublicKey [32]byte
	// AllowedIPs are the prefixes routed into the tunnel for this peer.
	AllowedIPs []netip.Prefix
	// Endpoint is where to send this peer's encrypted traffic. The zero value
	// means "unknown" — we won't initiate; the peer must reach us first.
	Endpoint netip.AddrPort
}
