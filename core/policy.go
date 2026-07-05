package core

import (
	"context"
	"net/netip"
)

// PolicyEngine is the access-control seam — the single place that answers "who
// may reach whom?". It is intentionally the smallest possible interface: a pure
// function from (self, everyone) to the subset of peers `self` is allowed to
// see. Because it is pure and side-effect-free, it is trivial to test and to
// swap.
//
//   ┌──────────────────────────────────────────────────────────────────────┐
//   │  server builds the peer list like this, per node, on every map push:  │
//   │                                                                        │
//   │    all      := datastore.ListNodes(networkID)   // every node          │
//   │    peers    := policy.ComputePeers(self, all)   // <-- the seam        │
//   │    map.Peers = peers                                                   │
//   │                                                                        │
//   │  Default engine (policy/allowall): return every node except self.      │
//   │  A tag-based ACL engine later: return only nodes a rule permits.       │
//   │  Neither the server nor the datastore changes when the engine does.    │
//   └──────────────────────────────────────────────────────────────────────┘
type PolicyEngine interface {
	// ComputePeers returns the peers that `self` is allowed to reach, chosen
	// from `all` (every node in self's network, which INCLUDES self). The
	// implementation is responsible for excluding self from the result.
	ComputePeers(ctx context.Context, self *Node, all []*Node) ([]Peer, error)
}

// PeerFromNode builds the Peer view of a node: the data another node needs to
// open a WireGuard tunnel to it. It is a helper shared by policy engines so
// they only have to decide *which* nodes become peers, not how to serialize
// them.
//
// AllowedIPs are the node's own addresses expressed as host routes (/32 for
// IPv4, /128 for IPv6), PLUS any operator-approved subnet routes it advertises
// (so peers route those wider CIDRs through this node).
func PeerFromNode(n *Node) Peer {
	allowed := make([]netip.Prefix, 0, len(n.IPs)+len(n.ApprovedRoutes))
	for _, ip := range n.IPs {
		// ip.BitLen() is 32 for IPv4 and 128 for IPv6, so PrefixFrom yields a
		// single-host route in either family.
		allowed = append(allowed, netip.PrefixFrom(ip, ip.BitLen()))
	}
	// Approved subnet routes are advertised as additional allowed IPs.
	allowed = append(allowed, n.ApprovedRoutes...)
	return Peer{
		NodeID:     n.ID,
		NodeKey:    n.NodeKey,
		AllowedIPs: allowed,
		Endpoints:  n.Endpoints,
		Tags:       n.Tags,
		Hostname:   n.Hostname,
		IPs:        n.IPs,
		DNSAliases: n.DNSAliases,
	}
}
