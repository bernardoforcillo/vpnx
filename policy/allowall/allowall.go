// Package allowall provides the default core.PolicyEngine: every node in a
// network may reach every other node in that network. It is the "flat mesh"
// baseline — no restrictions — and the reference against which a real tag-based
// ACL engine will later be compared.
//
// The whole engine is a filter that drops `self` from the node list and turns
// the rest into peers. That tiny surface is exactly why the policy seam is a
// single pure function: swapping this for a restrictive engine changes nothing
// else in the system.
package allowall

import (
	"context"

	"github.com/bernardoforcillo/vpnx/core"
)

// Engine is a stateless allow-all policy engine. Its zero value is usable; New
// exists for symmetry with the other packages.
type Engine struct{}

// New returns an allow-all Engine.
func New() Engine { return Engine{} }

var _ core.PolicyEngine = Engine{}

// ComputePeers returns every node except self, converted to peers. The input
// `all` is expected to be every node in self's network (self included).
func (Engine) ComputePeers(_ context.Context, self *core.Node, all []*core.Node) ([]core.Peer, error) {
	peers := make([]core.Peer, 0, len(all))
	for _, n := range all {
		if n.ID == self.ID {
			continue // never list yourself as a peer
		}
		peers = append(peers, core.PeerFromNode(n))
	}
	return peers, nil
}
