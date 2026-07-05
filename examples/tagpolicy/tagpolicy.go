// Package tagpolicy is a worked example of DERIVING A VERTICAL PRODUCT from the
// vpnx core by replacing a single seam.
//
// It implements a custom core.PolicyEngine: a node may only reach peers that
// share at least one tag with it ("same-tag isolation"). Compared to the default
// allow-all engine, this changes who-sees-whom — and NOTHING else in the system
// changes. A vertical product wires it in with one line:
//
//	srv, _ := server.New(
//	    server.WithDatastore(mystore),
//	    server.WithAuthenticator(myauth),
//	    server.WithPolicyEngine(tagpolicy.New()), // <-- the only difference
//	)
//
// That is the whole point of the interface-first design: the extension surface
// is a single small function, and swapping it is a one-liner.
package tagpolicy

import (
	"context"

	"github.com/bernardoforcillo/vpnx/core"
)

// Engine is a same-tag isolation policy engine. Its zero value is usable.
type Engine struct{}

// New returns a same-tag policy Engine.
func New() Engine { return Engine{} }

var _ core.PolicyEngine = Engine{}

// ComputePeers returns only those nodes that share at least one tag with self
// (excluding self). A node with no tags therefore sees no peers.
func (Engine) ComputePeers(_ context.Context, self *core.Node, all []*core.Node) ([]core.Peer, error) {
	selfTags := make(map[string]struct{}, len(self.Tags))
	for _, t := range self.Tags {
		selfTags[t] = struct{}{}
	}

	peers := make([]core.Peer, 0, len(all))
	for _, n := range all {
		if n.ID == self.ID {
			continue
		}
		if sharesAnyTag(selfTags, n.Tags) {
			peers = append(peers, core.PeerFromNode(n))
		}
	}
	return peers, nil
}

// sharesAnyTag reports whether any of other's tags is present in the self set.
func sharesAnyTag(selfTags map[string]struct{}, other []string) bool {
	for _, t := range other {
		if _, ok := selfTags[t]; ok {
			return true
		}
	}
	return false
}
