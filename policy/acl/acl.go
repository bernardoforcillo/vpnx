// Package acl is a tag-based access-control PolicyEngine — the configurable
// "who may reach whom" for the mesh, modeled on Tailscale-style ACLs. It replaces
// the flat allow-all engine when you want network segmentation.
//
// A policy is a list of "accept" rules mapping source selectors to destination
// selectors:
//
//	{ "acls": [ { "action": "accept", "src": ["tag:laptop"], "dst": ["tag:server:22"] } ] }
//
// A node N is a peer of `self` when a rule permits self→N OR N→self — both
// directions must know each other for a WireGuard tunnel to form:
//
//	         rule: tag:laptop ─▶ tag:server
//	  ┌────────────┐  self can reach it   ┌────────────┐
//	  │ tag:laptop │─────────────────────▶│ tag:server │   ← both list each other
//	  └────────────┘                      └────────────┘
//	  ┌────────────┐   no rule between     ┌────────────┐
//	  │ tag:laptop │ ✗                   ✗ │ tag:laptop │   ← invisible to each other
//	  └────────────┘                      └────────────┘
//
// Selectors: "*" (any node) or "tag:<name>". A destination may carry a ":<port>"
// suffix for familiarity with Tailscale policies; ports are PARSED BUT NOT YET
// ENFORCED — enforcement is IP-level (visibility), so a permitted destination is
// reachable on all ports. Port-level filtering needs a per-node packet filter
// (future work).
package acl

import (
	"context"
	"encoding/json"
	"fmt"
	"slices"
	"strings"

	"github.com/bernardoforcillo/vpnx/core"
)

// Policy is a parsed ACL document.
type Policy struct {
	ACLs []Rule `json:"acls"`
}

// Rule is a single access rule. Only action "accept" (or empty) is honored.
type Rule struct {
	Action string   `json:"action"`
	Src    []string `json:"src"`
	Dst    []string `json:"dst"`
}

// ParsePolicy decodes a JSON policy document.
func ParsePolicy(data []byte) (Policy, error) {
	var p Policy
	if err := json.Unmarshal(data, &p); err != nil {
		return Policy{}, fmt.Errorf("parse acl policy: %w", err)
	}
	return p, nil
}

// Engine is a tag-based core.PolicyEngine.
type Engine struct {
	policy Policy
}

// New returns an ACL Engine for the given policy.
func New(p Policy) Engine { return Engine{policy: p} }

var _ core.PolicyEngine = Engine{}

// ComputePeers returns the peers `self` may exchange traffic with under the
// policy (excluding self), as a filtered subset of `all`.
func (e Engine) ComputePeers(_ context.Context, self *core.Node, all []*core.Node) ([]core.Peer, error) {
	peers := make([]core.Peer, 0, len(all))
	for _, n := range all {
		if n.ID == self.ID {
			continue
		}
		if e.canReach(self, n) || e.canReach(n, self) {
			peers = append(peers, core.PeerFromNode(n))
		}
	}
	return peers, nil
}

// canReach reports whether src may access dst under any accept rule.
func (e Engine) canReach(src, dst *core.Node) bool {
	for _, r := range e.policy.ACLs {
		if r.Action != "" && r.Action != "accept" {
			continue
		}
		if matchesAny(src, r.Src) && matchesAnyDst(dst, r.Dst) {
			return true
		}
	}
	return false
}

func matchesAny(n *core.Node, selectors []string) bool {
	for _, s := range selectors {
		if matchHost(n, s) {
			return true
		}
	}
	return false
}

func matchesAnyDst(n *core.Node, dsts []string) bool {
	for _, d := range dsts {
		if matchHost(n, hostSelector(d)) {
			return true
		}
	}
	return false
}

// matchHost reports whether a node matches a host selector ("*" or "tag:<name>").
func matchHost(n *core.Node, s string) bool {
	switch {
	case s == "*":
		return true
	case strings.HasPrefix(s, "tag:"):
		return slices.Contains(n.Tags, s)
	default:
		return false
	}
}

// hostSelector strips a trailing ":<port>" from a destination selector, leaving
// just the host part. "tag:server:22" -> "tag:server"; "*:*" -> "*".
func hostSelector(d string) string {
	if tag, ok := strings.CutPrefix(d, "tag:"); ok {
		name, _, _ := strings.Cut(tag, ":") // drop any :port
		return "tag:" + name
	}
	host, _, _ := strings.Cut(d, ":")
	return host
}
