package acl_test

import (
	"context"
	"testing"

	"github.com/bernardoforcillo/vpnx/core"
	"github.com/bernardoforcillo/vpnx/policy/acl"
)

func node(id core.NodeID, tags ...string) *core.Node {
	return &core.Node{ID: id, NetworkID: "net1", Tags: tags}
}

func peerIDs(peers []core.Peer) map[core.NodeID]bool {
	m := make(map[core.NodeID]bool, len(peers))
	for _, p := range peers {
		m[p.NodeID] = true
	}
	return m
}

func TestACLBidirectionalVisibility(t *testing.T) {
	ctx := context.Background()
	e := acl.New(acl.Policy{ACLs: []acl.Rule{
		{Action: "accept", Src: []string{"tag:laptop"}, Dst: []string{"tag:server:22"}},
	}})
	laptop := node("laptop", "tag:laptop")
	server := node("server", "tag:server")
	laptop2 := node("laptop2", "tag:laptop")
	all := []*core.Node{laptop, server, laptop2}

	// laptop reaches server (rule) → sees it; two laptops have no rule → invisible.
	lp, _ := e.ComputePeers(ctx, laptop, all)
	got := peerIDs(lp)
	if !got["server"] {
		t.Fatal("laptop should see server")
	}
	if got["laptop2"] {
		t.Fatal("laptop should NOT see laptop2")
	}

	// server sees laptop via the reverse direction of the same rule.
	sp, _ := e.ComputePeers(ctx, server, all)
	if !peerIDs(sp)["laptop"] {
		t.Fatal("server should see laptop (reverse visibility)")
	}
}

func TestACLWildcard(t *testing.T) {
	e := acl.New(acl.Policy{ACLs: []acl.Rule{{Src: []string{"*"}, Dst: []string{"*"}}}})
	a := node("a", "tag:x")
	b := node("b")
	peers, _ := e.ComputePeers(context.Background(), a, []*core.Node{a, b})
	if !peerIDs(peers)["b"] {
		t.Fatal("wildcard rule should let a see b")
	}
}

func TestACLEmptyPolicyPermitsNothing(t *testing.T) {
	e := acl.New(acl.Policy{})
	a := node("a", "tag:x")
	b := node("b", "tag:y")
	peers, _ := e.ComputePeers(context.Background(), a, []*core.Node{a, b})
	if len(peers) != 0 {
		t.Fatalf("empty policy should permit nothing, got %d peers", len(peers))
	}
}

func TestParsePolicyAndPortSuffixIgnored(t *testing.T) {
	data := []byte(`{"acls":[{"action":"accept","src":["tag:laptop"],"dst":["tag:server:22"]}]}`)
	p, err := acl.ParsePolicy(data)
	if err != nil {
		t.Fatalf("ParsePolicy: %v", err)
	}
	if len(p.ACLs) != 1 || p.ACLs[0].Dst[0] != "tag:server:22" {
		t.Fatalf("parsed policy wrong: %+v", p)
	}
	// The ":22" port suffix is ignored for matching (IP-level enforcement).
	e := acl.New(p)
	laptop := node("laptop", "tag:laptop")
	server := node("server", "tag:server")
	peers, _ := e.ComputePeers(context.Background(), laptop, []*core.Node{laptop, server})
	if !peerIDs(peers)["server"] {
		t.Fatal("parsed policy should let laptop reach tag:server despite the :22 suffix")
	}
}
