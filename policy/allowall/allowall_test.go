package allowall_test

import (
	"context"
	"net/netip"
	"testing"

	"github.com/bernardoforcillo/vpnx/core"
	"github.com/bernardoforcillo/vpnx/policy/allowall"
)

func node(id core.NodeID, ip string) *core.Node {
	return &core.Node{
		ID:        id,
		NetworkID: "net1",
		IPs:       []netip.Addr{netip.MustParseAddr(ip)},
		Endpoints: []netip.AddrPort{netip.MustParseAddrPort("192.0.2.1:41641")},
		Tags:      []string{"tag:server"},
		Hostname:  string(id),
	}
}

func TestAllowAllExcludesSelfAndMapsPeers(t *testing.T) {
	ctx := context.Background()
	self := node("self", "100.64.0.1")
	other := node("other", "100.64.0.2")
	all := []*core.Node{self, other}

	peers, err := allowall.New().ComputePeers(ctx, self, all)
	if err != nil {
		t.Fatalf("ComputePeers: %v", err)
	}
	if len(peers) != 1 {
		t.Fatalf("got %d peers, want 1 (self excluded)", len(peers))
	}
	p := peers[0]
	if p.NodeID != "other" {
		t.Fatalf("peer id = %s, want other", p.NodeID)
	}
	// Allowed IPs must be the peer's address as a host route (/32).
	if len(p.AllowedIPs) != 1 || p.AllowedIPs[0] != netip.MustParsePrefix("100.64.0.2/32") {
		t.Fatalf("allowed IPs = %v, want [100.64.0.2/32]", p.AllowedIPs)
	}
	if len(p.Endpoints) != 1 || p.Hostname != "other" || len(p.Tags) != 1 {
		t.Fatalf("peer view incomplete: %+v", p)
	}
}

func TestAllowAllEmptyNetwork(t *testing.T) {
	self := node("self", "100.64.0.1")
	peers, err := allowall.New().ComputePeers(context.Background(), self, []*core.Node{self})
	if err != nil {
		t.Fatalf("ComputePeers: %v", err)
	}
	if len(peers) != 0 {
		t.Fatalf("got %d peers, want 0", len(peers))
	}
}
