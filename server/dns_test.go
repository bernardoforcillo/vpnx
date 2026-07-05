package server_test

import (
	"context"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"slices"
	"testing"

	"connectrpc.com/connect"

	authmemory "github.com/bernardoforcillo/vpnx/auth/memory"
	"github.com/bernardoforcillo/vpnx/core"
	v1 "github.com/bernardoforcillo/vpnx/gen/vpnx/v1"
	"github.com/bernardoforcillo/vpnx/gen/vpnx/v1/vpnxv1connect"
	"github.com/bernardoforcillo/vpnx/server"
	storememory "github.com/bernardoforcillo/vpnx/store/memory"
)

// TestDNSConfigAndAliasesDistributed checks the control plane hands every node
// the network's DNS settings and each peer's own IPs + DNS aliases — the data
// the agent needs to build its MagicDNS table.
func TestDNSConfigAndAliasesDistributed(t *testing.T) {
	ctx := context.Background()

	store := storememory.New()
	if err := store.CreateNetwork(ctx, &core.Network{
		ID: "net1", Name: "Test", DNSNameBase: "vpnx.internal",
		DNS: core.DNSConfig{MagicDNS: true, Nameservers: []netip.Addr{netip.MustParseAddr("1.1.1.1")}},
	}); err != nil {
		t.Fatalf("seed network: %v", err)
	}
	if err := store.CreateUser(ctx, &core.User{ID: "u1", NetworkID: "net1"}); err != nil {
		t.Fatalf("seed user: %v", err)
	}
	auth := authmemory.New(authmemory.WithAuthKey(devAuthKey, "net1", "u1"))
	srv, err := server.New(server.WithDatastore(store), server.WithAuthenticator(auth))
	if err != nil {
		t.Fatalf("server.New: %v", err)
	}
	path, handler := srv.Handler()
	mux := http.NewServeMux()
	mux.Handle(path, handler)
	ts := httptest.NewServer(mux)
	t.Cleanup(ts.Close)
	c := vpnxv1connect.NewCoordinationServiceClient(ts.Client(), ts.URL)

	// Node A registers with an extra DNS alias.
	if _, err := c.RegisterNode(ctx, connect.NewRequest(&v1.RegisterNodeRequest{
		MachineKey: key32(0x0A), NodeKey: key32(0xA0), AuthKey: devAuthKey, Hostname: "node-a",
		DnsAliases: []string{"alias-a"},
	})); err != nil {
		t.Fatalf("register A: %v", err)
	}
	// Node B, whose map we inspect.
	regB, err := c.RegisterNode(ctx, connect.NewRequest(&v1.RegisterNodeRequest{
		MachineKey: key32(0x0B), NodeKey: key32(0xB0), AuthKey: devAuthKey, Hostname: "node-b",
	}))
	if err != nil {
		t.Fatalf("register B: %v", err)
	}

	m := recv(t, streamMaps(t, c, regB.Msg.SessionToken, nil))

	// Network DNS config is present.
	cfg := m.NetworkConfig
	if cfg == nil || !cfg.MagicDns || cfg.DnsNameBase != "vpnx.internal" || !slices.Contains(cfg.Nameservers, "1.1.1.1") {
		t.Fatalf("network DNS config missing/wrong: %+v", cfg)
	}

	// Peer A carries its own IPs and its DNS alias.
	pA := findPeer(m, key32(0xA0))
	if pA == nil {
		t.Fatal("B does not see A")
	}
	if len(pA.Ips) == 0 {
		t.Fatal("peer A has no ips (needed for A records)")
	}
	if !slices.Contains(pA.DnsAliases, "alias-a") {
		t.Fatalf("peer A dns_aliases = %v, want alias-a", pA.DnsAliases)
	}
}
