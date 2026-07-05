package agent_test

import (
	"context"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"testing"
	"time"

	"github.com/bernardoforcillo/vpnx/agent"
	"github.com/bernardoforcillo/vpnx/agent/fake"
	authmemory "github.com/bernardoforcillo/vpnx/auth/memory"
	"github.com/bernardoforcillo/vpnx/core"
	"github.com/bernardoforcillo/vpnx/server"
	storememory "github.com/bernardoforcillo/vpnx/store/memory"
)

const authKey = "dev-key"

// newServer builds a real in-memory control plane behind an httptest server.
func newServer(t *testing.T) *httptest.Server {
	t.Helper()
	ctx := context.Background()
	store := storememory.New()
	if err := store.CreateNetwork(ctx, &core.Network{
		ID: "net1", Name: "Test", DNSNameBase: "vpnx.internal",
		DNS: core.DNSConfig{MagicDNS: true},
	}); err != nil {
		t.Fatalf("seed network: %v", err)
	}
	if err := store.CreateUser(ctx, &core.User{ID: "u1", NetworkID: "net1"}); err != nil {
		t.Fatalf("seed user: %v", err)
	}
	auth := authmemory.New(authmemory.WithAuthKey(authKey, "net1", "u1"))
	srv, err := server.New(server.WithDatastore(store), server.WithAuthenticator(auth))
	if err != nil {
		t.Fatalf("server.New: %v", err)
	}
	path, handler := srv.Handler()
	mux := http.NewServeMux()
	mux.Handle(path, handler)
	ts := httptest.NewServer(mux)
	t.Cleanup(ts.Close)
	return ts
}

func findPeer(peers []agent.PeerConfig, key [32]byte) *agent.PeerConfig {
	for i := range peers {
		if peers[i].PublicKey == key {
			return &peers[i]
		}
	}
	return nil
}

// TestTwoAgentsDiscoverEachOther drives the full agent orchestration: two agents,
// each with a fake data plane, register against a real control server, stream the
// network map, and end up with the other configured as a WireGuard peer —
// complete with the peer's advertised endpoint and its address as an allowed IP.
func TestTwoAgentsDiscoverEachOther(t *testing.T) {
	ts := newServer(t)

	endpoint := func(s string) func(uint16) []netip.AddrPort {
		ap := netip.MustParseAddrPort(s)
		return func(uint16) []netip.AddrPort { return []netip.AddrPort{ap} }
	}

	fakeA := fake.New()
	agentA, err := agent.New(agent.Config{
		ServerURL:           ts.URL,
		AuthKey:             authKey,
		Hostname:            "node-a",
		DataPlane:           fakeA,
		HTTPClient:          ts.Client(),
		AdvertisedEndpoints: endpoint("192.0.2.10:41641"),
	})
	if err != nil {
		t.Fatalf("new agent A: %v", err)
	}

	fakeB := fake.New()
	agentB, err := agent.New(agent.Config{
		ServerURL:           ts.URL,
		AuthKey:             authKey,
		Hostname:            "node-b",
		DataPlane:           fakeB,
		HTTPClient:          ts.Client(),
		AdvertisedEndpoints: endpoint("192.0.2.20:41641"),
	})
	if err != nil {
		t.Fatalf("new agent B: %v", err)
	}

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go func() { _ = agentA.Run(ctx) }()
	go func() { _ = agentB.Run(ctx) }()

	// Poll until each data plane has been configured with the other as a peer.
	deadline := time.Now().Add(5 * time.Second)
	for {
		a2b := findPeer(fakeA.Peers(), agentB.WireGuardPublicKey())
		b2a := findPeer(fakeB.Peers(), agentA.WireGuardPublicKey())
		if a2b != nil && b2a != nil {
			// A's view of B must carry B's endpoint and a routed allowed-IP.
			if a2b.Endpoint != netip.MustParseAddrPort("192.0.2.20:41641") {
				t.Fatalf("A's view of B endpoint = %v, want 192.0.2.20:41641", a2b.Endpoint)
			}
			if len(a2b.AllowedIPs) == 0 {
				t.Fatalf("A's view of B has no allowed IPs")
			}
			// Both agents should have received their own assigned address too.
			if len(fakeA.Addresses()) == 0 || len(fakeB.Addresses()) == 0 {
				t.Fatalf("agents did not get assigned addresses: A=%v B=%v", fakeA.Addresses(), fakeB.Addresses())
			}
			return // success
		}
		if time.Now().After(deadline) {
			t.Fatalf("agents did not discover each other (A→B=%v, B→A=%v)", a2b != nil, b2a != nil)
		}
		time.Sleep(20 * time.Millisecond)
	}
}
