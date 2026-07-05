package server_test

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"slices"
	"testing"
	"time"

	"connectrpc.com/connect"

	authmemory "github.com/bernardoforcillo/vpnx/auth/memory"
	"github.com/bernardoforcillo/vpnx/core"
	v1 "github.com/bernardoforcillo/vpnx/gen/vpnx/v1"
	"github.com/bernardoforcillo/vpnx/gen/vpnx/v1/vpnxv1connect"
	"github.com/bernardoforcillo/vpnx/server"
	storememory "github.com/bernardoforcillo/vpnx/store/memory"
)

// newServerAndClient builds a control plane and returns both the *Server (for
// operator calls like ApproveRoutes) and a client.
func newServerAndClient(t *testing.T) (*server.Server, vpnxv1connect.CoordinationServiceClient) {
	t.Helper()
	ctx := context.Background()
	store := storememory.New()
	if err := store.CreateNetwork(ctx, &core.Network{ID: "net1", Name: "Test"}); err != nil {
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
	return srv, vpnxv1connect.NewCoordinationServiceClient(ts.Client(), ts.URL)
}

// TestSubnetRouteApproval verifies a subnet router's advertised CIDR reaches
// peers' allowed IPs only after an operator approves it, and that approving a
// route the node never advertised is rejected.
func TestSubnetRouteApproval(t *testing.T) {
	ctx := context.Background()
	srv, c := newServerAndClient(t)

	const route = "10.99.0.0/24"

	// Router node R advertises the cluster CIDR.
	regR, err := c.RegisterNode(ctx, connect.NewRequest(&v1.RegisterNodeRequest{
		MachineKey: key32(0xC1), NodeKey: key32(0xC2), AuthKey: devAuthKey, Hostname: "router",
		AdvertisedRoutes: []string{route},
	}))
	if err != nil {
		t.Fatalf("register R: %v", err)
	}
	// Client node A.
	regA, err := c.RegisterNode(ctx, connect.NewRequest(&v1.RegisterNodeRequest{
		MachineKey: key32(0xD1), NodeKey: key32(0xD2), AuthKey: devAuthKey, Hostname: "client",
	}))
	if err != nil {
		t.Fatalf("register A: %v", err)
	}

	// Before approval, A sees R but WITHOUT the advertised route.
	aMaps := streamMaps(t, c, regA.Msg.SessionToken, nil)
	first := recv(t, aMaps)
	pR := findPeer(first, key32(0xC2))
	if pR == nil {
		t.Fatal("A does not see router R")
	}
	if slices.Contains(pR.AllowedIps, route) {
		t.Fatalf("route %s distributed before approval: %v", route, pR.AllowedIps)
	}

	// Approving a route the node never advertised must fail.
	if err := srv.ApproveRoutes(ctx, "net1", core.NodeID(regR.Msg.NodeId), []netip.Prefix{netip.MustParsePrefix("10.88.0.0/24")}); !errors.Is(err, core.ErrInvalidArgument) {
		t.Fatalf("approving non-advertised route = %v, want ErrInvalidArgument", err)
	}

	// Approve the advertised route.
	if err := srv.ApproveRoutes(ctx, "net1", core.NodeID(regR.Msg.NodeId), []netip.Prefix{netip.MustParsePrefix(route)}); err != nil {
		t.Fatalf("ApproveRoutes: %v", err)
	}

	// A's map now carries the route in R's allowed IPs.
	deadline := time.After(3 * time.Second)
	for {
		select {
		case m, ok := <-aMaps:
			if !ok {
				t.Fatal("A stream closed before route appeared")
			}
			if p := findPeer(m, key32(0xC2)); p != nil && slices.Contains(p.AllowedIps, route) {
				return // success
			}
		case <-deadline:
			t.Fatal("route did not appear in A's map after approval")
		}
	}
}
