package server_test

import (
	"bytes"
	"context"
	"net/http"
	"net/http/httptest"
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

const devAuthKey = "dev-key"

// key32 makes a deterministic 32-byte key body from a seed (test keys only).
func key32(seed byte) []byte { return bytes.Repeat([]byte{seed}, 32) }

// newTestClient wires an in-memory server (with a seeded network + user + dev
// auth key) behind an httptest server and returns a ConnectRPC client for it.
// This is exactly the "composition root" a vertical product would write.
func newTestClient(t *testing.T) vpnxv1connect.CoordinationServiceClient {
	t.Helper()
	ctx := context.Background()

	store := storememory.New()
	if err := store.CreateNetwork(ctx, &core.Network{ID: "net1", Name: "Test", DNSNameBase: ".vpnx.internal"}); err != nil {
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

	return vpnxv1connect.NewCoordinationServiceClient(ts.Client(), ts.URL)
}

// register enrolls one node and returns the server's reply.
func register(t *testing.T, c vpnxv1connect.CoordinationServiceClient, machineSeed, nodeSeed byte, hostname string, endpoints []string) *v1.RegisterNodeResponse {
	t.Helper()
	resp, err := c.RegisterNode(context.Background(), connect.NewRequest(&v1.RegisterNodeRequest{
		MachineKey: key32(machineSeed),
		NodeKey:    key32(nodeSeed),
		Hostname:   hostname,
		AuthKey:    devAuthKey,
		Endpoints:  endpoints,
	}))
	if err != nil {
		t.Fatalf("RegisterNode(%s): %v", hostname, err)
	}
	return resp.Msg
}

// streamMaps opens an authenticated network-map stream and fans received maps
// out onto a channel, so the test can await them with a timeout.
func streamMaps(t *testing.T, c vpnxv1connect.CoordinationServiceClient, token string, endpoints []string) <-chan *v1.NetworkMapResponse {
	t.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	req := connect.NewRequest(&v1.StreamNetworkMapRequest{Endpoints: endpoints})
	req.Header().Set("Authorization", "Bearer "+token)
	stream, err := c.StreamNetworkMap(ctx, req)
	if err != nil {
		cancel()
		t.Fatalf("StreamNetworkMap: %v", err)
	}
	ch := make(chan *v1.NetworkMapResponse, 16)
	go func() {
		for stream.Receive() {
			select {
			case ch <- stream.Msg():
			case <-ctx.Done():
				return
			}
		}
		close(ch)
	}()
	t.Cleanup(func() { cancel(); _ = stream.Close() })
	return ch
}

// recv waits for the next map or fails the test on timeout.
func recv(t *testing.T, ch <-chan *v1.NetworkMapResponse) *v1.NetworkMapResponse {
	t.Helper()
	select {
	case m, ok := <-ch:
		if !ok {
			t.Fatal("stream closed unexpectedly")
		}
		return m
	case <-time.After(3 * time.Second):
		t.Fatal("timed out waiting for network map")
		return nil
	}
}

func updateEndpoints(t *testing.T, c vpnxv1connect.CoordinationServiceClient, token string, endpoints []string) {
	t.Helper()
	req := connect.NewRequest(&v1.UpdateEndpointsRequest{Endpoints: endpoints})
	req.Header().Set("Authorization", "Bearer "+token)
	if _, err := c.UpdateEndpoints(context.Background(), req); err != nil {
		t.Fatalf("UpdateEndpoints: %v", err)
	}
}

// findPeer returns the peer in m whose WireGuard key matches wantKey, if any.
func findPeer(m *v1.NetworkMapResponse, wantKey []byte) *v1.Peer {
	for _, p := range m.Peers {
		if bytes.Equal(p.NodeKey, wantKey) {
			return p
		}
	}
	return nil
}

// TestCoordinationEndToEnd is the acceptance test for the control plane: two
// nodes register, each sees the other as a peer over its map stream, and an
// endpoint update on one propagates to the other. No real WireGuard is involved
// — this validates coordination only.
func TestCoordinationEndToEnd(t *testing.T) {
	c := newTestClient(t)

	a := register(t, c, 0xAA, 0x0A, "node-a", []string{"192.0.2.10:41641"})
	b := register(t, c, 0xBB, 0x0B, "node-b", []string{"192.0.2.20:41641"})

	if a.Status != v1.RegistrationStatus_REGISTRATION_STATUS_REGISTERED {
		t.Fatalf("A registration status = %v", a.Status)
	}
	if len(a.AssignedIps) == 0 || len(b.AssignedIps) == 0 {
		t.Fatalf("expected assigned IPs, got A=%v B=%v", a.AssignedIps, b.AssignedIps)
	}
	if a.AssignedIps[0] == b.AssignedIps[0] {
		t.Fatalf("A and B received the same IP %s", a.AssignedIps[0])
	}

	aMaps := streamMaps(t, c, a.SessionToken, []string{"192.0.2.10:41641"})
	bMaps := streamMaps(t, c, b.SessionToken, []string{"192.0.2.20:41641"})

	// A must see B as a peer, with B's address as a /32 host route.
	if p := findPeer(recv(t, aMaps), key32(0x0B)); p == nil {
		t.Fatal("A's map does not contain B as a peer")
	} else if p.Hostname != "node-b" || len(p.AllowedIps) == 0 || p.AllowedIps[0] != b.AssignedIps[0]+"/32" {
		t.Fatalf("A's view of B is wrong: %+v (want allowed %s/32)", p, b.AssignedIps[0])
	}

	// B must symmetrically see A.
	if p := findPeer(recv(t, bMaps), key32(0x0A)); p == nil {
		t.Fatal("B's map does not contain A as a peer")
	}

	// A changes its endpoint; B should receive a fresh map reflecting it.
	const newEndpoint = "203.0.113.5:51820"
	updateEndpoints(t, c, a.SessionToken, []string{newEndpoint})

	deadline := time.After(3 * time.Second)
	for {
		select {
		case m, ok := <-bMaps:
			if !ok {
				t.Fatal("B's stream closed before the endpoint update")
			}
			if p := findPeer(m, key32(0x0A)); p != nil && slices.Contains(p.Endpoints, newEndpoint) {
				return // success: propagation observed
			}
		case <-deadline:
			t.Fatal("B did not receive A's updated endpoint in time")
		}
	}
}

// TestRegisterRejectsBadAuthKey verifies the join credential is enforced.
func TestRegisterRejectsBadAuthKey(t *testing.T) {
	c := newTestClient(t)
	_, err := c.RegisterNode(context.Background(), connect.NewRequest(&v1.RegisterNodeRequest{
		MachineKey: key32(0x01),
		NodeKey:    key32(0x02),
		AuthKey:    "wrong-key",
	}))
	if got := connect.CodeOf(err); got != connect.CodeUnauthenticated {
		t.Fatalf("RegisterNode bad key code = %v, want Unauthenticated", got)
	}
}

// TestAuthenticatedRPCRequiresToken verifies the interceptor rejects calls with
// no bearer token.
func TestAuthenticatedRPCRequiresToken(t *testing.T) {
	c := newTestClient(t)
	_, err := c.UpdateEndpoints(context.Background(), connect.NewRequest(&v1.UpdateEndpointsRequest{
		Endpoints: []string{"192.0.2.1:41641"},
	}))
	if got := connect.CodeOf(err); got != connect.CodeUnauthenticated {
		t.Fatalf("unauthenticated UpdateEndpoints code = %v, want Unauthenticated", got)
	}
}
