package tagpolicy_test

import (
	"bytes"
	"context"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"connectrpc.com/connect"

	authmemory "github.com/bernardoforcillo/vpnx/auth/memory"
	"github.com/bernardoforcillo/vpnx/core"
	"github.com/bernardoforcillo/vpnx/examples/tagpolicy"
	v1 "github.com/bernardoforcillo/vpnx/gen/vpnx/v1"
	"github.com/bernardoforcillo/vpnx/gen/vpnx/v1/vpnxv1connect"
	"github.com/bernardoforcillo/vpnx/server"
	storememory "github.com/bernardoforcillo/vpnx/store/memory"
)

const authKey = "dev-key"

func key32(seed byte) []byte { return bytes.Repeat([]byte{seed}, 32) }

// TestSameTagIsolation proves that swapping ONLY the PolicyEngine changes the
// mesh's visibility rules: with tagpolicy, a "blue" node sees other "blue" nodes
// but not "red" ones — using the exact same server, store and auth as the
// default deployment.
func TestSameTagIsolation(t *testing.T) {
	ctx := context.Background()

	store := storememory.New()
	if err := store.CreateNetwork(ctx, &core.Network{ID: "net1", Name: "Test"}); err != nil {
		t.Fatalf("seed network: %v", err)
	}
	if err := store.CreateUser(ctx, &core.User{ID: "u1", NetworkID: "net1"}); err != nil {
		t.Fatalf("seed user: %v", err)
	}
	auth := authmemory.New(authmemory.WithAuthKey(authKey, "net1", "u1"))

	// The ONLY difference from the default binary is the policy engine here.
	srv, err := server.New(
		server.WithDatastore(store),
		server.WithAuthenticator(auth),
		server.WithPolicyEngine(tagpolicy.New()),
	)
	if err != nil {
		t.Fatalf("server.New: %v", err)
	}
	path, handler := srv.Handler()
	mux := http.NewServeMux()
	mux.Handle(path, handler)
	ts := httptest.NewServer(mux)
	t.Cleanup(ts.Close)
	c := vpnxv1connect.NewCoordinationServiceClient(ts.Client(), ts.URL)

	register := func(machineSeed, nodeSeed byte, host string, tags []string) *v1.RegisterNodeResponse {
		resp, err := c.RegisterNode(ctx, connect.NewRequest(&v1.RegisterNodeRequest{
			MachineKey:    key32(machineSeed),
			NodeKey:       key32(nodeSeed),
			Hostname:      host,
			AuthKey:       authKey,
			RequestedTags: tags,
		}))
		if err != nil {
			t.Fatalf("RegisterNode(%s): %v", host, err)
		}
		return resp.Msg
	}

	a := register(0xAA, 0x0A, "blue-a", []string{"tag:blue"})
	register(0xBB, 0x0B, "red-b", []string{"tag:red"})
	register(0xCC, 0x0C, "blue-c", []string{"tag:blue"})

	// Open A's (blue) stream and read its first map.
	req := connect.NewRequest(&v1.StreamNetworkMapRequest{})
	req.Header().Set("Authorization", "Bearer "+a.SessionToken)
	streamCtx, cancel := context.WithCancel(ctx)
	t.Cleanup(cancel)
	stream, err := c.StreamNetworkMap(streamCtx, req)
	if err != nil {
		t.Fatalf("StreamNetworkMap: %v", err)
	}
	t.Cleanup(func() { _ = stream.Close() })

	got := make(chan *v1.NetworkMapResponse, 1)
	go func() {
		if stream.Receive() {
			got <- stream.Msg()
		}
	}()

	var m *v1.NetworkMapResponse
	select {
	case m = <-got:
	case <-time.After(3 * time.Second):
		t.Fatal("timed out waiting for A's map")
	}

	// A (blue) must see exactly one peer: blue-c. red-b must be filtered out.
	if len(m.Peers) != 1 {
		t.Fatalf("blue node A sees %d peers, want 1 (only blue-c)", len(m.Peers))
	}
	if !bytes.Equal(m.Peers[0].NodeKey, key32(0x0C)) || m.Peers[0].Hostname != "blue-c" {
		t.Fatalf("A's only peer = %s, want blue-c", m.Peers[0].Hostname)
	}
}
