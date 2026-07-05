package server_test

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"

	"connectrpc.com/connect"

	authmemory "github.com/bernardoforcillo/vpnx/auth/memory"
	"github.com/bernardoforcillo/vpnx/core"
	v1 "github.com/bernardoforcillo/vpnx/gen/vpnx/v1"
	"github.com/bernardoforcillo/vpnx/gen/vpnx/v1/vpnxv1connect"
	"github.com/bernardoforcillo/vpnx/policy/acl"
	"github.com/bernardoforcillo/vpnx/server"
	storememory "github.com/bernardoforcillo/vpnx/store/memory"
)

// TestACLPolicyFiltersMap verifies the tag ACL engine shapes the network map end
// to end: with a rule tag:laptop → tag:server, a laptop sees the server but not
// another laptop.
func TestACLPolicyFiltersMap(t *testing.T) {
	ctx := context.Background()

	store := storememory.New()
	if err := store.CreateNetwork(ctx, &core.Network{ID: "net1", Name: "Test"}); err != nil {
		t.Fatalf("seed network: %v", err)
	}
	if err := store.CreateUser(ctx, &core.User{ID: "u1", NetworkID: "net1"}); err != nil {
		t.Fatalf("seed user: %v", err)
	}
	auth := authmemory.New(authmemory.WithAuthKey(devAuthKey, "net1", "u1"))
	pol := acl.Policy{ACLs: []acl.Rule{
		{Action: "accept", Src: []string{"tag:laptop"}, Dst: []string{"tag:server"}},
	}}
	srv, err := server.New(
		server.WithDatastore(store),
		server.WithAuthenticator(auth),
		server.WithPolicyEngine(acl.New(pol)),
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

	reg := func(mk, nk byte, host, tag string) *v1.RegisterNodeResponse {
		r, err := c.RegisterNode(ctx, connect.NewRequest(&v1.RegisterNodeRequest{
			MachineKey: key32(mk), NodeKey: key32(nk), AuthKey: devAuthKey,
			Hostname: host, RequestedTags: []string{tag},
		}))
		if err != nil {
			t.Fatalf("register %s: %v", host, err)
		}
		return r.Msg
	}
	laptop := reg(0x01, 0x02, "laptop", "tag:laptop")
	reg(0x03, 0x04, "server", "tag:server")
	reg(0x05, 0x06, "laptop2", "tag:laptop")

	// The laptop's map should contain the server but not the other laptop.
	m := recv(t, streamMaps(t, c, laptop.SessionToken, nil))
	if findPeer(m, key32(0x04)) == nil {
		t.Fatal("laptop should see the server (rule tag:laptop -> tag:server)")
	}
	if findPeer(m, key32(0x06)) != nil {
		t.Fatal("laptop should NOT see the other laptop (no rule between laptops)")
	}
}
