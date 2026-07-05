package server_test

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"

	"connectrpc.com/connect"

	"github.com/bernardoforcillo/vpnx/auth/preauth"
	"github.com/bernardoforcillo/vpnx/core"
	v1 "github.com/bernardoforcillo/vpnx/gen/vpnx/v1"
	"github.com/bernardoforcillo/vpnx/gen/vpnx/v1/vpnxv1connect"
	"github.com/bernardoforcillo/vpnx/server"
	storememory "github.com/bernardoforcillo/vpnx/store/memory"
)

// newPreauthClient wires a control plane using the pre-auth authenticator.
func newPreauthClient(t *testing.T, auth *preauth.Authenticator) vpnxv1connect.CoordinationServiceClient {
	t.Helper()
	ctx := context.Background()
	store := storememory.New()
	if err := store.CreateNetwork(ctx, &core.Network{ID: "net1", Name: "Test"}); err != nil {
		t.Fatalf("seed network: %v", err)
	}
	if err := store.CreateUser(ctx, &core.User{ID: "u1", NetworkID: "net1"}); err != nil {
		t.Fatalf("seed user: %v", err)
	}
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

// TestPreauthGrantsTagsAndEnforcesSingleUse exercises the whole stack: a
// single-use pre-auth key that grants "tag:server" must (a) override the tag the
// node requested, and (b) be rejected on a second use.
func TestPreauthGrantsTagsAndEnforcesSingleUse(t *testing.T) {
	auth := preauth.New()
	key, err := auth.CreateKey(preauth.KeySpec{ // single-use by default
		NetworkID: "net1", UserID: "u1", Tags: []string{"tag:server"},
	})
	if err != nil {
		t.Fatalf("CreateKey: %v", err)
	}

	c := newPreauthClient(t, auth)

	// Register while requesting a DIFFERENT tag — the key's grant must win.
	reg, err := c.RegisterNode(context.Background(), connect.NewRequest(&v1.RegisterNodeRequest{
		MachineKey:    key32(0xA1),
		NodeKey:       key32(0xA2),
		AuthKey:       key.Value,
		Hostname:      "node-a",
		RequestedTags: []string{"tag:client"},
	}))
	if err != nil {
		t.Fatalf("RegisterNode: %v", err)
	}

	// The node's own map must show the granted tag, not the requested one.
	maps := streamMaps(t, c, reg.Msg.SessionToken, nil)
	m := recv(t, maps)
	if got := m.Self.Tags; len(got) != 1 || got[0] != "tag:server" {
		t.Fatalf("self tags = %v, want [tag:server] (granted overrides requested)", got)
	}

	// The single-use key is now spent: a second node cannot register with it.
	_, err = c.RegisterNode(context.Background(), connect.NewRequest(&v1.RegisterNodeRequest{
		MachineKey: key32(0xB1),
		NodeKey:    key32(0xB2),
		AuthKey:    key.Value,
		Hostname:   "node-b",
	}))
	if code := connect.CodeOf(err); code != connect.CodeUnauthenticated {
		t.Fatalf("reuse of single-use key = %v, want Unauthenticated", code)
	}
}
