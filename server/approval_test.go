package server_test

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"connectrpc.com/connect"

	"github.com/bernardoforcillo/vpnx/auth/preauth"
	"github.com/bernardoforcillo/vpnx/core"
	v1 "github.com/bernardoforcillo/vpnx/gen/vpnx/v1"
	"github.com/bernardoforcillo/vpnx/gen/vpnx/v1/vpnxv1connect"
	"github.com/bernardoforcillo/vpnx/server"
	storememory "github.com/bernardoforcillo/vpnx/store/memory"
)

// TestDeviceApprovalFlow walks the whole pending→approved lifecycle end-to-end:
// a node joining with an approval-required key is recorded but inactive and
// invisible to peers, until an operator approves it — after which it becomes a
// visible peer and obtains a token on its next registration poll.
func TestDeviceApprovalFlow(t *testing.T) {
	ctx := context.Background()

	store := storememory.New()
	if err := store.CreateNetwork(ctx, &core.Network{ID: "net1", Name: "Test"}); err != nil {
		t.Fatalf("seed network: %v", err)
	}
	if err := store.CreateUser(ctx, &core.User{ID: "u1", NetworkID: "net1"}); err != nil {
		t.Fatalf("seed user: %v", err)
	}

	auth := preauth.New()
	approvalKey, _ := auth.CreateKey(preauth.KeySpec{NetworkID: "net1", UserID: "u1", RequiresApproval: true})
	activeKey, _ := auth.CreateKey(preauth.KeySpec{NetworkID: "net1", UserID: "u1", Reusable: true})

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

	// An active node B joins normally (approved immediately).
	regB, err := c.RegisterNode(ctx, connect.NewRequest(&v1.RegisterNodeRequest{
		MachineKey: key32(0xB1), NodeKey: key32(0xB2), AuthKey: activeKey.Value, Hostname: "node-b",
	}))
	if err != nil {
		t.Fatalf("register B: %v", err)
	}
	if regB.Msg.Status != v1.RegistrationStatus_REGISTRATION_STATUS_REGISTERED {
		t.Fatalf("B status = %v, want REGISTERED", regB.Msg.Status)
	}

	// Node A registers with an approval-required key: pending, no token.
	regA, err := c.RegisterNode(ctx, connect.NewRequest(&v1.RegisterNodeRequest{
		MachineKey: key32(0xA1), NodeKey: key32(0xA2), AuthKey: approvalKey.Value, Hostname: "node-a",
	}))
	if err != nil {
		t.Fatalf("register A: %v", err)
	}
	if regA.Msg.Status != v1.RegistrationStatus_REGISTRATION_STATUS_NEEDS_APPROVAL {
		t.Fatalf("A status = %v, want NEEDS_APPROVAL", regA.Msg.Status)
	}
	if regA.Msg.SessionToken != "" {
		t.Fatalf("pending node A received a token")
	}

	// B's map must NOT contain the pending node A.
	bMaps := streamMaps(t, c, regB.Msg.SessionToken, nil)
	if findPeer(recv(t, bMaps), key32(0xA2)) != nil {
		t.Fatalf("B sees pending node A as a peer")
	}

	// The operator approves A via the admin seam.
	pending, err := srv.PendingNodes(ctx, "net1")
	if err != nil {
		t.Fatalf("PendingNodes: %v", err)
	}
	if len(pending) != 1 || pending[0].Hostname != "node-a" {
		t.Fatalf("pending = %+v, want exactly node-a", pending)
	}
	if err := srv.Approve(ctx, "net1", pending[0].ID); err != nil {
		t.Fatalf("Approve: %v", err)
	}

	// A's next poll now succeeds with a token.
	regA2, err := c.RegisterNode(ctx, connect.NewRequest(&v1.RegisterNodeRequest{
		MachineKey: key32(0xA1), NodeKey: key32(0xA2), AuthKey: approvalKey.Value, Hostname: "node-a",
	}))
	if err != nil {
		t.Fatalf("re-register A: %v", err)
	}
	if regA2.Msg.Status != v1.RegistrationStatus_REGISTRATION_STATUS_REGISTERED || regA2.Msg.SessionToken == "" {
		t.Fatalf("A after approval: status=%v token=%q", regA2.Msg.Status, regA2.Msg.SessionToken)
	}

	// And B now sees A as a peer (approval woke the network).
	deadline := time.After(3 * time.Second)
	for {
		select {
		case m, ok := <-bMaps:
			if !ok {
				t.Fatal("B stream closed before A appeared")
			}
			if findPeer(m, key32(0xA2)) != nil {
				return // success
			}
		case <-deadline:
			t.Fatal("B did not see A after approval")
		}
	}
}
