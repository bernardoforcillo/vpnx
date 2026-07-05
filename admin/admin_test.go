package admin_test

import (
	"bytes"
	"context"
	"net/http"
	"net/http/httptest"
	"slices"
	"testing"

	"connectrpc.com/connect"

	"github.com/bernardoforcillo/vpnx/admin"
	"github.com/bernardoforcillo/vpnx/auth/preauth"
	v1 "github.com/bernardoforcillo/vpnx/gen/vpnx/v1"
	"github.com/bernardoforcillo/vpnx/gen/vpnx/v1/vpnxv1connect"
	"github.com/bernardoforcillo/vpnx/server"
	storememory "github.com/bernardoforcillo/vpnx/store/memory"
)

const adminToken = "s3cret-admin"

func key32(seed byte) []byte { return bytes.Repeat([]byte{seed}, 32) }

// admReq wraps an admin request with the admin bearer token.
func admReq[T any](m *T) *connect.Request[T] {
	r := connect.NewRequest(m)
	r.Header().Set("Authorization", "Bearer "+adminToken)
	return r
}

// setup mounts the coordination + admin handlers on one server (as vpnxd
// does) and returns clients for both. The preauth authenticator is the shared
// key manager the admin API drives.
func setup(t *testing.T) (vpnxv1connect.CoordinationServiceClient, vpnxv1connect.AdminServiceClient) {
	t.Helper()
	store := storememory.New()
	auth := preauth.New()
	srv, err := server.New(server.WithDatastore(store), server.WithAuthenticator(auth))
	if err != nil {
		t.Fatalf("server.New: %v", err)
	}
	cpath, chandler := srv.Handler()
	apath, ahandler := admin.New(srv, auth, adminToken)
	mux := http.NewServeMux()
	mux.Handle(cpath, chandler)
	mux.Handle(apath, ahandler)
	ts := httptest.NewServer(mux)
	t.Cleanup(ts.Close)
	return vpnxv1connect.NewCoordinationServiceClient(ts.Client(), ts.URL),
		vpnxv1connect.NewAdminServiceClient(ts.Client(), ts.URL)
}

func hasNetwork(nets []*v1.AdminNetwork, id string) bool {
	return slices.ContainsFunc(nets, func(n *v1.AdminNetwork) bool { return n.Id == id })
}

func findNode(nodes []*v1.AdminNode, id string) *v1.AdminNode {
	for _, n := range nodes {
		if n.NodeId == id {
			return n
		}
	}
	return nil
}

func TestAdminRequiresToken(t *testing.T) {
	_, adm := setup(t)
	// No token attached.
	_, err := adm.ListNetworks(context.Background(), connect.NewRequest(&v1.ListNetworksRequest{}))
	if got := connect.CodeOf(err); got != connect.CodeUnauthenticated {
		t.Fatalf("unauthenticated admin call = %v, want Unauthenticated", got)
	}
	// Wrong token.
	bad := connect.NewRequest(&v1.ListNetworksRequest{})
	bad.Header().Set("Authorization", "Bearer wrong")
	if _, err := adm.ListNetworks(context.Background(), bad); connect.CodeOf(err) != connect.CodeUnauthenticated {
		t.Fatalf("wrong-token admin call = %v, want Unauthenticated", connect.CodeOf(err))
	}
}

func TestAdminNetworkKeyAndNodeLifecycle(t *testing.T) {
	ctx := context.Background()
	coord, adm := setup(t)

	// Create a network via the admin API.
	if _, err := adm.CreateNetwork(ctx, admReq(&v1.CreateNetworkRequest{
		Network: &v1.AdminNetwork{Id: "netx", Name: "NetX", DnsNameBase: "netx.internal", MagicDns: true},
	})); err != nil {
		t.Fatalf("CreateNetwork: %v", err)
	}
	nets, err := adm.ListNetworks(ctx, admReq(&v1.ListNetworksRequest{}))
	if err != nil || !hasNetwork(nets.Msg.Networks, "netx") {
		t.Fatalf("network netx not listed: %v %+v", err, nets.Msg.GetNetworks())
	}

	// Mint a reusable pre-auth key that grants a tag.
	kresp, err := adm.CreatePreAuthKey(ctx, admReq(&v1.CreatePreAuthKeyRequest{
		NetworkId: "netx", UserId: "u1", Reusable: true, Tags: []string{"tag:server"},
	}))
	if err != nil {
		t.Fatalf("CreatePreAuthKey: %v", err)
	}
	keyVal := kresp.Msg.GetKey().GetValue()
	if keyVal == "" {
		t.Fatal("CreatePreAuthKey returned an empty key value")
	}

	// Register a node with the key, advertising a subnet route.
	reg, err := coord.RegisterNode(ctx, connect.NewRequest(&v1.RegisterNodeRequest{
		MachineKey: key32(0x11), NodeKey: key32(0x12), AuthKey: keyVal, Hostname: "n1",
		AdvertisedRoutes: []string{"10.99.0.0/24"},
	}))
	if err != nil {
		t.Fatalf("RegisterNode: %v", err)
	}
	if reg.Msg.Status != v1.RegistrationStatus_REGISTRATION_STATUS_REGISTERED {
		t.Fatalf("register status = %v", reg.Msg.Status)
	}
	nodeID := reg.Msg.NodeId

	// The admin API lists it (approved, with the key-granted tag).
	ln, err := adm.ListNodes(ctx, admReq(&v1.ListNodesRequest{NetworkId: "netx"}))
	if err != nil {
		t.Fatalf("ListNodes: %v", err)
	}
	n1 := findNode(ln.Msg.Nodes, nodeID)
	if n1 == nil || !n1.Approved || !slices.Contains(n1.Tags, "tag:server") {
		t.Fatalf("node not listed/approved/tagged: %+v", ln.Msg.GetNodes())
	}

	// Approve the advertised route via the admin API.
	if _, err := adm.ApproveRoutes(ctx, admReq(&v1.ApproveRoutesRequest{
		NetworkId: "netx", NodeId: nodeID, Routes: []string{"10.99.0.0/24"},
	})); err != nil {
		t.Fatalf("ApproveRoutes: %v", err)
	}
	ln2, _ := adm.ListNodes(ctx, admReq(&v1.ListNodesRequest{NetworkId: "netx"}))
	if n := findNode(ln2.Msg.Nodes, nodeID); n == nil || !slices.Contains(n.ApprovedRoutes, "10.99.0.0/24") {
		t.Fatalf("route not approved: %+v", ln2.Msg.GetNodes())
	}

	// Revoke the key → a fresh registration is rejected.
	if _, err := adm.RevokePreAuthKey(ctx, admReq(&v1.RevokePreAuthKeyRequest{Value: keyVal})); err != nil {
		t.Fatalf("RevokePreAuthKey: %v", err)
	}
	_, err = coord.RegisterNode(ctx, connect.NewRequest(&v1.RegisterNodeRequest{
		MachineKey: key32(0x21), NodeKey: key32(0x22), AuthKey: keyVal, Hostname: "n2",
	}))
	if got := connect.CodeOf(err); got != connect.CodeUnauthenticated {
		t.Fatalf("register after revoke = %v, want Unauthenticated", got)
	}

	// Delete the network.
	if _, err := adm.DeleteNetwork(ctx, admReq(&v1.DeleteNetworkRequest{NetworkId: "netx"})); err != nil {
		t.Fatalf("DeleteNetwork: %v", err)
	}
	nets2, _ := adm.ListNetworks(ctx, admReq(&v1.ListNetworksRequest{}))
	if hasNetwork(nets2.Msg.Networks, "netx") {
		t.Fatal("network still present after delete")
	}
}

func TestAdminApprovalFlow(t *testing.T) {
	ctx := context.Background()
	coord, adm := setup(t)

	if _, err := adm.CreateNetwork(ctx, admReq(&v1.CreateNetworkRequest{
		Network: &v1.AdminNetwork{Id: "netx", Name: "NetX"},
	})); err != nil {
		t.Fatalf("CreateNetwork: %v", err)
	}
	kresp, err := adm.CreatePreAuthKey(ctx, admReq(&v1.CreatePreAuthKeyRequest{
		NetworkId: "netx", UserId: "u1", RequiresApproval: true,
	}))
	if err != nil {
		t.Fatalf("CreatePreAuthKey: %v", err)
	}
	keyVal := kresp.Msg.GetKey().GetValue()

	// Register → pending.
	reg, err := coord.RegisterNode(ctx, connect.NewRequest(&v1.RegisterNodeRequest{
		MachineKey: key32(0x31), NodeKey: key32(0x32), AuthKey: keyVal, Hostname: "pending-node",
	}))
	if err != nil {
		t.Fatalf("RegisterNode: %v", err)
	}
	if reg.Msg.Status != v1.RegistrationStatus_REGISTRATION_STATUS_NEEDS_APPROVAL {
		t.Fatalf("status = %v, want NEEDS_APPROVAL", reg.Msg.Status)
	}

	// The admin sees exactly one pending node and approves it.
	pend, err := adm.ListNodes(ctx, admReq(&v1.ListNodesRequest{NetworkId: "netx", PendingOnly: true}))
	if err != nil || len(pend.Msg.Nodes) != 1 {
		t.Fatalf("pending list = %v (err %v)", pend.Msg.GetNodes(), err)
	}
	if _, err := adm.ApproveNode(ctx, admReq(&v1.ApproveNodeRequest{
		NetworkId: "netx", NodeId: pend.Msg.Nodes[0].NodeId,
	})); err != nil {
		t.Fatalf("ApproveNode: %v", err)
	}

	// The node's next poll succeeds with a token.
	reg2, err := coord.RegisterNode(ctx, connect.NewRequest(&v1.RegisterNodeRequest{
		MachineKey: key32(0x31), NodeKey: key32(0x32), AuthKey: keyVal, Hostname: "pending-node",
	}))
	if err != nil {
		t.Fatalf("re-register: %v", err)
	}
	if reg2.Msg.Status != v1.RegistrationStatus_REGISTRATION_STATUS_REGISTERED || reg2.Msg.SessionToken == "" {
		t.Fatalf("after approval: status=%v token=%q", reg2.Msg.Status, reg2.Msg.SessionToken)
	}
}
