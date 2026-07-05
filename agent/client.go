package agent

import (
	"context"
	"net/http"
	"net/netip"

	"connectrpc.com/connect"

	v1 "github.com/bernardoforcillo/vpnx/gen/vpnx/v1"
	"github.com/bernardoforcillo/vpnx/gen/vpnx/v1/vpnxv1connect"
)

// Client is a thin wrapper over the generated ConnectRPC client that (a) speaks
// in the agent's typed values instead of raw proto, and (b) automatically
// attaches the bearer session token to authenticated calls once RegisterNode has
// returned one.
type Client struct {
	rpc   vpnxv1connect.CoordinationServiceClient
	token string
}

// NewClient builds a coordination client for the given base URL.
func NewClient(httpClient connect.HTTPClient, baseURL string) *Client {
	return &Client{rpc: vpnxv1connect.NewCoordinationServiceClient(httpClient, baseURL)}
}

// RegisterParams carries a registration request in typed form.
type RegisterParams struct {
	MachineKey       [32]byte
	NodeKey          [32]byte
	AuthKey          string
	Tags             []string
	Hostname         string
	OS               string
	Endpoints        []netip.AddrPort
	AdvertisedRoutes []netip.Prefix
}

// RegisterResult is the useful part of a registration reply.
type RegisterResult struct {
	NodeID      string
	AssignedIPs []netip.Addr
	NetworkID   string
	// NeedsApproval is true when the node was recorded but is not yet active; no
	// token was issued and the node must poll (re-register) until approved.
	NeedsApproval bool
	// AuthURL, when set, is a login page the user must open to approve the device.
	AuthURL string
}

// Register enrolls the node and stores the returned session token for use by
// subsequent authenticated calls.
func (c *Client) Register(ctx context.Context, p RegisterParams) (RegisterResult, error) {
	resp, err := c.rpc.RegisterNode(ctx, connect.NewRequest(&v1.RegisterNodeRequest{
		MachineKey:       p.MachineKey[:],
		NodeKey:          p.NodeKey[:],
		AuthKey:          p.AuthKey,
		RequestedTags:    p.Tags,
		Hostname:         p.Hostname,
		Os:               p.OS,
		Endpoints:        addrPortsToStrings(p.Endpoints),
		AdvertisedRoutes: prefixesToStrings(p.AdvertisedRoutes),
	}))
	if err != nil {
		return RegisterResult{}, err
	}
	c.token = resp.Msg.SessionToken

	ips, err := parseAddrs(resp.Msg.AssignedIps)
	if err != nil {
		return RegisterResult{}, err
	}
	return RegisterResult{
		NodeID:        resp.Msg.NodeId,
		AssignedIPs:   ips,
		NetworkID:     resp.Msg.GetNetwork().GetNetworkId(),
		NeedsApproval: resp.Msg.Status == v1.RegistrationStatus_REGISTRATION_STATUS_NEEDS_APPROVAL,
		AuthURL:       resp.Msg.AuthUrl,
	}, nil
}

// StreamNetworkMap opens the authenticated map stream.
func (c *Client) StreamNetworkMap(ctx context.Context, endpoints []netip.AddrPort) (*connect.ServerStreamForClient[v1.NetworkMapResponse], error) {
	req := connect.NewRequest(&v1.StreamNetworkMapRequest{Endpoints: addrPortsToStrings(endpoints)})
	c.authorize(req.Header())
	return c.rpc.StreamNetworkMap(ctx, req)
}

// UpdateEndpoints reports the node's current reachable endpoints.
func (c *Client) UpdateEndpoints(ctx context.Context, endpoints []netip.AddrPort) error {
	req := connect.NewRequest(&v1.UpdateEndpointsRequest{Endpoints: addrPortsToStrings(endpoints)})
	c.authorize(req.Header())
	_, err := c.rpc.UpdateEndpoints(ctx, req)
	return err
}

// Logout invalidates the session and releases the node's addresses.
func (c *Client) Logout(ctx context.Context) error {
	req := connect.NewRequest(&v1.LogoutRequest{})
	c.authorize(req.Header())
	_, err := c.rpc.Logout(ctx, req)
	return err
}

// authorize attaches the bearer token if we have one.
func (c *Client) authorize(h http.Header) {
	if c.token != "" {
		h.Set("Authorization", "Bearer "+c.token)
	}
}
