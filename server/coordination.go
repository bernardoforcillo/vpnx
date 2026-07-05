package server

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"time"

	"connectrpc.com/connect"

	"github.com/bernardoforcillo/vpnx/core"
	v1 "github.com/bernardoforcillo/vpnx/gen/vpnx/v1"
)

// This file implements the four coordination RPCs. The pattern throughout:
// validate → call the seams (auth/store/ipam/policy) → translate errors at the
// boundary via toConnectError. No transport concern leaks into the seams, and no
// domain logic lives in the wire types.

// RegisterNode enrolls (or re-enrolls) a device and returns a session token.
//
// Re-registration matters for usability: when an agent restarts it re-registers
// with the SAME machine key. We must recognize it and UPDATE the existing node
// (rotating its WireGuard key, refreshing endpoints) rather than allocating new
// IPs or rejecting it as a duplicate.
func (s *Server) RegisterNode(
	ctx context.Context,
	req *connect.Request[v1.RegisterNodeRequest],
) (*connect.Response[v1.RegisterNodeResponse], error) {
	in := req.Msg

	// 1. Parse and validate the wire input.
	machineKey, err := core.NewMachineKey(in.MachineKey)
	if err != nil {
		return nil, toConnectError(err)
	}
	if machineKey.IsZero() {
		return nil, toConnectError(fmt.Errorf("%w: machine_key is required", core.ErrInvalidArgument))
	}
	nodeKey, err := core.NewNodeKey(in.NodeKey)
	if err != nil {
		return nil, toConnectError(err)
	}
	if nodeKey.IsZero() {
		return nil, toConnectError(fmt.Errorf("%w: node_key is required", core.ErrInvalidArgument))
	}
	discoKey, err := core.NewDiscoKey(in.DiscoKey) // empty allowed (reserved)
	if err != nil {
		return nil, toConnectError(err)
	}
	if err := core.ValidateTags(in.RequestedTags); err != nil {
		return nil, toConnectError(err)
	}
	endpoints, err := parseEndpoints(in.Endpoints)
	if err != nil {
		return nil, toConnectError(err)
	}
	advertisedRoutes, err := parsePrefixes(in.AdvertisedRoutes)
	if err != nil {
		return nil, toConnectError(err)
	}

	// 2. Authenticate the join and learn the placement decision.
	authRes, err := s.auth.Authenticate(ctx, core.RegisterRequest{
		MachineKey:    machineKey,
		NodeKey:       nodeKey,
		AuthKey:       in.AuthKey,
		RequestedTags: in.RequestedTags,
		Hostname:      in.Hostname,
		OS:            in.Os,
	})
	if err != nil {
		return nil, toConnectError(err)
	}

	// 3. The target network must exist.
	network, err := s.store.GetNetwork(ctx, authRes.NetworkID)
	if err != nil {
		return nil, toConnectError(err)
	}

	now := time.Now()

	// The authenticator may dictate the node's tags (e.g. a pre-auth key that
	// grants them); otherwise the node keeps whatever tags it requested.
	effectiveTags := in.RequestedTags
	if len(authRes.AllowedTags) > 0 {
		effectiveTags = authRes.AllowedTags
	}

	// Re-registration path: a node with this identity already exists. This also
	// covers a pending node polling for approval — once it has been approved we
	// issue its token; otherwise it stays pending.
	existing, err := s.store.GetNodeByMachineKey(ctx, authRes.NetworkID, machineKey)
	switch {
	case err == nil:
		existing.NodeKey = nodeKey
		existing.DiscoKey = discoKey
		existing.Endpoints = endpoints
		existing.Tags = effectiveTags
		existing.AdvertisedRoutes = advertisedRoutes
		existing.ApprovedRoutes = s.effectiveApprovedRoutes(existing.ApprovedRoutes, advertisedRoutes)
		existing.DNSAliases = in.DnsAliases
		existing.Hostname = in.Hostname
		existing.OS = in.Os
		existing.LastSeen = now
		if err := s.store.UpdateNode(ctx, existing); err != nil {
			return nil, toConnectError(err)
		}
		if !existing.Approved {
			// Still pending: the node is polling and awaiting approval.
			return connect.NewResponse(needsApprovalResponse(network, authRes.AuthURL)), nil
		}
		token, err := s.auth.IssueToken(ctx, existing)
		if err != nil {
			return nil, toConnectError(err)
		}
		s.notifier.notifyNetwork(authRes.NetworkID) // peers may see a rotated key/endpoint
		return connect.NewResponse(registerResponse(existing, token, network)), nil

	case errors.Is(err, core.ErrNotFound):
		// fall through to fresh registration

	default:
		return nil, toConnectError(err)
	}

	// Fresh registration: allocate addresses and create the node. If the
	// credential requires approval, the node starts pending — recorded but with
	// no token and invisible to peers until it is approved.
	ips, err := s.ipam.Allocate(ctx, authRes.NetworkID)
	if err != nil {
		return nil, toConnectError(err)
	}
	node := &core.Node{
		ID:               core.NodeID(s.idgen()),
		NetworkID:        authRes.NetworkID,
		UserID:           authRes.UserID,
		MachineKey:       machineKey,
		NodeKey:          nodeKey,
		DiscoKey:         discoKey,
		IPs:              ips,
		Endpoints:        endpoints,
		Tags:             effectiveTags,
		AdvertisedRoutes: advertisedRoutes,
		ApprovedRoutes:   s.effectiveApprovedRoutes(nil, advertisedRoutes),
		DNSAliases:       in.DnsAliases,
		Hostname:         in.Hostname,
		OS:               in.Os,
		Approved:         !authRes.RequiresApproval,
		CreatedAt:        now,
		LastSeen:         now,
	}
	if err := s.store.CreateNode(ctx, node); err != nil {
		// Roll back the allocation so a failed create does not leak addresses.
		_ = s.ipam.Release(ctx, authRes.NetworkID, ips)
		return nil, toConnectError(err)
	}
	if !node.Approved {
		return connect.NewResponse(needsApprovalResponse(network, authRes.AuthURL)), nil
	}
	token, err := s.auth.IssueToken(ctx, node)
	if err != nil {
		return nil, toConnectError(err)
	}
	s.notifier.notifyNetwork(authRes.NetworkID) // existing peers should learn about the newcomer
	return connect.NewResponse(registerResponse(node, token, network)), nil
}

// needsApprovalResponse builds a NEEDS_APPROVAL reply (no token). auth_url is
// non-empty only for interactive-login flows (e.g. OIDC).
func needsApprovalResponse(network *core.Network, authURL string) *v1.RegisterNodeResponse {
	return &v1.RegisterNodeResponse{
		Status:  v1.RegistrationStatus_REGISTRATION_STATUS_NEEDS_APPROVAL,
		Network: networkInfoProto(network),
		AuthUrl: authURL,
	}
}

// approvedNodes filters out pending (unapproved) nodes, which must never appear
// in another node's network map.
func approvedNodes(nodes []*core.Node) []*core.Node {
	out := make([]*core.Node, 0, len(nodes))
	for _, n := range nodes {
		if n.Approved {
			out = append(out, n)
		}
	}
	return out
}

// effectiveApprovedRoutes computes a node's approved routes on registration:
// with auto-approve, every advertised route is approved; otherwise prior
// approvals are kept only for routes still advertised.
func (s *Server) effectiveApprovedRoutes(existingApproved, advertised []netip.Prefix) []netip.Prefix {
	if s.autoApproveRoutes {
		return append([]netip.Prefix(nil), advertised...)
	}
	return intersectPrefixes(existingApproved, advertised)
}

// intersectPrefixes returns the prefixes in a that also appear in b, preserving
// a's order. Used to drop route approvals that are no longer advertised.
func intersectPrefixes(a, b []netip.Prefix) []netip.Prefix {
	inB := make(map[netip.Prefix]bool, len(b))
	for _, p := range b {
		inB[p] = true
	}
	out := make([]netip.Prefix, 0, len(a))
	for _, p := range a {
		if inB[p] {
			out = append(out, p)
		}
	}
	return out
}

// registerResponse assembles a successful RegisterNode reply.
func registerResponse(n *core.Node, token core.Token, network *core.Network) *v1.RegisterNodeResponse {
	return &v1.RegisterNodeResponse{
		Status:       v1.RegistrationStatus_REGISTRATION_STATUS_REGISTERED,
		NodeId:       string(n.ID),
		SessionToken: string(token),
		AssignedIps:  addrsToStrings(n.IPs),
		Network:      networkInfoProto(network),
	}
}

// StreamNetworkMap sends the caller its network map immediately, then re-sends it
// whenever the network changes, until the client disconnects (ctx cancelled).
func (s *Server) StreamNetworkMap(
	ctx context.Context,
	req *connect.Request[v1.StreamNetworkMapRequest],
	stream *connect.ServerStream[v1.NetworkMapResponse],
) error {
	id, ok := identityFromContext(ctx)
	if !ok {
		return connect.NewError(connect.CodeUnauthenticated, errors.New("missing identity"))
	}

	// Endpoints supplied on stream-open are applied before the first map so it
	// already reflects them.
	if eps := req.Msg.Endpoints; len(eps) > 0 {
		if err := s.applyEndpoints(ctx, id, eps); err != nil {
			return toConnectError(err)
		}
	}

	wake, unsubscribe := s.notifier.subscribe(id.NetworkID, id.NodeID)
	defer unsubscribe()

	// Initial push.
	if err := s.sendMap(ctx, id, stream); err != nil {
		return err
	}

	// Push again on every change until the client goes away.
	for {
		select {
		case <-ctx.Done():
			return nil
		case <-wake:
			if err := s.sendMap(ctx, id, stream); err != nil {
				return err
			}
		}
	}
}

// sendMap computes and sends one network map for the identified node.
func (s *Server) sendMap(ctx context.Context, id core.NodeIdentity, stream *connect.ServerStream[v1.NetworkMapResponse]) error {
	self, err := s.store.GetNode(ctx, id.NetworkID, id.NodeID)
	if err != nil {
		return toConnectError(err)
	}
	all, err := s.store.ListNodes(ctx, id.NetworkID)
	if err != nil {
		return toConnectError(err)
	}
	// Pending (unapproved) nodes must not be visible to anyone.
	all = approvedNodes(all)
	peers, err := s.policy.ComputePeers(ctx, self, all)
	if err != nil {
		return toConnectError(err)
	}
	network, err := s.store.GetNetwork(ctx, id.NetworkID)
	if err != nil {
		return toConnectError(err)
	}
	return stream.Send(&v1.NetworkMapResponse{
		Self:          selfToProto(self),
		Peers:         peersToProto(peers),
		NetworkConfig: networkConfigToProto(network),
		Version:       s.version.Add(1),
	})
}

// UpdateEndpoints records the caller's reachable endpoints and notifies peers.
func (s *Server) UpdateEndpoints(
	ctx context.Context,
	req *connect.Request[v1.UpdateEndpointsRequest],
) (*connect.Response[v1.UpdateEndpointsResponse], error) {
	id, ok := identityFromContext(ctx)
	if !ok {
		return nil, connect.NewError(connect.CodeUnauthenticated, errors.New("missing identity"))
	}
	if err := s.applyEndpoints(ctx, id, req.Msg.Endpoints); err != nil {
		return nil, toConnectError(err)
	}
	return connect.NewResponse(&v1.UpdateEndpointsResponse{}), nil
}

// applyEndpoints parses, persists and broadcasts a node's new endpoints.
func (s *Server) applyEndpoints(ctx context.Context, id core.NodeIdentity, raw []string) error {
	endpoints, err := parseEndpoints(raw)
	if err != nil {
		return err
	}
	node, err := s.store.GetNode(ctx, id.NetworkID, id.NodeID)
	if err != nil {
		return err
	}
	node.Endpoints = endpoints
	node.LastSeen = time.Now()
	if err := s.store.UpdateNode(ctx, node); err != nil {
		return err
	}
	s.notifier.notifyNetwork(id.NetworkID)
	return nil
}

// Logout revokes the caller's token, releases its IPs and removes the node.
func (s *Server) Logout(
	ctx context.Context,
	_ *connect.Request[v1.LogoutRequest],
) (*connect.Response[v1.LogoutResponse], error) {
	id, ok := identityFromContext(ctx)
	if !ok {
		return nil, connect.NewError(connect.CodeUnauthenticated, errors.New("missing identity"))
	}
	if tok, ok := tokenFromContext(ctx); ok {
		_ = s.auth.RevokeToken(ctx, tok)
	}
	// Best-effort teardown: release addresses and delete the node so peers drop it.
	if node, err := s.store.GetNode(ctx, id.NetworkID, id.NodeID); err == nil {
		_ = s.ipam.Release(ctx, id.NetworkID, node.IPs)
		_ = s.store.DeleteNode(ctx, id.NetworkID, id.NodeID)
		s.notifier.notifyNetwork(id.NetworkID)
	}
	return connect.NewResponse(&v1.LogoutResponse{}), nil
}
