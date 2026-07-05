package server

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"time"

	"github.com/bernardoforcillo/vpnx/core"
)

// This file exposes the operator-facing side of the device-approval flow. These
// methods are the seam a future admin API (or CLI) drives; they are plain Go
// methods for now so they can be called directly and are easy to test.

// PendingNodes returns the nodes in a network that are registered but not yet
// approved (awaiting an operator decision or an interactive login).
func (s *Server) PendingNodes(ctx context.Context, networkID core.NetworkID) ([]*core.Node, error) {
	nodes, err := s.store.ListNodes(ctx, networkID)
	if err != nil {
		return nil, err
	}
	pending := make([]*core.Node, 0)
	for _, n := range nodes {
		if !n.Approved {
			pending = append(pending, n)
		}
	}
	return pending, nil
}

// Approve marks a pending node as approved and wakes the network so peers learn
// about it. Approving an already-approved node is a no-op. The node picks up its
// session token on its next (polling) re-registration.
func (s *Server) Approve(ctx context.Context, networkID core.NetworkID, nodeID core.NodeID) error {
	node, err := s.store.GetNode(ctx, networkID, nodeID)
	if err != nil {
		return err
	}
	if node.Approved {
		return nil
	}
	node.Approved = true
	if err := s.store.UpdateNode(ctx, node); err != nil {
		return err
	}
	s.notifier.notifyNetwork(networkID)
	return nil
}

// CompleteLogin finalizes an interactive (OIDC) login: it upserts the user
// derived from the IdP identity, then approves the pending node with the given
// machine key and assigns it to that user. It is the hook an OIDC authenticator
// calls from its callback (oidc.Authenticator.SetCompleteFunc).
func (s *Server) CompleteLogin(ctx context.Context, networkID core.NetworkID, machineKey core.MachineKey, subject, display string) error {
	userID := core.UserID(subject)
	if _, err := s.store.GetUser(ctx, networkID, userID); err != nil {
		if !errors.Is(err, core.ErrNotFound) {
			return err
		}
		if err := s.store.CreateUser(ctx, &core.User{
			ID:        userID,
			NetworkID: networkID,
			Subject:   subject,
			Display:   display,
			CreatedAt: time.Now(),
		}); err != nil {
			return err
		}
	}

	node, err := s.store.GetNodeByMachineKey(ctx, networkID, machineKey)
	if err != nil {
		return err
	}
	node.Approved = true
	node.UserID = userID
	if err := s.store.UpdateNode(ctx, node); err != nil {
		return err
	}
	s.notifier.notifyNetwork(networkID)
	return nil
}

// ApproveRoutes sets the subset of a node's advertised subnet routes that are
// approved for distribution to peers. Every route must actually be advertised by
// the node (masked/normalized for comparison), preventing approval of arbitrary
// ranges. Passing an empty set revokes all route approvals.
func (s *Server) ApproveRoutes(ctx context.Context, networkID core.NetworkID, nodeID core.NodeID, routes []netip.Prefix) error {
	node, err := s.store.GetNode(ctx, networkID, nodeID)
	if err != nil {
		return err
	}
	advertised := make(map[netip.Prefix]bool, len(node.AdvertisedRoutes))
	for _, p := range node.AdvertisedRoutes {
		advertised[p.Masked()] = true
	}
	approved := make([]netip.Prefix, 0, len(routes))
	for _, r := range routes {
		r = r.Masked()
		if !advertised[r] {
			return fmt.Errorf("%w: route %s is not advertised by the node", core.ErrInvalidArgument, r)
		}
		approved = append(approved, r)
	}
	node.ApprovedRoutes = approved
	if err := s.store.UpdateNode(ctx, node); err != nil {
		return err
	}
	s.notifier.notifyNetwork(networkID)
	return nil
}
