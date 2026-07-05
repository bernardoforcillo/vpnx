package server

import (
	"context"

	"github.com/bernardoforcillo/vpnx/core"
)

// This file adds a couple of operator-facing methods to the server, alongside
// the approval seams in approve.go. They are plain Go methods the admin API (or
// a CLI) drives.

// ── networks ─────────────────────────────────────────────────────────────────

// CreateNetwork provisions a new tenant network.
func (s *Server) CreateNetwork(ctx context.Context, n *core.Network) error {
	return s.store.CreateNetwork(ctx, n)
}

// GetNetwork returns a single network.
func (s *Server) GetNetwork(ctx context.Context, id core.NetworkID) (*core.Network, error) {
	return s.store.GetNetwork(ctx, id)
}

// ListNetworks returns all networks.
func (s *Server) ListNetworks(ctx context.Context) ([]*core.Network, error) {
	return s.store.ListNetworks(ctx)
}

// UpdateNetwork replaces a network's settings and wakes its nodes so they pick
// up the new config (e.g. DNS/STUN changes).
func (s *Server) UpdateNetwork(ctx context.Context, n *core.Network) error {
	if err := s.store.UpdateNetwork(ctx, n); err != nil {
		return err
	}
	s.notifier.notifyNetwork(n.ID)
	return nil
}

// DeleteNetwork removes a network and everything in it.
func (s *Server) DeleteNetwork(ctx context.Context, id core.NetworkID) error {
	return s.store.DeleteNetwork(ctx, id)
}

// ── nodes ────────────────────────────────────────────────────────────────────

// ListNodes returns every node in a network, for operator/admin views.
func (s *Server) ListNodes(ctx context.Context, networkID core.NetworkID) ([]*core.Node, error) {
	return s.store.ListNodes(ctx, networkID)
}

// DeleteNode removes a node from the mesh: it releases the node's addresses,
// deletes it, and wakes peers so they drop it.
func (s *Server) DeleteNode(ctx context.Context, networkID core.NetworkID, nodeID core.NodeID) error {
	node, err := s.store.GetNode(ctx, networkID, nodeID)
	if err != nil {
		return err
	}
	_ = s.ipam.Release(ctx, networkID, node.IPs)
	if err := s.store.DeleteNode(ctx, networkID, nodeID); err != nil {
		return err
	}
	s.notifier.notifyNetwork(networkID)
	return nil
}
