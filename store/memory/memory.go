// Package memory provides an in-memory implementation of core.Datastore.
//
// It is the default, zero-configuration store: everything lives in maps guarded
// by a single RWMutex, and nothing is persisted. It is meant for local
// development, tests, and as the reference implementation the conformance suite
// (store/storetest) is written against. A durable SQL-backed store added later
// must pass exactly the same suite.
//
// Isolation guarantee: every value handed out by a read is a DEEP COPY, and
// every value taken in by a write is copied before being stored. Callers can
// therefore freely mutate what they pass in or get back without corrupting the
// store's internal state.
package memory

import (
	"context"
	"net/netip"
	"sync"

	"github.com/bernardoforcillo/vpnx/core"
)

// Store is an in-memory core.Datastore. The zero value is not usable; call New.
type Store struct {
	mu sync.RWMutex

	networks map[core.NetworkID]*core.Network
	// users and nodes are nested by network to make tenant isolation structural:
	// there is simply no way to read across networks.
	users map[core.NetworkID]map[core.UserID]*core.User
	nodes map[core.NetworkID]map[core.NodeID]*core.Node
}

// New returns an empty in-memory store ready for use.
func New() *Store {
	return &Store{
		networks: make(map[core.NetworkID]*core.Network),
		users:    make(map[core.NetworkID]map[core.UserID]*core.User),
		nodes:    make(map[core.NetworkID]map[core.NodeID]*core.Node),
	}
}

// Compile-time assertion that *Store satisfies the interface.
var _ core.Datastore = (*Store)(nil)

// ── clone helpers ────────────────────────────────────────────────────────────
//
// Node/User/Network are value-copied and their slices are freshly allocated so
// no reference to the caller's (or the store's) backing array escapes. Keys are
// fixed-size arrays and addresses are value types, so a plain struct copy plus
// slice copies is a complete deep copy.

func cloneNetwork(n *core.Network) *core.Network {
	if n == nil {
		return nil
	}
	c := *n
	c.STUNServers = append([]string(nil), n.STUNServers...)
	c.DNS.Nameservers = append([]netip.Addr(nil), n.DNS.Nameservers...)
	c.DNS.SearchDomains = append([]string(nil), n.DNS.SearchDomains...)
	if len(n.DNS.Routes) > 0 {
		routes := make([]core.DNSRoute, len(n.DNS.Routes))
		for i, r := range n.DNS.Routes {
			routes[i] = core.DNSRoute{Domain: r.Domain, Nameservers: append([]netip.Addr(nil), r.Nameservers...)}
		}
		c.DNS.Routes = routes
	}
	return &c
}

func cloneUser(u *core.User) *core.User {
	if u == nil {
		return nil
	}
	c := *u
	return &c
}

func cloneNode(n *core.Node) *core.Node {
	if n == nil {
		return nil
	}
	c := *n
	c.IPs = append([]netip.Addr(nil), n.IPs...)
	c.Endpoints = append([]netip.AddrPort(nil), n.Endpoints...)
	c.Tags = append([]string(nil), n.Tags...)
	c.AdvertisedRoutes = append([]netip.Prefix(nil), n.AdvertisedRoutes...)
	c.ApprovedRoutes = append([]netip.Prefix(nil), n.ApprovedRoutes...)
	c.DNSAliases = append([]string(nil), n.DNSAliases...)
	return &c
}

// ── Networks ─────────────────────────────────────────────────────────────────

func (s *Store) CreateNetwork(_ context.Context, n *core.Network) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, ok := s.networks[n.ID]; ok {
		return core.ErrAlreadyExists
	}
	s.networks[n.ID] = cloneNetwork(n)
	// Prepare the per-network sub-maps so later writes don't need nil checks.
	s.users[n.ID] = make(map[core.UserID]*core.User)
	s.nodes[n.ID] = make(map[core.NodeID]*core.Node)
	return nil
}

func (s *Store) GetNetwork(_ context.Context, id core.NetworkID) (*core.Network, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	n, ok := s.networks[id]
	if !ok {
		return nil, core.ErrNotFound
	}
	return cloneNetwork(n), nil
}

func (s *Store) UpdateNetwork(_ context.Context, n *core.Network) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, ok := s.networks[n.ID]; !ok {
		return core.ErrNotFound
	}
	s.networks[n.ID] = cloneNetwork(n)
	return nil
}

func (s *Store) ListNetworks(_ context.Context) ([]*core.Network, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	out := make([]*core.Network, 0, len(s.networks))
	for _, n := range s.networks {
		out = append(out, cloneNetwork(n))
	}
	return out, nil
}

func (s *Store) DeleteNetwork(_ context.Context, id core.NetworkID) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, ok := s.networks[id]; !ok {
		return core.ErrNotFound
	}
	// Removing a network also removes all its users and nodes.
	delete(s.networks, id)
	delete(s.users, id)
	delete(s.nodes, id)
	return nil
}

// ── Users ────────────────────────────────────────────────────────────────────

func (s *Store) CreateUser(_ context.Context, u *core.User) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, ok := s.networks[u.NetworkID]; !ok {
		return core.ErrNotFound // network must exist first
	}
	if _, ok := s.users[u.NetworkID][u.ID]; ok {
		return core.ErrAlreadyExists
	}
	s.users[u.NetworkID][u.ID] = cloneUser(u)
	return nil
}

func (s *Store) GetUser(_ context.Context, networkID core.NetworkID, id core.UserID) (*core.User, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	u, ok := s.users[networkID][id]
	if !ok {
		return nil, core.ErrNotFound
	}
	return cloneUser(u), nil
}

// ── Nodes ────────────────────────────────────────────────────────────────────

func (s *Store) CreateNode(_ context.Context, n *core.Node) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, ok := s.networks[n.NetworkID]; !ok {
		return core.ErrNotFound // network must exist first
	}
	if _, ok := s.nodes[n.NetworkID][n.ID]; ok {
		return core.ErrAlreadyExists
	}
	// A machine key uniquely identifies a device within a network; reject a
	// second node claiming the same identity.
	for _, existing := range s.nodes[n.NetworkID] {
		if existing.MachineKey == n.MachineKey {
			return core.ErrAlreadyExists
		}
	}
	s.nodes[n.NetworkID][n.ID] = cloneNode(n)
	return nil
}

func (s *Store) GetNode(_ context.Context, networkID core.NetworkID, id core.NodeID) (*core.Node, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	n, ok := s.nodes[networkID][id]
	if !ok {
		return nil, core.ErrNotFound
	}
	return cloneNode(n), nil
}

func (s *Store) GetNodeByMachineKey(_ context.Context, networkID core.NetworkID, key core.MachineKey) (*core.Node, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	for _, n := range s.nodes[networkID] {
		if n.MachineKey == key {
			return cloneNode(n), nil
		}
	}
	return nil, core.ErrNotFound
}

func (s *Store) UpdateNode(_ context.Context, n *core.Node) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, ok := s.nodes[n.NetworkID][n.ID]; !ok {
		return core.ErrNotFound
	}
	s.nodes[n.NetworkID][n.ID] = cloneNode(n)
	return nil
}

func (s *Store) ListNodes(_ context.Context, networkID core.NetworkID) ([]*core.Node, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	out := make([]*core.Node, 0, len(s.nodes[networkID]))
	for _, n := range s.nodes[networkID] {
		out = append(out, cloneNode(n))
	}
	return out, nil
}

func (s *Store) DeleteNode(_ context.Context, networkID core.NetworkID, id core.NodeID) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, ok := s.nodes[networkID][id]; !ok {
		return core.ErrNotFound
	}
	delete(s.nodes[networkID], id)
	return nil
}
