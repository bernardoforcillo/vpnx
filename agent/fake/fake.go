// Package fake provides an in-memory agent.DataPlane for tests. It performs no
// real networking: it simply records what the agent asked it to do (device
// brought up, addresses assigned, peers set) and exposes that state for
// assertions. This lets the agent's orchestration be tested end-to-end against a
// real control server without any WireGuard device or privileges.
package fake

import (
	"context"
	"net/netip"
	"sync"

	"github.com/bernardoforcillo/vpnx/agent"
)

// DataPlane is a fake, inspectable agent.DataPlane.
type DataPlane struct {
	mu         sync.Mutex
	up         bool
	privateKey [32]byte
	port       uint16
	addresses  []netip.Prefix
	peers      []agent.PeerConfig
	routes     []netip.Prefix
}

// New returns a ready fake data plane.
func New() *DataPlane { return &DataPlane{} }

var _ agent.DataPlane = (*DataPlane)(nil)

// Up records the private key and returns the requested port (defaulting to a
// fixed placeholder when 0 is requested, since nothing real is bound).
func (d *DataPlane) Up(_ context.Context, privateKey [32]byte, listenPort uint16) (uint16, error) {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.up = true
	d.privateKey = privateKey
	if listenPort == 0 {
		listenPort = 51820
	}
	d.port = listenPort
	return d.port, nil
}

func (d *DataPlane) SetAddresses(_ context.Context, addrs []netip.Prefix) error {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.addresses = append([]netip.Prefix(nil), addrs...)
	return nil
}

func (d *DataPlane) SetPeers(_ context.Context, peers []agent.PeerConfig) error {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.peers = append([]agent.PeerConfig(nil), peers...)
	return nil
}

func (d *DataPlane) EnableSubnetRouting(_ context.Context, routes []netip.Prefix) error {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.routes = append([]netip.Prefix(nil), routes...)
	return nil
}

func (d *DataPlane) Close() error {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.up = false
	return nil
}

// ── inspection helpers for tests ─────────────────────────────────────────────

// Peers returns a snapshot of the currently configured peers.
func (d *DataPlane) Peers() []agent.PeerConfig {
	d.mu.Lock()
	defer d.mu.Unlock()
	return append([]agent.PeerConfig(nil), d.peers...)
}

// Addresses returns a snapshot of the assigned interface addresses.
func (d *DataPlane) Addresses() []netip.Prefix {
	d.mu.Lock()
	defer d.mu.Unlock()
	return append([]netip.Prefix(nil), d.addresses...)
}

// Routes returns a snapshot of the subnet routes this node was told to enable.
func (d *DataPlane) Routes() []netip.Prefix {
	d.mu.Lock()
	defer d.mu.Unlock()
	return append([]netip.Prefix(nil), d.routes...)
}

// DNSManager is a no-op agent.DNSManager that records the last Apply, for tests.
type DNSManager struct {
	mu         sync.Mutex
	listenAddr netip.AddrPort
	search     []string
	applied    bool
}

// NewDNSManager returns a fake DNS manager.
func NewDNSManager() *DNSManager { return &DNSManager{} }

var _ agent.DNSManager = (*DNSManager)(nil)

func (d *DNSManager) Apply(_ context.Context, listenAddr netip.AddrPort, search []string) error {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.listenAddr = listenAddr
	d.search = append([]string(nil), search...)
	d.applied = true
	return nil
}

func (d *DNSManager) Close() error { return nil }

// Applied reports whether the OS config was applied at least once.
func (d *DNSManager) Applied() bool {
	d.mu.Lock()
	defer d.mu.Unlock()
	return d.applied
}
