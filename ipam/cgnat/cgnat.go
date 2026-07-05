// Package cgnat provides the default core.IPAllocator: it hands out addresses
// from a CGNAT (RFC 6598) IPv4 prefix, defaulting to 100.64.0.0/10.
//
// Why 100.64.0.0/10? It is the "shared address space" reserved for carrier-grade
// NAT, so it is extremely unlikely to overlap with the private LANs a device is
// already attached to (10/8, 172.16/12, 192.168/16). Tailscale uses it for the
// same reason.
//
// Allocation strategy (per network, independent address spaces):
//   - A monotonically advancing cursor yields fresh addresses.
//   - Released addresses go on a free-list and are reused before the cursor
//     advances again, so churn does not leak the pool.
//   - The network address (…/10's first address) is skipped.
//
// This is deliberately simple and in-memory. A production allocator (persistent,
// or delegating to external IPAM) is a separate implementation of the same
// interface.
package cgnat

import (
	"context"
	"net/netip"
	"sync"

	"github.com/bernardoforcillo/vpnx/core"
)

// defaultPrefix is the CGNAT shared-address block.
var defaultPrefix = netip.MustParsePrefix("100.64.0.0/10")

// netState tracks allocation within a single network.
type netState struct {
	allocated map[netip.Addr]bool
	freed     []netip.Addr
	next      netip.Addr // next never-yet-used candidate
	started   bool       // whether next has been initialized
}

// Allocator is an in-memory CGNAT IP allocator. Construct it with New.
type Allocator struct {
	mu     sync.Mutex
	prefix netip.Prefix
	states map[core.NetworkID]*netState
}

// Option configures an Allocator.
type Option func(*Allocator)

// WithPrefix overrides the address pool (e.g. a smaller range for tests, or a
// custom CGNAT block). The prefix must be an IPv4 prefix.
func WithPrefix(p netip.Prefix) Option {
	return func(a *Allocator) { a.prefix = p }
}

// New builds an Allocator over the default 100.64.0.0/10 pool unless overridden.
func New(opts ...Option) *Allocator {
	a := &Allocator{
		prefix: defaultPrefix,
		states: make(map[core.NetworkID]*netState),
	}
	for _, opt := range opts {
		opt(a)
	}
	return a
}

var _ core.IPAllocator = (*Allocator)(nil)

// stateFor lazily creates the per-network allocation state. Caller holds a.mu.
func (a *Allocator) stateFor(networkID core.NetworkID) *netState {
	st := a.states[networkID]
	if st == nil {
		st = &netState{allocated: make(map[netip.Addr]bool)}
		a.states[networkID] = st
	}
	if !st.started {
		// Skip the network address itself (…::0 of the prefix).
		st.next = a.prefix.Addr().Next()
		st.started = true
	}
	return st
}

// Allocate reserves one IPv4 address for a node in the given network.
func (a *Allocator) Allocate(_ context.Context, networkID core.NetworkID) ([]netip.Addr, error) {
	a.mu.Lock()
	defer a.mu.Unlock()
	st := a.stateFor(networkID)

	// Prefer reusing a released address before consuming a fresh one.
	if n := len(st.freed); n > 0 {
		addr := st.freed[n-1]
		st.freed = st.freed[:n-1]
		st.allocated[addr] = true
		return []netip.Addr{addr}, nil
	}

	// Advance the cursor to the next in-range, unallocated address.
	for a.prefix.Contains(st.next) {
		candidate := st.next
		st.next = st.next.Next()
		if !st.allocated[candidate] {
			st.allocated[candidate] = true
			return []netip.Addr{candidate}, nil
		}
	}
	return nil, core.ErrPoolExhausted
}

// Release returns addresses to the pool for reuse. Unknown addresses are ignored.
func (a *Allocator) Release(_ context.Context, networkID core.NetworkID, addrs []netip.Addr) error {
	a.mu.Lock()
	defer a.mu.Unlock()
	st := a.states[networkID]
	if st == nil {
		return nil
	}
	for _, addr := range addrs {
		if st.allocated[addr] {
			delete(st.allocated, addr)
			st.freed = append(st.freed, addr)
		}
	}
	return nil
}
