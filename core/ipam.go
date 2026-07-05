package core

import (
	"context"
	"net/netip"
)

// IPAllocator is the address-management seam. It hands out mesh addresses to
// nodes and reclaims them on logout/delete. Keeping this behind an interface
// lets a vertical product choose its own addressing scheme (a different CGNAT
// range, per-user subnets, externally-managed IPAM, IPv6-only, …) without
// changing the server.
//
// The default implementation (ipam/cgnat) allocates from 100.64.0.0/10 — the
// same shared-address (RFC 6598) space Tailscale uses, chosen because it will
// not collide with normal private LANs (10/8, 172.16/12, 192.168/16).
//
// Concurrency: implementations MUST be safe for concurrent use.
type IPAllocator interface {
	// Allocate reserves and returns one or more addresses for a new node in the
	// given network (typically a single IPv4, optionally plus an IPv6). Returns
	// ErrPoolExhausted when no address is free.
	Allocate(ctx context.Context, networkID NetworkID) ([]netip.Addr, error)

	// Release returns previously-allocated addresses to the pool. Releasing an
	// address that was never allocated is a no-op, not an error.
	Release(ctx context.Context, networkID NetworkID, addrs []netip.Addr) error
}
