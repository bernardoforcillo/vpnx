// Package ipamtest holds a black-box conformance suite for core.IPAllocator.
//
// The factory takes the pool prefix so the suite can drive exhaustion with a
// deliberately tiny range. Any allocator that supports a configurable prefix can
// reuse this suite.
package ipamtest

import (
	"context"
	"errors"
	"net/netip"
	"testing"

	"github.com/bernardoforcillo/vpnx/core"
)

// RunConformance exercises the IPAllocator contract. newAllocator must return a
// fresh allocator bound to the given prefix.
func RunConformance(t *testing.T, newAllocator func(netip.Prefix) core.IPAllocator) {
	ctx := context.Background()

	t.Run("Allocations are in-range and distinct", func(t *testing.T) {
		a := newAllocator(netip.MustParsePrefix("100.64.0.0/24"))
		seen := map[netip.Addr]bool{}
		for i := range 10 {
			addrs, err := a.Allocate(ctx, "net1")
			if err != nil {
				t.Fatalf("Allocate #%d: %v", i, err)
			}
			if len(addrs) != 1 {
				t.Fatalf("Allocate returned %d addrs, want 1", len(addrs))
			}
			addr := addrs[0]
			if !netip.MustParsePrefix("100.64.0.0/24").Contains(addr) {
				t.Fatalf("allocated %v outside pool", addr)
			}
			if seen[addr] {
				t.Fatalf("allocated duplicate %v", addr)
			}
			seen[addr] = true
		}
	})

	t.Run("Released addresses are reused", func(t *testing.T) {
		a := newAllocator(netip.MustParsePrefix("100.64.0.0/24"))
		first, _ := a.Allocate(ctx, "net1")
		if err := a.Release(ctx, "net1", first); err != nil {
			t.Fatalf("Release: %v", err)
		}
		next, _ := a.Allocate(ctx, "net1")
		if next[0] != first[0] {
			t.Fatalf("after release, got %v, want reused %v", next[0], first[0])
		}
	})

	t.Run("Networks have independent address spaces", func(t *testing.T) {
		a := newAllocator(netip.MustParsePrefix("100.64.0.0/24"))
		n1, _ := a.Allocate(ctx, "net1")
		n2, _ := a.Allocate(ctx, "net2")
		// Both are the first host of the same pool: proof the pools are isolated
		// per network rather than shared.
		if n1[0] != n2[0] {
			t.Fatalf("expected identical first allocation across networks, got %v and %v", n1[0], n2[0])
		}
	})

	t.Run("Pool exhaustion returns ErrPoolExhausted", func(t *testing.T) {
		// /30 => addresses .0(skip network) .1 .2 .3 => 3 usable.
		a := newAllocator(netip.MustParsePrefix("100.64.0.0/30"))
		for i := range 3 {
			if _, err := a.Allocate(ctx, "net1"); err != nil {
				t.Fatalf("Allocate #%d unexpectedly failed: %v", i, err)
			}
		}
		if _, err := a.Allocate(ctx, "net1"); !errors.Is(err, core.ErrPoolExhausted) {
			t.Fatalf("exhausted Allocate = %v, want ErrPoolExhausted", err)
		}
	})
}
