package cgnat_test

import (
	"net/netip"
	"testing"

	"github.com/bernardoforcillo/vpnx/core"
	"github.com/bernardoforcillo/vpnx/ipam/cgnat"
	"github.com/bernardoforcillo/vpnx/ipam/ipamtest"
)

// TestCGNATAllocator runs the shared IPAllocator contract against the CGNAT
// allocator, parameterizing the pool prefix per the suite's needs.
func TestCGNATAllocator(t *testing.T) {
	ipamtest.RunConformance(t, func(p netip.Prefix) core.IPAllocator {
		return cgnat.New(cgnat.WithPrefix(p))
	})
}
