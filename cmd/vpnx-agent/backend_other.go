//go:build !linux

package main

import (
	"fmt"
	"runtime"

	"github.com/bernardoforcillo/vpnx/agent"
)

// newDataPlane reports that no WireGuard backend exists for this platform yet.
// The binary still builds everywhere so the CLI/flags can be inspected; a
// Windows/macOS backend is future work.
func newDataPlane(_, _ string) (agent.DataPlane, error) {
	return nil, fmt.Errorf("no WireGuard data plane implemented for %s yet (Linux only)", runtime.GOOS)
}

// newDNSManager returns nil: OS DNS integration is Linux-only for now.
func newDNSManager() agent.DNSManager { return nil }
