//go:build linux

package main

import (
	"github.com/bernardoforcillo/vpnx/agent"
	"github.com/bernardoforcillo/vpnx/agent/dnsos"
	"github.com/bernardoforcillo/vpnx/agent/wireguard"
)

// newDataPlane returns the real userspace WireGuard backend on Linux, in
// relay-only mode when a relay server is given.
func newDataPlane(iface, relayServer string) (agent.DataPlane, error) {
	if relayServer != "" {
		return wireguard.New(iface, wireguard.WithRelay(relayServer)), nil
	}
	return wireguard.New(iface), nil
}

// newDNSManager returns the Linux /etc/resolv.conf DNS manager.
func newDNSManager() agent.DNSManager { return dnsos.New() }
