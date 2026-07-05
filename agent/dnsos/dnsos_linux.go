//go:build linux

// Package dnsos is the Linux agent.DNSManager: it points the OS resolver at the
// agent's local MagicDNS server by rewriting /etc/resolv.conf, backing up the
// original and restoring it on Close.
//
// Note: /etc/resolv.conf cannot express a port, so the resolver must listen on
// the standard DNS port 53 (which requires root). Per-network-namespace
// isolation is provided by `ip netns exec`, which bind-mounts
// /etc/netns/<name>/resolv.conf over /etc/resolv.conf.
package dnsos

import (
	"context"
	"fmt"
	"net/netip"
	"os"
	"strings"
	"sync"

	"github.com/bernardoforcillo/vpnx/agent"
)

const resolvConf = "/etc/resolv.conf"

// Manager rewrites /etc/resolv.conf and restores it on Close.
type Manager struct {
	mu       sync.Mutex
	backup   []byte
	backedUp bool
	hadFile  bool
}

// New returns a Linux DNS manager.
func New() *Manager { return &Manager{} }

var _ agent.DNSManager = (*Manager)(nil)

// Apply points /etc/resolv.conf at the resolver's IP with the given search list.
func (m *Manager) Apply(_ context.Context, listenAddr netip.AddrPort, search []string) error {
	m.mu.Lock()
	defer m.mu.Unlock()

	if !m.backedUp {
		if data, err := os.ReadFile(resolvConf); err == nil {
			m.backup = data
			m.hadFile = true
		}
		m.backedUp = true
	}

	var b strings.Builder
	b.WriteString("# managed by vpnx-agent\n")
	// resolv.conf takes an IP only (port 53 is implied), so the resolver must
	// listen on :53.
	fmt.Fprintf(&b, "nameserver %s\n", listenAddr.Addr())
	if len(search) > 0 {
		fmt.Fprintf(&b, "search %s\n", strings.Join(search, " "))
	}
	return os.WriteFile(resolvConf, []byte(b.String()), 0o644)
}

// Close restores the previous /etc/resolv.conf (or removes ours if there was none).
func (m *Manager) Close() error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if !m.backedUp {
		return nil
	}
	if m.hadFile {
		return os.WriteFile(resolvConf, m.backup, 0o644)
	}
	return os.Remove(resolvConf)
}
