//go:build linux

// Package wireguard is the real agent.DataPlane backed by wireguard-go's
// userspace implementation. It is Linux-only (build-tagged) because it creates a
// TUN device and configures interface addressing via the `ip` tool — both of
// which need root. On other platforms the agent uses a different backend or the
// fake; nothing here is compiled.
//
// How it configures WireGuard: rather than depend on the `wg` CLI or wgctrl, it
// talks to the wireguard-go device directly through its in-process UAPI
// (IpcSet), the same text protocol `wg` uses:
//
//     private_key=<hex>
//     listen_port=<n>
//     replace_peers=true
//     public_key=<hex>
//     endpoint=<ip:port>
//     allowed_ip=<cidr>
//
// Interface addressing and link-up are done with `ip addr add` / `ip link set up`.
package wireguard

import (
	"context"
	"encoding/hex"
	"fmt"
	"net/netip"
	"os/exec"
	"strconv"
	"strings"
	"sync"

	"golang.org/x/crypto/curve25519"
	"golang.zx2c4.com/wireguard/conn"
	"golang.zx2c4.com/wireguard/device"
	"golang.zx2c4.com/wireguard/tun"

	"github.com/bernardoforcillo/vpnx/agent"
	"github.com/bernardoforcillo/vpnx/relay"
)

// defaultMTU is WireGuard's usual tunnel MTU (1500 minus overhead).
const defaultMTU = 1420

// DataPlane is a real, userspace WireGuard data plane.
type DataPlane struct {
	name string
	// relayServer, when set, enables relay-only mode: every peer is reached
	// through the relay (WireGuard-over-TCP) instead of direct UDP.
	relayServer string

	mu      sync.Mutex
	tun     tun.Device
	dev     *device.Device
	port    uint16
	relayed bool
}

// Option configures a DataPlane.
type Option func(*DataPlane)

// WithRelay enables relay-only mode via the relay server at addr: all peer
// traffic is carried over the relay (TCP), which guarantees connectivity through
// hard NATs / restrictive firewalls at the cost of going through the relay.
func WithRelay(addr string) Option { return func(d *DataPlane) { d.relayServer = addr } }

// New returns a data plane that will create a TUN interface with the given name
// (e.g. "vpnx0"). The kernel may adjust the name; the actual one is used
// afterwards.
func New(name string, opts ...Option) *DataPlane {
	d := &DataPlane{name: name}
	for _, opt := range opts {
		opt(d)
	}
	return d
}

var _ agent.DataPlane = (*DataPlane)(nil)

// Up creates the TUN device, starts the wireguard-go engine, sets the private
// key + listen port, brings the link up, and returns the actual UDP port.
func (d *DataPlane) Up(_ context.Context, privateKey [32]byte, listenPort uint16) (uint16, error) {
	d.mu.Lock()
	defer d.mu.Unlock()

	tunDev, err := tun.CreateTUN(d.name, defaultMTU)
	if err != nil {
		return 0, fmt.Errorf("create tun %q: %w", d.name, err)
	}
	name, err := tunDev.Name()
	if err != nil {
		_ = tunDev.Close()
		return 0, fmt.Errorf("tun name: %w", err)
	}
	d.name = name

	// Choose the socket layer: a relay-aware bind (WireGuard over the relay) when
	// a relay is configured, otherwise the standard UDP bind.
	bind := conn.NewDefaultBind()
	if d.relayServer != "" {
		pub, err := curve25519.X25519(privateKey[:], curve25519.Basepoint)
		if err != nil {
			_ = tunDev.Close()
			return 0, fmt.Errorf("derive relay key: %w", err)
		}
		var selfKey relay.Key
		copy(selfKey[:], pub)
		// The relay is dialed inside the bind's Open (see relayBind), so it
		// survives wireguard-go's close/reopen cycles.
		bind = newRelayBind(d.relayServer, selfKey)
		d.relayed = true
	}

	dev := device.NewDevice(tunDev, bind, device.NewLogger(device.LogLevelError, "["+name+"] "))
	d.tun = tunDev
	d.dev = dev

	var cfg strings.Builder
	fmt.Fprintf(&cfg, "private_key=%s\n", hex.EncodeToString(privateKey[:]))
	fmt.Fprintf(&cfg, "listen_port=%d\n", listenPort)
	if err := dev.IpcSet(cfg.String()); err != nil {
		return 0, fmt.Errorf("configure device: %w", err)
	}
	if err := dev.Up(); err != nil {
		return 0, fmt.Errorf("device up: %w", err)
	}
	if err := runIP("link", "set", "up", "dev", name); err != nil {
		return 0, err
	}

	port, err := d.actualListenPort()
	if err != nil {
		return 0, err
	}
	d.port = port
	return port, nil
}

// SetAddresses assigns tunnel addresses to the interface (idempotent: an address
// that already exists is not an error).
func (d *DataPlane) SetAddresses(_ context.Context, addrs []netip.Prefix) error {
	d.mu.Lock()
	name := d.name
	d.mu.Unlock()
	for _, a := range addrs {
		if err := ipAddrAdd(name, a); err != nil {
			return err
		}
	}
	return nil
}

// SetPeers reconciles the device's peers to exactly the given set using
// replace_peers=true.
func (d *DataPlane) SetPeers(_ context.Context, peers []agent.PeerConfig) error {
	d.mu.Lock()
	defer d.mu.Unlock()

	var cfg strings.Builder
	cfg.WriteString("replace_peers=true\n")
	for _, p := range peers {
		fmt.Fprintf(&cfg, "public_key=%s\n", hex.EncodeToString(p.PublicKey[:]))
		switch {
		case d.relayed:
			// Relay-only: reach every peer through the relay, addressed by key.
			fmt.Fprintf(&cfg, "endpoint=relay:%s\n", hex.EncodeToString(p.PublicKey[:]))
			fmt.Fprintf(&cfg, "persistent_keepalive_interval=%d\n", 25)
		case p.Endpoint.IsValid():
			fmt.Fprintf(&cfg, "endpoint=%s\n", p.Endpoint.String())
			// Persistent keepalive holds the NAT mapping open so peers behind
			// NAT stay reachable (and enables direct connectivity via discovered
			// reflexive endpoints).
			fmt.Fprintf(&cfg, "persistent_keepalive_interval=%d\n", 25)
		}
		for _, ip := range p.AllowedIPs {
			fmt.Fprintf(&cfg, "allowed_ip=%s\n", ip.String())
		}
	}
	if err := d.dev.IpcSet(cfg.String()); err != nil {
		return fmt.Errorf("set peers: %w", err)
	}

	// wireguard-go does not touch the kernel routing table, so we add a route for
	// each peer's allowed IPs pointing at the tunnel interface. Without this the
	// kernel would never hand those packets to WireGuard. `route replace` is
	// idempotent (add-or-update).
	for _, p := range peers {
		for _, ip := range p.AllowedIPs {
			if err := runIP("route", "replace", ip.String(), "dev", d.name); err != nil {
				return err
			}
		}
	}
	return nil
}

// Close shuts down the device (which also closes the TUN).
func (d *DataPlane) Close() error {
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.dev != nil {
		d.dev.Close()
		d.dev = nil
	}
	return nil
}

// actualListenPort reads the port wireguard-go is bound to (relevant when 0 was
// requested and the kernel picked one).
func (d *DataPlane) actualListenPort() (uint16, error) {
	cfg, err := d.dev.IpcGet()
	if err != nil {
		return 0, fmt.Errorf("read device config: %w", err)
	}
	for line := range strings.SplitSeq(cfg, "\n") {
		if v, ok := strings.CutPrefix(line, "listen_port="); ok {
			p, err := strconv.ParseUint(strings.TrimSpace(v), 10, 16)
			if err != nil {
				return 0, fmt.Errorf("parse listen_port: %w", err)
			}
			return uint16(p), nil
		}
	}
	return 0, fmt.Errorf("device reported no listen_port")
}

func ipAddrAdd(name string, p netip.Prefix) error {
	if err := runIP("addr", "add", p.String(), "dev", name); err != nil {
		// Re-adding the same address is harmless.
		if strings.Contains(err.Error(), "File exists") {
			return nil
		}
		return err
	}
	return nil
}

func runIP(args ...string) error { return runCmd("ip", args...) }

func runCmd(name string, args ...string) error {
	out, err := exec.Command(name, args...).CombinedOutput()
	if err != nil {
		return fmt.Errorf("%s %s: %w: %s", name, strings.Join(args, " "), err, strings.TrimSpace(string(out)))
	}
	return nil
}

// EnableSubnetRouting turns this host into a subnet router for the given IPv4
// CIDRs: it enables IP forwarding and installs a MASQUERADE (SNAT) rule per
// route so that hosts on those subnets — which don't know the mesh addresses —
// can route replies back through this node.
func (d *DataPlane) EnableSubnetRouting(_ context.Context, routes []netip.Prefix) error {
	if len(routes) == 0 {
		return nil
	}
	if err := runCmd("sysctl", "-w", "net.ipv4.ip_forward=1"); err != nil {
		return err
	}
	for _, r := range routes {
		if !r.Addr().Is4() {
			continue // IPv4 subnet routing only for now
		}
		if err := ensureMasquerade(r); err != nil {
			return err
		}
	}
	return nil
}

// ensureMasquerade adds a POSTROUTING MASQUERADE rule for a route, idempotently
// (checked with iptables -C first). The "-t nat" table selector MUST precede the
// chain operation (-C/-A).
func ensureMasquerade(r netip.Prefix) error {
	spec := []string{"POSTROUTING", "-d", r.String(), "-j", "MASQUERADE"}
	if runCmd("iptables", append([]string{"-t", "nat", "-C"}, spec...)...) == nil {
		return nil // already present
	}
	return runCmd("iptables", append([]string{"-t", "nat", "-A"}, spec...)...)
}
