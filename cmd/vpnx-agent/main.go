// Command vpnx-agent runs a vpnx node: it registers with the control
// plane, streams its network map, and drives a WireGuard tunnel from it.
//
// The WireGuard backend is platform-specific and selected at build time (see
// backend_linux.go / backend_other.go). Today only the Linux backend (userspace
// wireguard-go) is implemented; other platforms return a clear error.
package main

import (
	"context"
	"log"
	"net/netip"
	"os/signal"
	"strings"
	"syscall"

	"flag"

	"github.com/bernardoforcillo/vpnx/agent"
)

func main() {
	var (
		server     = flag.String("server", "http://127.0.0.1:8080", "control plane base URL")
		authKey    = flag.String("auth-key", "", "join credential")
		state      = flag.String("state", "", "path to persist node keys (empty = ephemeral)")
		iface      = flag.String("iface", "vpnx0", "WireGuard interface name")
		hostname   = flag.String("hostname", "", "node hostname")
		listenPort = flag.Uint("listen-port", 0, "WireGuard UDP listen port (0 = auto)")
		advertise  = flag.String("advertise", "", "underlay IP to advertise to peers (combined with the listen port)")
		tags       = flag.String("tags", "", "comma-separated tags, e.g. tag:server,tag:prod")
		routes     = flag.String("advertise-routes", "", "comma-separated CIDRs to route for (subnet router), e.g. 10.99.0.0/24")
		dnsEnabled = flag.Bool("dns", false, "run the local MagicDNS resolver and point the OS at it (Linux, needs root)")
		stunAddrs  = flag.String("stun", "", "comma-separated STUN servers for NAT endpoint discovery (needs a fixed -listen-port)")
		relayAddr  = flag.String("relay", "", "relay URL for relay-only connectivity, e.g. http://host:8080/relay (WireGuard over TCP)")
	)
	flag.Parse()

	advertisedRoutes, err := parseRoutes(*routes)
	if err != nil {
		log.Fatalf("bad -advertise-routes: %v", err)
	}

	dp, err := newDataPlane(*iface, *relayAddr)
	if err != nil {
		log.Fatalf("data plane: %v", err)
	}

	// If an underlay IP is given, advertise it combined with the actual WG port.
	var advertised func(uint16) []netip.AddrPort
	if *advertise != "" {
		ip, err := netip.ParseAddr(*advertise)
		if err != nil {
			log.Fatalf("bad -advertise %q: %v", *advertise, err)
		}
		advertised = func(port uint16) []netip.AddrPort {
			return []netip.AddrPort{netip.AddrPortFrom(ip, port)}
		}
	}

	cfg := agent.Config{
		ServerURL:           *server,
		AuthKey:             *authKey,
		StatePath:           *state,
		Hostname:            *hostname,
		ListenPort:          uint16(*listenPort),
		DataPlane:           dp,
		AdvertisedEndpoints: advertised,
		Tags:                splitTags(*tags),
		AdvertiseRoutes:     advertisedRoutes,
		STUNServers:         splitTags(*stunAddrs),
	}
	if *dnsEnabled {
		dm := newDNSManager()
		if dm == nil {
			log.Fatalf("-dns is not supported on this platform yet")
		}
		cfg.DNSManager = dm
	}

	a, err := agent.New(cfg)
	if err != nil {
		log.Fatalf("agent: %v", err)
	}

	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()

	log.Printf("vpnx-agent starting: server=%s iface=%s", *server, *iface)
	if err := a.Run(ctx); err != nil && ctx.Err() == nil {
		log.Fatalf("run: %v", err)
	}
	log.Println("stopped")
}

// parseRoutes parses a comma-separated CIDR list into prefixes.
func parseRoutes(s string) ([]netip.Prefix, error) {
	if s == "" {
		return nil, nil
	}
	var out []netip.Prefix
	for part := range strings.SplitSeq(s, ",") {
		if part = strings.TrimSpace(part); part == "" {
			continue
		}
		p, err := netip.ParsePrefix(part)
		if err != nil {
			return nil, err
		}
		out = append(out, p)
	}
	return out, nil
}

// splitTags parses a comma-separated tag list, dropping empties.
func splitTags(s string) []string {
	if s == "" {
		return nil
	}
	var out []string
	for t := range strings.SplitSeq(s, ",") {
		if t = strings.TrimSpace(t); t != "" {
			out = append(out, t)
		}
	}
	return out
}
