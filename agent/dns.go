package agent

import (
	"context"
	"net/netip"

	"github.com/bernardoforcillo/vpnx/agent/magicdns"
	v1 "github.com/bernardoforcillo/vpnx/gen/vpnx/v1"
)

// DNSManager configures the host OS to send DNS queries to the agent's local
// resolver. It is the OS-integration seam for MagicDNS (a fake for tests, a
// Linux implementation that rewrites /etc/resolv.conf for real use).
type DNSManager interface {
	// Apply points the OS resolver at listenAddr and sets the search domains.
	// It must be idempotent (called on every map update).
	Apply(ctx context.Context, listenAddr netip.AddrPort, searchDomains []string) error
	// Close restores the OS resolver configuration.
	Close() error
}

// dnsConfigFromMap builds the resolver config from a network map's DNS settings.
// Nameserver IPs are given the standard DNS port (:53).
func dnsConfigFromMap(m *v1.NetworkMapResponse) magicdns.Config {
	nc := m.GetNetworkConfig()
	cfg := magicdns.Config{
		BaseDomain: nc.GetDnsNameBase(),
		MagicDNS:   nc.GetMagicDns(),
		Upstreams:  toAddrPorts(nc.GetNameservers()),
	}
	for _, rt := range nc.GetRoutes() {
		cfg.Routes = append(cfg.Routes, magicdns.Route{
			Suffix:      rt.GetDomain(),
			Nameservers: toAddrPorts(rt.GetNameservers()),
		})
	}
	return cfg
}

// dnsRecordsFromMap turns the map's self + peers into resolver records.
func dnsRecordsFromMap(m *v1.NetworkMapResponse) []magicdns.Record {
	records := make([]magicdns.Record, 0, len(m.GetPeers())+1)
	if self := m.GetSelf(); self != nil {
		records = append(records, magicdns.Record{
			Hostname: self.GetHostname(),
			Aliases:  self.GetDnsAliases(),
			Tags:     self.GetTags(),
			Addrs:    parseAddrsLenient(self.GetIps()),
		})
	}
	for _, p := range m.GetPeers() {
		records = append(records, magicdns.Record{
			Hostname: p.GetHostname(),
			Aliases:  p.GetDnsAliases(),
			Tags:     p.GetTags(),
			Addrs:    parseAddrsLenient(p.GetIps()),
		})
	}
	return records
}

// toAddrPorts parses IP strings and pairs them with the standard DNS port.
func toAddrPorts(ips []string) []netip.AddrPort {
	out := make([]netip.AddrPort, 0, len(ips))
	for _, s := range ips {
		if a, err := netip.ParseAddr(s); err == nil {
			out = append(out, netip.AddrPortFrom(a, 53))
		}
	}
	return out
}

// parseAddrsLenient parses addresses, silently skipping malformed ones.
func parseAddrsLenient(ss []string) []netip.Addr {
	out := make([]netip.Addr, 0, len(ss))
	for _, s := range ss {
		if a, err := netip.ParseAddr(s); err == nil {
			out = append(out, a)
		}
	}
	return out
}
