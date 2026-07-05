package server

import (
	"fmt"
	"net/netip"

	"github.com/bernardoforcillo/vpnx/core"
	v1 "github.com/bernardoforcillo/vpnx/gen/vpnx/v1"
)

// This file is the translation layer between the clean domain types in `core`
// and the generated protobuf wire types. Keeping all conversions here means the
// handlers read as business logic, and the core stays free of any proto import.

func addrsToStrings(addrs []netip.Addr) []string {
	out := make([]string, len(addrs))
	for i, a := range addrs {
		out[i] = a.String()
	}
	return out
}

func addrPortsToStrings(aps []netip.AddrPort) []string {
	out := make([]string, len(aps))
	for i, a := range aps {
		out[i] = a.String()
	}
	return out
}

func prefixesToStrings(ps []netip.Prefix) []string {
	out := make([]string, len(ps))
	for i, p := range ps {
		out[i] = p.String()
	}
	return out
}

// parseEndpoints converts wire endpoint strings into typed AddrPorts, rejecting
// anything malformed with ErrInvalidArgument (which the boundary maps to
// CodeInvalidArgument).
func parseEndpoints(ss []string) ([]netip.AddrPort, error) {
	out := make([]netip.AddrPort, 0, len(ss))
	for _, s := range ss {
		ap, err := netip.ParseAddrPort(s)
		if err != nil {
			return nil, fmt.Errorf("%w: invalid endpoint %q", core.ErrInvalidArgument, s)
		}
		out = append(out, ap)
	}
	return out, nil
}

// parsePrefixes converts wire CIDR strings into normalized (masked) prefixes,
// rejecting malformed ones with ErrInvalidArgument.
func parsePrefixes(ss []string) ([]netip.Prefix, error) {
	out := make([]netip.Prefix, 0, len(ss))
	for _, s := range ss {
		p, err := netip.ParsePrefix(s)
		if err != nil {
			return nil, fmt.Errorf("%w: invalid route %q", core.ErrInvalidArgument, s)
		}
		out = append(out, p.Masked())
	}
	return out, nil
}

// selfToProto builds the NodeInfo describing the requesting node itself.
func selfToProto(n *core.Node) *v1.NodeInfo {
	return &v1.NodeInfo{
		NodeId:     string(n.ID),
		NodeKey:    n.NodeKey.Bytes(),
		Ips:        addrsToStrings(n.IPs),
		Tags:       n.Tags,
		Hostname:   n.Hostname,
		DnsAliases: n.DNSAliases,
	}
}

func peerToProto(p core.Peer) *v1.Peer {
	return &v1.Peer{
		NodeId:     string(p.NodeID),
		NodeKey:    p.NodeKey.Bytes(),
		AllowedIps: prefixesToStrings(p.AllowedIPs),
		Endpoints:  addrPortsToStrings(p.Endpoints),
		Tags:       p.Tags,
		Hostname:   p.Hostname,
		Ips:        addrsToStrings(p.IPs),
		DnsAliases: p.DNSAliases,
	}
}

// networkConfigToProto builds the wire NetworkConfig, including DNS settings.
func networkConfigToProto(n *core.Network) *v1.NetworkConfig {
	cfg := &v1.NetworkConfig{
		NetworkId:     string(n.ID),
		DnsNameBase:   n.DNSNameBase,
		MagicDns:      n.DNS.MagicDNS,
		Nameservers:   addrsToStrings(n.DNS.Nameservers),
		SearchDomains: n.DNS.SearchDomains,
		StunServers:   n.STUNServers,
	}
	for _, r := range n.DNS.Routes {
		cfg.Routes = append(cfg.Routes, &v1.DNSRoute{
			Domain:      r.Domain,
			Nameservers: addrsToStrings(r.Nameservers),
		})
	}
	return cfg
}

func peersToProto(peers []core.Peer) []*v1.Peer {
	out := make([]*v1.Peer, len(peers))
	for i, p := range peers {
		out[i] = peerToProto(p)
	}
	return out
}

func networkInfoProto(n *core.Network) *v1.NetworkInfo {
	return &v1.NetworkInfo{NetworkId: string(n.ID), Name: n.Name}
}
