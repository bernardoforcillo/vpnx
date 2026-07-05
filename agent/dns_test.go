package agent_test

import (
	"context"
	"net"
	"net/netip"
	"testing"
	"time"

	"github.com/miekg/dns"

	"github.com/bernardoforcillo/vpnx/agent"
	"github.com/bernardoforcillo/vpnx/agent/fake"
)

// freeUDPPort returns a currently-free UDP port on loopback.
func freeUDPPort(t *testing.T) uint16 {
	t.Helper()
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("pick port: %v", err)
	}
	port := netip.MustParseAddrPort(pc.LocalAddr().String()).Port()
	_ = pc.Close()
	return port
}

// dnsQuery sends an A query to a resolver and returns the answer IPs.
func dnsQuery(server netip.AddrPort, name string) []string {
	c := new(dns.Client)
	m := new(dns.Msg)
	m.SetQuestion(dns.Fqdn(name), dns.TypeA)
	out, _, err := c.Exchange(m, server.String())
	if err != nil || out == nil {
		return nil
	}
	var ips []string
	for _, rr := range out.Answer {
		if a, ok := rr.(*dns.A); ok {
			ips = append(ips, a.A.String())
		}
	}
	return ips
}

// TestAgentMagicDNSResolvesPeer runs two agents against a real control plane and
// verifies that one agent's local MagicDNS resolver, built from its network map,
// resolves the OTHER node by name to its mesh address. Uses a high UDP port so
// no root is needed.
func TestAgentMagicDNSResolvesPeer(t *testing.T) {
	ts := newServer(t)

	dnsAddr := netip.AddrPortFrom(netip.MustParseAddr("127.0.0.1"), freeUDPPort(t))

	fakeA := fake.New()
	agentA, err := agent.New(agent.Config{
		ServerURL:           ts.URL,
		AuthKey:             authKey,
		Hostname:            "node-a",
		DataPlane:           fakeA,
		HTTPClient:          ts.Client(),
		DNSManager:          fake.NewDNSManager(),
		DNSListenAddr:       dnsAddr,
		AdvertisedEndpoints: func(uint16) []netip.AddrPort { return []netip.AddrPort{netip.MustParseAddrPort("192.0.2.10:41641")} },
	})
	if err != nil {
		t.Fatalf("new agent A: %v", err)
	}

	agentB, err := agent.New(agent.Config{
		ServerURL:           ts.URL,
		AuthKey:             authKey,
		Hostname:            "node-b",
		DataPlane:           fake.New(),
		HTTPClient:          ts.Client(),
		AdvertisedEndpoints: func(uint16) []netip.AddrPort { return []netip.AddrPort{netip.MustParseAddrPort("192.0.2.20:41641")} },
	})
	if err != nil {
		t.Fatalf("new agent B: %v", err)
	}

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go func() { _ = agentA.Run(ctx) }()
	go func() { _ = agentB.Run(ctx) }()

	// Poll A's resolver until it answers node-b's MagicDNS name.
	deadline := time.Now().Add(5 * time.Second)
	for {
		ips := dnsQuery(dnsAddr, "node-b.vpnx.internal")
		if len(ips) == 1 {
			if a, err := netip.ParseAddr(ips[0]); err == nil && a.Is4() {
				return // success: resolved node-b to a mesh address
			}
		}
		if time.Now().After(deadline) {
			t.Fatalf("A never resolved node-b.vpnx.internal (last=%v)", ips)
		}
		time.Sleep(50 * time.Millisecond)
	}
}
