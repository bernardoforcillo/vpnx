package magicdns_test

import (
	"net"
	"net/netip"
	"testing"

	"github.com/miekg/dns"

	"github.com/bernardoforcillo/vpnx/agent/magicdns"
)

const base = "vpnx.internal"

func addr(s string) netip.Addr { return netip.MustParseAddr(s) }

// serve starts a DNS server with the given handler on a random UDP port.
func serve(t *testing.T, h dns.Handler) netip.AddrPort {
	t.Helper()
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	started := make(chan struct{})
	srv := &dns.Server{PacketConn: pc, Handler: h, NotifyStartedFunc: func() { close(started) }}
	go func() { _ = srv.ActivateAndServe() }()
	<-started
	t.Cleanup(func() { _ = srv.Shutdown() })
	return netip.MustParseAddrPort(pc.LocalAddr().String())
}

// fixedUpstream answers every A query with a fixed IP (a mock resolver).
func fixedUpstream(ip string) dns.HandlerFunc {
	return func(w dns.ResponseWriter, req *dns.Msg) {
		m := new(dns.Msg)
		m.SetReply(req)
		if len(req.Question) == 1 && req.Question[0].Qtype == dns.TypeA {
			m.Answer = append(m.Answer, &dns.A{
				Hdr: dns.RR_Header{Name: req.Question[0].Name, Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: 60},
				A:   net.ParseIP(ip).To4(),
			})
		}
		_ = w.WriteMsg(m)
	}
}

func queryA(t *testing.T, server netip.AddrPort, name string) ([]string, int) {
	t.Helper()
	c := new(dns.Client)
	m := new(dns.Msg)
	m.SetQuestion(dns.Fqdn(name), dns.TypeA)
	out, _, err := c.Exchange(m, server.String())
	if err != nil {
		t.Fatalf("query %s: %v", name, err)
	}
	var ips []string
	for _, rr := range out.Answer {
		if a, ok := rr.(*dns.A); ok {
			ips = append(ips, a.A.String())
		}
	}
	return ips, out.Rcode
}

func TestBuildTableHostnameAliasAndTagService(t *testing.T) {
	recs := []magicdns.Record{
		{Hostname: "laptop", Aliases: []string{"dev"}, Tags: []string{"tag:db"}, Addrs: []netip.Addr{addr("100.64.0.1")}},
		{Hostname: "server", Tags: []string{"tag:db"}, Addrs: []netip.Addr{addr("100.64.0.2")}},
	}
	tbl := magicdns.BuildTable(base, recs)

	if got := tbl.Lookup("laptop.vpnx.internal"); len(got) != 1 || got[0] != addr("100.64.0.1") {
		t.Fatalf("laptop = %v", got)
	}
	if got := tbl.Lookup("dev.vpnx.internal"); len(got) != 1 {
		t.Fatalf("alias dev = %v, want 1", got)
	}
	// The tag:db service name resolves to BOTH nodes (union); lookup is case- and
	// trailing-dot-insensitive.
	if got := tbl.Lookup("DB.VPNX.INTERNAL."); len(got) != 2 {
		t.Fatalf("tag service db = %v, want 2 (union, case-insensitive)", got)
	}
}

func TestMagicDNSAnswersAndNXDOMAIN(t *testing.T) {
	r := magicdns.NewResolver(
		magicdns.Config{BaseDomain: base, MagicDNS: true},
		[]magicdns.Record{{Hostname: "laptop", Addrs: []netip.Addr{addr("100.64.0.1")}}},
	)
	server := serve(t, r)

	ips, rcode := queryA(t, server, "laptop.vpnx.internal")
	if rcode != dns.RcodeSuccess || len(ips) != 1 || ips[0] != "100.64.0.1" {
		t.Fatalf("laptop query = %v rcode=%d", ips, rcode)
	}
	// An unknown/unreachable mesh name is NXDOMAIN — never forwarded upstream.
	if _, rcode := queryA(t, server, "ghost.vpnx.internal"); rcode != dns.RcodeNameError {
		t.Fatalf("unknown mesh name rcode = %d, want NXDOMAIN", rcode)
	}
}

func TestForwardAndSplitDNS(t *testing.T) {
	globalUp := serve(t, fixedUpstream("9.9.9.9"))
	corpUp := serve(t, fixedUpstream("10.0.0.9"))

	r := magicdns.NewResolver(magicdns.Config{
		BaseDomain: base,
		MagicDNS:   true,
		Upstreams:  []netip.AddrPort{globalUp},
		Routes:     []magicdns.Route{{Suffix: "corp.example", Nameservers: []netip.AddrPort{corpUp}}},
	}, nil)
	server := serve(t, r)

	// A non-mesh name goes to the global upstream.
	if ips, _ := queryA(t, server, "example.com"); len(ips) != 1 || ips[0] != "9.9.9.9" {
		t.Fatalf("example.com = %v, want [9.9.9.9]", ips)
	}
	// A split-DNS domain goes to its dedicated nameserver.
	if ips, _ := queryA(t, server, "svc.corp.example"); len(ips) != 1 || ips[0] != "10.0.0.9" {
		t.Fatalf("svc.corp.example = %v, want [10.0.0.9]", ips)
	}
}
