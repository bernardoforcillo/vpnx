// Package magicdns is the vpnx node resolver: it answers DNS queries for
// mesh node names (MagicDNS) and forwards everything else to configured
// upstreams, with optional split-DNS routing.
//
// The name→address table is built ENTIRELY from the node's network map (self +
// peers). Because that map is already filtered by the ACL PolicyEngine, the
// resolver is ACL-aware for free: a node can only resolve names of peers it may
// reach — unknown/unreachable mesh names return NXDOMAIN and are never forwarded
// upstream (no leakage, no enumeration).
//
//   query "laptop.vpnx.internal"  ──▶ mesh name? yes ──▶ table hit → A 100.64.0.7
//   query "svc.corp.example"          ──▶ split-DNS route match ──▶ forward to 100.64.0.9
//   query "example.com"               ──▶ neither ──▶ forward to global upstreams
//
// Names come from three sources per node: its <hostname>, each of its aliases,
// and each of its tags (a "tag:db" yields the service name "db.<base>" resolving
// to the union of reachable nodes carrying that tag).
package magicdns

import (
	"net"
	"net/netip"
	"slices"
	"strings"
	"sync"

	"github.com/miekg/dns"
)

// Record is one node's DNS-relevant data, derived by the agent from its map.
type Record struct {
	Hostname string
	Aliases  []string
	Tags     []string
	Addrs    []netip.Addr
}

// Route is a split-DNS rule: queries under Suffix go to Nameservers. Servers are
// AddrPort (usually :53) so non-standard resolver ports are supported.
type Route struct {
	Suffix      string
	Nameservers []netip.AddrPort
}

// Config is the resolver configuration (mirrors the network's DNS settings).
type Config struct {
	BaseDomain string // e.g. "vpnx.internal"
	MagicDNS   bool
	Upstreams  []netip.AddrPort // global upstreams for non-mesh queries
	Routes     []Route          // split-DNS
}

// Table maps a normalized FQDN to its addresses.
type Table map[string][]netip.Addr

// Lookup returns the addresses for a name (case/trailing-dot insensitive).
func (t Table) Lookup(name string) []netip.Addr { return t[normalize(name)] }

// BuildTable constructs the MagicDNS table from records under base domain.
func BuildTable(base string, records []Record) Table {
	base = normalizeDomain(base)
	t := Table{}
	add := func(name string, addrs []netip.Addr) {
		key := normalize(name)
		t[key] = union(t[key], addrs)
	}
	tagAddrs := map[string][]netip.Addr{}
	for _, r := range records {
		if r.Hostname != "" {
			add(label(r.Hostname)+"."+base, r.Addrs)
		}
		for _, alias := range r.Aliases {
			add(label(alias)+"."+base, r.Addrs)
		}
		for _, tag := range r.Tags {
			name := label(strings.TrimPrefix(tag, "tag:"))
			tagAddrs[name] = union(tagAddrs[name], r.Addrs)
		}
	}
	for name, addrs := range tagAddrs {
		add(name+"."+base, addrs)
	}
	return t
}

// Resolver answers DNS queries. It implements dns.Handler and is reloadable: the
// agent calls Reload on every network map update to refresh the table, while the
// DNS server keeps running.
type Resolver struct {
	mu    sync.RWMutex
	cfg   Config
	base  string
	table Table
}

// NewResolver builds a resolver for the given config and node records.
func NewResolver(cfg Config, records []Record) *Resolver {
	r := &Resolver{}
	r.Reload(cfg, records)
	return r
}

// Reload atomically replaces the resolver's config and name table.
func (r *Resolver) Reload(cfg Config, records []Record) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.cfg = cfg
	r.base = normalizeDomain(cfg.BaseDomain)
	r.table = BuildTable(cfg.BaseDomain, records)
}

// snapshot returns a consistent view of the current config/base/table.
func (r *Resolver) snapshot() (Config, string, Table) {
	r.mu.RLock()
	defer r.mu.RUnlock()
	return r.cfg, r.base, r.table
}

// ServeDNS handles a single-question query: answer mesh names authoritatively,
// forward the rest.
func (r *Resolver) ServeDNS(w dns.ResponseWriter, req *dns.Msg) {
	cfg, base, table := r.snapshot()

	resp := new(dns.Msg)
	resp.SetReply(req)

	if len(req.Question) != 1 {
		resp.Rcode = dns.RcodeFormatError
		_ = w.WriteMsg(resp)
		return
	}
	q := req.Question[0]
	name := normalize(q.Name)

	if cfg.MagicDNS && isMeshName(name, base) {
		resp.Authoritative = true
		addrs := table.Lookup(name)
		if len(addrs) == 0 {
			resp.Rcode = dns.RcodeNameError // NXDOMAIN — never forwarded
			_ = w.WriteMsg(resp)
			return
		}
		for _, a := range addrs {
			if rr := addrRR(q.Name, q.Qtype, a); rr != nil {
				resp.Answer = append(resp.Answer, rr)
			}
		}
		_ = w.WriteMsg(resp)
		return
	}

	out := forward(req, upstreamsFor(name, cfg))
	if out == nil {
		resp.Rcode = dns.RcodeServerFailure
		_ = w.WriteMsg(resp)
		return
	}
	out.Id = req.Id
	_ = w.WriteMsg(out)
}

func isMeshName(name, base string) bool {
	return name == base || strings.HasSuffix(name, "."+base)
}

// upstreamsFor picks the nameservers for a non-mesh name: a matching split-DNS
// route's servers, otherwise the global upstreams.
func upstreamsFor(name string, cfg Config) []netip.AddrPort {
	for _, rt := range cfg.Routes {
		suffix := normalizeDomain(rt.Suffix)
		if name == suffix || strings.HasSuffix(name, "."+suffix) {
			return rt.Nameservers
		}
	}
	return cfg.Upstreams
}

// forward sends the query to each server in turn and returns the first response.
func forward(req *dns.Msg, servers []netip.AddrPort) *dns.Msg {
	c := new(dns.Client)
	for _, s := range servers {
		if out, _, err := c.Exchange(req, s.String()); err == nil && out != nil {
			return out
		}
	}
	return nil
}

// Server is a running resolver; call Shutdown to stop it.
type Server struct{ srv *dns.Server }

// Shutdown stops the resolver server.
func (s *Server) Shutdown() error { return s.srv.Shutdown() }

// Serve starts the resolver on an already-listening UDP connection and returns a
// handle (call Shutdown to stop). It blocks until the server is ready.
func Serve(pc net.PacketConn, r *Resolver) (*Server, error) {
	started := make(chan struct{})
	ds := &dns.Server{PacketConn: pc, Handler: r, NotifyStartedFunc: func() { close(started) }}
	errc := make(chan error, 1)
	go func() { errc <- ds.ActivateAndServe() }()
	select {
	case <-started:
		return &Server{srv: ds}, nil
	case err := <-errc:
		return nil, err
	}
}

// ── helpers ──────────────────────────────────────────────────────────────────

func addrRR(name string, qtype uint16, a netip.Addr) dns.RR {
	hdr := dns.RR_Header{Name: name, Class: dns.ClassINET, Ttl: 60}
	switch {
	case a.Is4() && qtype == dns.TypeA:
		hdr.Rrtype = dns.TypeA
		return &dns.A{Hdr: hdr, A: net.IP(a.AsSlice())}
	case a.Is6() && qtype == dns.TypeAAAA:
		hdr.Rrtype = dns.TypeAAAA
		return &dns.AAAA{Hdr: hdr, AAAA: net.IP(a.AsSlice())}
	default:
		return nil
	}
}

// normalize lowercases a name and drops the trailing dot.
func normalize(name string) string { return strings.ToLower(strings.TrimSuffix(name, ".")) }

// normalizeDomain lowercases a domain and trims surrounding dots.
func normalizeDomain(base string) string { return strings.Trim(strings.ToLower(base), ".") }

// label sanitizes a string into a single DNS label (lowercase [a-z0-9-]).
func label(s string) string {
	s = strings.ToLower(strings.TrimSpace(s))
	var b strings.Builder
	for _, r := range s {
		switch {
		case r >= 'a' && r <= 'z', r >= '0' && r <= '9', r == '-':
			b.WriteRune(r)
		default:
			b.WriteByte('-')
		}
	}
	return strings.Trim(b.String(), "-")
}

func union(list, add []netip.Addr) []netip.Addr {
	for _, a := range add {
		if !slices.Contains(list, a) {
			list = append(list, a)
		}
	}
	return list
}
