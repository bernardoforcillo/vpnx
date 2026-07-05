package agent

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/netip"
	"time"

	"connectrpc.com/connect"

	"github.com/bernardoforcillo/vpnx/agent/magicdns"
	"github.com/bernardoforcillo/vpnx/agent/stun"
	v1 "github.com/bernardoforcillo/vpnx/gen/vpnx/v1"
)

// Config configures an Agent. DataPlane and ServerURL are required.
type Config struct {
	// ServerURL is the base URL of the control plane (e.g. http://host:8080).
	ServerURL string
	// AuthKey is the join credential presented at registration.
	AuthKey string
	// Tags requested for this node (e.g. "tag:server").
	Tags []string
	// AdvertiseRoutes are CIDRs this node offers to route for (subnet router).
	// They take effect only once an operator approves them.
	AdvertiseRoutes []netip.Prefix
	// STUNServers are host:port STUN servers used to discover this node's
	// NAT-reflexive endpoint (advertised so peers can reach it behind NAT).
	// Requires a fixed ListenPort — STUN reuses that port.
	STUNServers []string
	// Hostname / OS are informational metadata sent at registration.
	Hostname string
	OS       string
	// ListenPort is the WireGuard UDP port (0 = pick a free one).
	ListenPort uint16
	// StatePath is where the node's keys are persisted. Empty = ephemeral.
	StatePath string
	// DataPlane is the tunnel backend (fake for tests, wireguard-go for real use).
	DataPlane DataPlane
	// HTTPClient overrides the HTTP client (tests pass httptest's client).
	HTTPClient connect.HTTPClient
	// AdvertisedEndpoints returns the endpoints to advertise to peers, given the
	// data plane's actual listen port. Nil means advertise nothing (peers must
	// reach us). Real deployments enumerate local interface addresses here.
	AdvertisedEndpoints func(port uint16) []netip.AddrPort
	// DNSManager, when set, enables MagicDNS: the agent runs a local resolver and
	// uses this to point the OS at it. Nil disables DNS integration.
	DNSManager DNSManager
	// DNSListenAddr is where the local resolver listens. Zero uses 127.0.0.1:53.
	DNSListenAddr netip.AddrPort
	// ReconnectBackoff is the initial backoff between reconnect attempts
	// (doubles up to a cap). Zero uses a sensible default.
	ReconnectBackoff time.Duration
	// ApprovalPollInterval is how often the agent re-registers while awaiting
	// approval (NEEDS_APPROVAL). Zero uses a sensible default.
	ApprovalPollInterval time.Duration
	// OnPending is invoked once when the node enters the awaiting-approval state,
	// with the login URL to open (empty for plain admin-approval flows).
	OnPending func(authURL string)
}

// errPendingApproval signals that a session ended because the node is awaiting
// approval; Run then polls at ApprovalPollInterval instead of backing off.
var errPendingApproval = errors.New("agent: awaiting approval")

// Agent is a vpnx node: it maintains identity, registers, streams the
// network map, and reconciles the data plane to it.
type Agent struct {
	cfg    Config
	state  *State
	dp     DataPlane
	client *Client
	wgPub  [32]byte

	// notifiedPending ensures OnPending fires only once per pending episode.
	notifiedPending bool

	// discovered holds local + STUN-reflexive endpoints computed at startup and
	// advertised to peers.
	discovered []netip.AddrPort

	// DNS resolver + server (nil unless a DNSManager is configured).
	dnsResolver *magicdns.Resolver
	dnsServer   *magicdns.Server
}

// New builds an Agent, loading or creating its persistent identity.
func New(cfg Config) (*Agent, error) {
	if cfg.DataPlane == nil {
		return nil, errors.New("agent: DataPlane is required")
	}
	if cfg.ServerURL == "" {
		return nil, errors.New("agent: ServerURL is required")
	}
	if cfg.HTTPClient == nil {
		cfg.HTTPClient = http.DefaultClient
	}
	if cfg.ReconnectBackoff <= 0 {
		cfg.ReconnectBackoff = time.Second
	}
	if cfg.ApprovalPollInterval <= 0 {
		cfg.ApprovalPollInterval = 2 * time.Second
	}
	if !cfg.DNSListenAddr.IsValid() {
		cfg.DNSListenAddr = netip.MustParseAddrPort("127.0.0.1:53")
	}

	state, err := LoadOrCreateState(cfg.StatePath)
	if err != nil {
		return nil, err
	}
	wgPub, err := state.WireGuardPublicKey()
	if err != nil {
		return nil, fmt.Errorf("derive wireguard public key: %w", err)
	}

	return &Agent{
		cfg:    cfg,
		state:  state,
		dp:     cfg.DataPlane,
		client: NewClient(cfg.HTTPClient, cfg.ServerURL),
		wgPub:  wgPub,
	}, nil
}

// WireGuardPublicKey returns this node's WireGuard public key (what peers use to
// identify it). Useful for tests and diagnostics.
func (a *Agent) WireGuardPublicKey() [32]byte { return a.wgPub }

// Run brings up the data plane, then keeps a coordination session alive —
// reconnecting with exponential backoff — until ctx is cancelled.
func (a *Agent) Run(ctx context.Context) error {
	// Discover endpoints BEFORE the data plane binds the port: STUN reuses the
	// same UDP port, so it must run while the port is still free.
	a.discovered = a.discoverEndpoints()

	port, err := a.dp.Up(ctx, a.state.WireGuardPrivate, a.cfg.ListenPort)
	if err != nil {
		return fmt.Errorf("data plane up: %w", err)
	}
	defer a.dp.Close()

	// If we advertise subnet routes, prepare the host to forward/NAT for them.
	if len(a.cfg.AdvertiseRoutes) > 0 {
		if err := a.dp.EnableSubnetRouting(ctx, a.cfg.AdvertiseRoutes); err != nil {
			return fmt.Errorf("enable subnet routing: %w", err)
		}
	}

	// Start the local MagicDNS resolver, if enabled. It is reloaded from every
	// network map inside the session loop.
	if a.cfg.DNSManager != nil {
		if err := a.startDNS(); err != nil {
			return fmt.Errorf("start dns: %w", err)
		}
		defer a.stopDNS()
	}

	backoff := a.cfg.ReconnectBackoff
	const maxBackoff = 30 * time.Second

	for {
		err := a.session(ctx, port)
		if ctx.Err() != nil {
			return ctx.Err()
		}

		// Choose how long to wait before the next attempt:
		//  - awaiting approval: poll at a steady interval (not backing off),
		//  - other error: exponential backoff,
		//  - clean stream close: reset backoff and reconnect promptly.
		var wait time.Duration
		switch {
		case errors.Is(err, errPendingApproval):
			wait = a.cfg.ApprovalPollInterval
		case err != nil:
			backoff = min(backoff*2, maxBackoff)
			wait = backoff
		default:
			backoff = a.cfg.ReconnectBackoff
			wait = backoff
		}

		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(wait):
		}
	}
}

// session runs one register-then-stream cycle. It returns when the stream ends
// (nil for a clean close, non-nil on error).
func (a *Agent) session(ctx context.Context, port uint16) error {
	endpoints := a.advertisedEndpoints(port)

	reg, err := a.client.Register(ctx, RegisterParams{
		MachineKey:       a.state.MachinePublicKey(),
		NodeKey:          a.wgPub,
		AuthKey:          a.cfg.AuthKey,
		Tags:             a.cfg.Tags,
		Hostname:         a.cfg.Hostname,
		OS:               a.cfg.OS,
		Endpoints:        endpoints,
		AdvertisedRoutes: a.cfg.AdvertiseRoutes,
	})
	if err != nil {
		return fmt.Errorf("register: %w", err)
	}

	// Not yet active: recorded but awaiting approval. Surface the login URL once,
	// then signal Run to keep polling.
	if reg.NeedsApproval {
		if !a.notifiedPending {
			a.notifiedPending = true
			if a.cfg.OnPending != nil {
				a.cfg.OnPending(reg.AuthURL)
			}
		}
		return errPendingApproval
	}
	a.notifiedPending = false

	// Assign the addresses the control plane allocated to us.
	if err := a.dp.SetAddresses(ctx, hostPrefixes(reg.AssignedIPs)); err != nil {
		return fmt.Errorf("set addresses: %w", err)
	}

	stream, err := a.client.StreamNetworkMap(ctx, endpoints)
	if err != nil {
		return fmt.Errorf("open map stream: %w", err)
	}
	defer stream.Close()

	// Apply every map the server pushes until the stream ends.
	for stream.Receive() {
		msg := stream.Msg()
		peers, err := peerConfigsFromProto(msg.Peers)
		if err != nil {
			// A malformed peer shouldn't kill the session; skip this map.
			continue
		}
		if err := a.dp.SetPeers(ctx, peers); err != nil {
			return fmt.Errorf("set peers: %w", err)
		}
		a.applyDNS(ctx, msg)
	}
	return stream.Err()
}

// startDNS starts the local resolver listening on the configured address.
func (a *Agent) startDNS() error {
	a.dnsResolver = magicdns.NewResolver(magicdns.Config{}, nil)
	pc, err := net.ListenPacket("udp", a.cfg.DNSListenAddr.String())
	if err != nil {
		return fmt.Errorf("dns listen on %s: %w", a.cfg.DNSListenAddr, err)
	}
	srv, err := magicdns.Serve(pc, a.dnsResolver)
	if err != nil {
		return err
	}
	a.dnsServer = srv
	return nil
}

// stopDNS shuts the resolver down and restores the OS DNS configuration.
func (a *Agent) stopDNS() {
	if a.dnsServer != nil {
		_ = a.dnsServer.Shutdown()
	}
	if a.cfg.DNSManager != nil {
		_ = a.cfg.DNSManager.Close()
	}
}

// applyDNS reloads the resolver from a network map and (re)points the OS at it.
func (a *Agent) applyDNS(ctx context.Context, m *v1.NetworkMapResponse) {
	if a.dnsResolver == nil {
		return
	}
	cfg := dnsConfigFromMap(m)
	a.dnsResolver.Reload(cfg, dnsRecordsFromMap(m))
	if !cfg.MagicDNS {
		return
	}
	// Search domains = the network's list plus the base, so a bare "laptop"
	// resolves as "laptop.<base>".
	search := append([]string(nil), m.GetNetworkConfig().GetSearchDomains()...)
	if cfg.BaseDomain != "" {
		search = append(search, cfg.BaseDomain)
	}
	_ = a.cfg.DNSManager.Apply(ctx, a.cfg.DNSListenAddr, search)
}

// advertisedEndpoints resolves the endpoints to advertise: discovered ones
// (local + STUN-reflexive) plus anything from the AdvertisedEndpoints hook.
func (a *Agent) advertisedEndpoints(port uint16) []netip.AddrPort {
	eps := append([]netip.AddrPort(nil), a.discovered...)
	if a.cfg.AdvertisedEndpoints != nil {
		eps = append(eps, a.cfg.AdvertisedEndpoints(port)...)
	}
	return dedupeAddrPorts(eps)
}

// discoverEndpoints enumerates local IPv4 addresses and, via STUN, this node's
// NAT-reflexive endpoint — the addresses peers can try to reach it at. STUN
// requires a fixed listen port (it queries from that port so the discovered
// mapping matches WireGuard's).
func (a *Agent) discoverEndpoints() []netip.AddrPort {
	port := a.cfg.ListenPort
	if port == 0 || len(a.cfg.STUNServers) == 0 {
		return nil
	}
	var eps []netip.AddrPort
	for _, ip := range localIPv4Addrs() {
		eps = append(eps, netip.AddrPortFrom(ip, port))
	}
	for _, s := range a.cfg.STUNServers {
		if ap, err := stun.Discover(s, port); err == nil {
			eps = append(eps, ap)
		}
	}
	return dedupeAddrPorts(eps)
}

// localIPv4Addrs returns the node's non-loopback IPv4 interface addresses.
func localIPv4Addrs() []netip.Addr {
	ifaces, err := net.Interfaces()
	if err != nil {
		return nil
	}
	var out []netip.Addr
	for _, ifc := range ifaces {
		if ifc.Flags&net.FlagUp == 0 || ifc.Flags&net.FlagLoopback != 0 {
			continue
		}
		addrs, _ := ifc.Addrs()
		for _, a := range addrs {
			ipn, ok := a.(*net.IPNet)
			if !ok {
				continue
			}
			ip, ok := netip.AddrFromSlice(ipn.IP)
			if !ok {
				continue
			}
			if ip = ip.Unmap(); ip.Is4() && !ip.IsLoopback() && !ip.IsLinkLocalUnicast() {
				out = append(out, ip)
			}
		}
	}
	return out
}

// dedupeAddrPorts removes duplicate/invalid endpoints, preserving order.
func dedupeAddrPorts(eps []netip.AddrPort) []netip.AddrPort {
	seen := make(map[netip.AddrPort]bool, len(eps))
	out := make([]netip.AddrPort, 0, len(eps))
	for _, e := range eps {
		if e.IsValid() && !seen[e] {
			seen[e] = true
			out = append(out, e)
		}
	}
	return out
}

// peerConfigsFromProto converts wire peers into data-plane peer configs.
func peerConfigsFromProto(ps []*v1.Peer) ([]PeerConfig, error) {
	out := make([]PeerConfig, 0, len(ps))
	for _, p := range ps {
		if len(p.NodeKey) != 32 {
			return nil, fmt.Errorf("peer %q: bad key length %d", p.NodeId, len(p.NodeKey))
		}
		var pk [32]byte
		copy(pk[:], p.NodeKey)

		allowed, err := parsePrefixes(p.AllowedIps)
		if err != nil {
			return nil, err
		}

		// Pick the best endpoint: prefer a publicly-routable (non-private) address
		// — a peer's NAT-reflexive endpoint — over a private LAN address, so nodes
		// behind different NATs connect via their reflexive endpoints. Falls back
		// to the first valid endpoint (e.g. same-LAN peers).
		var endpoint, firstValid netip.AddrPort
		for _, e := range p.Endpoints {
			ap, err := netip.ParseAddrPort(e)
			if err != nil {
				continue
			}
			if !firstValid.IsValid() {
				firstValid = ap
			}
			if a := ap.Addr(); !a.IsPrivate() && !a.IsLoopback() && !a.IsLinkLocalUnicast() {
				endpoint = ap
				break
			}
		}
		if !endpoint.IsValid() {
			endpoint = firstValid
		}

		out = append(out, PeerConfig{PublicKey: pk, AllowedIPs: allowed, Endpoint: endpoint})
	}
	return out, nil
}
