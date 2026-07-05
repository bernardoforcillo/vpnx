package core

import (
	"net/netip"
	"regexp"
	"time"
)

// This file holds the domain model: plain Go structs with no I/O and no
// dependency on the generated protobuf types. The server maps between these and
// the wire types at the API boundary. Keeping the core proto-free means a
// vertical product can depend on `core` for its data model without pulling in
// ConnectRPC.

// ── Identifiers ──────────────────────────────────────────────────────────────
//
// IDs are distinct string types rather than bare strings so the compiler stops
// us from, say, passing a UserID where a NodeID is expected.

type NetworkID string
type UserID string
type NodeID string

// ── Entities ─────────────────────────────────────────────────────────────────

// Network is the top-level tenancy boundary. Every User, Node, IP allocation
// and policy decision is scoped to exactly one Network. The default binary uses
// a single network, but the model supports many isolated networks in one server.
type Network struct {
	ID   NetworkID
	Name string
	// DNSNameBase is the base domain MagicDNS names hang off of, e.g.
	// "vpnx.internal" (node "laptop" resolves as "laptop.vpnx.internal").
	DNSNameBase string
	// DNS holds the network's resolver settings, distributed to every node.
	DNS DNSConfig
	// STUNServers are host:port STUN servers nodes use to discover their
	// NAT-reflexive endpoint.
	STUNServers []string
	CreatedAt   time.Time
}

// DNSConfig is the network-wide resolver configuration handed to each node.
type DNSConfig struct {
	// MagicDNS enables resolving mesh node names to their addresses.
	MagicDNS bool
	// Nameservers are the global upstream resolvers for non-mesh queries.
	Nameservers []netip.Addr
	// SearchDomains are appended to unqualified names.
	SearchDomains []string
	// Routes are split-DNS rules: a domain suffix resolved via specific servers.
	Routes []DNSRoute
}

// DNSRoute is one split-DNS rule.
type DNSRoute struct {
	Domain      string
	Nameservers []netip.Addr
}

// User owns nodes within a network. For now users are created at bootstrap;
// real identity providers (OIDC/SSO) arrive later.
type User struct {
	ID        UserID
	NetworkID NetworkID
	// Subject is the external identity subject (e.g. an OIDC "sub" or an email).
	Subject   string
	Display   string
	CreatedAt time.Time
}

// Node is a single enrolled device.
type Node struct {
	ID        NodeID
	NetworkID NetworkID
	UserID    UserID

	// MachineKey is the stable identity; NodeKey is the (rotatable) WireGuard
	// public key; DiscoKey is reserved for NAT traversal (may be zero for now).
	MachineKey MachineKey
	NodeKey    NodeKey
	DiscoKey   DiscoKey

	// IPs are the mesh addresses allocated to this node by the IPAllocator.
	IPs []netip.Addr

	// Endpoints are socket addresses at which peers can currently reach this
	// node. Updated via the UpdateEndpoints RPC.
	Endpoints []netip.AddrPort

	// Tags categorize the node (e.g. "tag:server"). Stored now, enforced by the
	// policy engine later.
	Tags []string

	// AdvertisedRoutes are CIDRs this node offers to route for (subnet router).
	// ApprovedRoutes is the operator-approved subset actually distributed to
	// peers as extra allowed IPs. A route must be advertised to be approvable.
	AdvertisedRoutes []netip.Prefix
	ApprovedRoutes   []netip.Prefix

	// DNSAliases are extra DNS names for this node, beyond <hostname>.<base>.
	DNSAliases []string

	Hostname string
	OS       string

	// Approved reports whether the node has cleared authentication and may
	// participate in the mesh. Nodes registered via a credential that requires
	// approval start unapproved (no session token, invisible to peers) until an
	// operator or an interactive login approves them.
	Approved bool

	CreatedAt time.Time
	LastSeen  time.Time
	// Expiry is when the node's authorization lapses; the zero value means
	// "never expires". Enforcement is deferred to a later milestone.
	Expiry time.Time
}

// ── Computed views ───────────────────────────────────────────────────────────

// Peer is one entry in a node's network map: another node that the requesting
// node is allowed to reach, plus everything needed to build a WireGuard tunnel
// to it. Peers are produced by the PolicyEngine, never stored directly.
type Peer struct {
	NodeID  NodeID
	NodeKey NodeKey
	// AllowedIPs are the CIDR prefixes routed to this peer: its own addresses as
	// host routes (/32, /128) plus any approved subnet routes it advertises.
	AllowedIPs []netip.Prefix
	Endpoints  []netip.AddrPort
	Tags       []string
	Hostname   string
	// IPs are the peer's own mesh addresses (its DNS A/AAAA records), distinct
	// from AllowedIPs which may also include advertised subnet routes.
	IPs []netip.Addr
	// DNSAliases are extra DNS names for this peer.
	DNSAliases []string
}

// NetworkMap is the complete per-node view streamed to an agent: who it is, who
// it may reach, network-wide config, and a monotonic version for change
// detection.
type NetworkMap struct {
	Self    *Node
	Peers   []Peer
	Config  NetworkConfig
	Version uint64
}

// NetworkConfig carries network-wide settings surfaced to every node.
type NetworkConfig struct {
	NetworkID   NetworkID
	DNSNameBase string
	DNS         DNSConfig
	STUNServers []string
}

// ── Validation helpers ───────────────────────────────────────────────────────

// tagPattern constrains tags to a small, predictable shape: the "tag:" prefix
// followed by lowercase letters, digits and hyphens. This mirrors the
// convention ACL systems use and keeps tags safe to embed in policy files later.
var tagPattern = regexp.MustCompile(`^tag:[a-z0-9-]+$`)

// ValidateTag reports whether a single tag is well-formed.
func ValidateTag(tag string) bool { return tagPattern.MatchString(tag) }

// ValidateTags returns ErrInvalidArgument if any tag is malformed. It is called
// at the API boundary before tags are persisted.
func ValidateTags(tags []string) error {
	for _, t := range tags {
		if !ValidateTag(t) {
			return ErrInvalidArgument
		}
	}
	return nil
}
