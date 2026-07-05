package pg

import (
	"encoding/json"
	"errors"
	"net/netip"
	"time"

	"github.com/bernardoforcillo/drops"
	"github.com/bernardoforcillo/drops/pg"

	"github.com/bernardoforcillo/vpnx/core"
)

// Column selection lists (Col[T] implements drops.Expression).
var (
	netCols  = []drops.Expression{netID, netName, netDNSBase, netDNS, netSTUN, netCreated}
	userCols = []drops.Expression{userID, userNet, userSubject, userDisplay, userCreated}
	nodeCols = []drops.Expression{
		nodeID, nodeNet, nodeUser, nodeMachineKey, nodeNodeKey, nodeDiscoKey,
		nodeIPs, nodeEndpoints, nodeTags, nodeAdvRoutes, nodeApprRoutes, nodeDNSAliases,
		nodeHostname, nodeOS, nodeApproved, nodeCreated, nodeLastSeen, nodeExpiry,
	}
)

// ── scan targets ─────────────────────────────────────────────────────────────

type netRow struct {
	ID          string          `drop:"id"`
	Name        string          `drop:"name"`
	DNSNameBase string          `drop:"dns_name_base"`
	DNS         json.RawMessage `drop:"dns"`
	STUNServers json.RawMessage `drop:"stun_servers"`
	CreatedAt   time.Time       `drop:"created_at"`
}

type userRow struct {
	ID        string    `drop:"id"`
	NetworkID string    `drop:"network_id"`
	Subject   string    `drop:"subject"`
	Display   string    `drop:"display"`
	CreatedAt time.Time `drop:"created_at"`
}

type nodeRow struct {
	ID               string          `drop:"id"`
	NetworkID        string          `drop:"network_id"`
	UserID           string          `drop:"user_id"`
	MachineKey       []byte          `drop:"machine_key"`
	NodeKey          []byte          `drop:"node_key"`
	DiscoKey         []byte          `drop:"disco_key"`
	IPs              json.RawMessage `drop:"ips"`
	Endpoints        json.RawMessage `drop:"endpoints"`
	Tags             json.RawMessage `drop:"tags"`
	AdvertisedRoutes json.RawMessage `drop:"advertised_routes"`
	ApprovedRoutes   json.RawMessage `drop:"approved_routes"`
	DNSAliases       json.RawMessage `drop:"dns_aliases"`
	Hostname         string          `drop:"hostname"`
	OS               string          `drop:"os"`
	Approved         bool            `drop:"approved"`
	CreatedAt        time.Time       `drop:"created_at"`
	LastSeen         time.Time       `drop:"last_seen"`
	Expiry           time.Time       `drop:"expiry"`
}

// ── DNS config JSON shape ────────────────────────────────────────────────────

type dnsJSON struct {
	MagicDNS      bool           `json:"magic_dns"`
	Nameservers   []string       `json:"nameservers"`
	SearchDomains []string       `json:"search_domains"`
	Routes        []dnsRouteJSON `json:"routes"`
}

type dnsRouteJSON struct {
	Domain      string   `json:"domain"`
	Nameservers []string `json:"nameservers"`
}

// ── error mapping ────────────────────────────────────────────────────────────

// mapErr translates drops/PostgreSQL errors into core sentinels.
func mapErr(err error) error {
	switch {
	case err == nil:
		return nil
	case errors.Is(err, pg.ErrNoRows):
		return core.ErrNotFound
	case errors.Is(err, pg.ErrUniqueViolation):
		return core.ErrAlreadyExists
	case errors.Is(err, pg.ErrForeignKeyViolation):
		return core.ErrNotFound // a referenced network does not exist
	default:
		return err
	}
}

// ── row → core ───────────────────────────────────────────────────────────────

func networkFromRow(r netRow) *core.Network {
	return &core.Network{
		ID:          core.NetworkID(r.ID),
		Name:        r.Name,
		DNSNameBase: r.DNSNameBase,
		DNS:         dnsFromJSON(r.DNS),
		STUNServers: jsonToStrings(r.STUNServers),
		CreatedAt:   r.CreatedAt,
	}
}

func userFromRow(r userRow) *core.User {
	return &core.User{
		ID:        core.UserID(r.ID),
		NetworkID: core.NetworkID(r.NetworkID),
		Subject:   r.Subject,
		Display:   r.Display,
		CreatedAt: r.CreatedAt,
	}
}

func nodeFromRow(r nodeRow) (*core.Node, error) {
	mk, err := core.NewMachineKey(r.MachineKey)
	if err != nil {
		return nil, err
	}
	nk, err := core.NewNodeKey(r.NodeKey)
	if err != nil {
		return nil, err
	}
	dk, err := core.NewDiscoKey(r.DiscoKey)
	if err != nil {
		return nil, err
	}
	return &core.Node{
		ID:               core.NodeID(r.ID),
		NetworkID:        core.NetworkID(r.NetworkID),
		UserID:           core.UserID(r.UserID),
		MachineKey:       mk,
		NodeKey:          nk,
		DiscoKey:         dk,
		IPs:              jsonToAddrs(r.IPs),
		Endpoints:        jsonToAddrPorts(r.Endpoints),
		Tags:             jsonToStrings(r.Tags),
		AdvertisedRoutes: jsonToPrefixes(r.AdvertisedRoutes),
		ApprovedRoutes:   jsonToPrefixes(r.ApprovedRoutes),
		DNSAliases:       jsonToStrings(r.DNSAliases),
		Hostname:         r.Hostname,
		OS:               r.OS,
		Approved:         r.Approved,
		CreatedAt:        r.CreatedAt,
		LastSeen:         r.LastSeen,
		Expiry:           r.Expiry,
	}, nil
}

// ── JSON (de)serialization of typed slices ───────────────────────────────────

func marshal(v any) json.RawMessage {
	b, _ := json.Marshal(v)
	return b
}

func addrsToJSON(a []netip.Addr) json.RawMessage    { return marshal(stringify(a)) }
func addrPortsToJSON(a []netip.AddrPort) json.RawMessage {
	return marshal(stringify(a))
}
func prefixesToJSON(p []netip.Prefix) json.RawMessage { return marshal(stringify(p)) }

// stringify renders any slice of fmt.Stringer-like netip values to []string.
func stringify[T interface{ String() string }](in []T) []string {
	out := make([]string, len(in))
	for i, v := range in {
		out[i] = v.String()
	}
	return out
}

func jsonToStrings(raw json.RawMessage) []string {
	var ss []string
	_ = json.Unmarshal(raw, &ss)
	return ss
}

func jsonToAddrs(raw json.RawMessage) []netip.Addr {
	var out []netip.Addr
	for _, s := range jsonToStrings(raw) {
		if a, err := netip.ParseAddr(s); err == nil {
			out = append(out, a)
		}
	}
	return out
}

func jsonToAddrPorts(raw json.RawMessage) []netip.AddrPort {
	var out []netip.AddrPort
	for _, s := range jsonToStrings(raw) {
		if a, err := netip.ParseAddrPort(s); err == nil {
			out = append(out, a)
		}
	}
	return out
}

func jsonToPrefixes(raw json.RawMessage) []netip.Prefix {
	var out []netip.Prefix
	for _, s := range jsonToStrings(raw) {
		if p, err := netip.ParsePrefix(s); err == nil {
			out = append(out, p)
		}
	}
	return out
}

func dnsToJSON(c core.DNSConfig) json.RawMessage {
	j := dnsJSON{MagicDNS: c.MagicDNS, Nameservers: stringify(c.Nameservers), SearchDomains: c.SearchDomains}
	for _, r := range c.Routes {
		j.Routes = append(j.Routes, dnsRouteJSON{Domain: r.Domain, Nameservers: stringify(r.Nameservers)})
	}
	return marshal(j)
}

func dnsFromJSON(raw json.RawMessage) core.DNSConfig {
	var j dnsJSON
	_ = json.Unmarshal(raw, &j)
	c := core.DNSConfig{MagicDNS: j.MagicDNS, Nameservers: parseAddrs(j.Nameservers), SearchDomains: j.SearchDomains}
	for _, r := range j.Routes {
		c.Routes = append(c.Routes, core.DNSRoute{Domain: r.Domain, Nameservers: parseAddrs(r.Nameservers)})
	}
	return c
}

func parseAddrs(ss []string) []netip.Addr {
	out := make([]netip.Addr, 0, len(ss))
	for _, s := range ss {
		if a, err := netip.ParseAddr(s); err == nil {
			out = append(out, a)
		}
	}
	return out
}
