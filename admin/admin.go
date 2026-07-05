// Package admin implements the operator-facing AdminService: a ConnectRPC
// handler over the server's operator seams (network/device/route management) and
// an optional pre-auth key manager. It is protected by a static admin bearer
// token checked by an interceptor.
//
// It is a thin translation layer: parse/validate the wire request → call the
// server (or key manager) → map the result back. All the real logic lives in the
// server and the authenticator.
package admin

import (
	"context"
	"crypto/subtle"
	"errors"
	"fmt"
	"net/http"
	"net/netip"
	"strings"
	"time"

	"connectrpc.com/connect"

	"github.com/bernardoforcillo/vpnx/auth/preauth"
	"github.com/bernardoforcillo/vpnx/core"
	v1 "github.com/bernardoforcillo/vpnx/gen/vpnx/v1"
	"github.com/bernardoforcillo/vpnx/gen/vpnx/v1/vpnxv1connect"
	"github.com/bernardoforcillo/vpnx/server"
)

// PreAuthKeys is the pre-auth key management surface the admin API drives. It is
// satisfied by *preauth.Authenticator; pass nil to disable key management.
type PreAuthKeys interface {
	CreateKey(preauth.KeySpec) (*preauth.Key, error)
	RevokeKey(value string) error
	ListKeys() []*preauth.Key
}

// Handler implements vpnxv1connect.AdminServiceHandler.
type Handler struct {
	srv  *server.Server
	keys PreAuthKeys
}

var _ vpnxv1connect.AdminServiceHandler = (*Handler)(nil)

// New builds the admin ConnectRPC handler, guarded by adminToken. keys may be
// nil (pre-auth key RPCs then return Unimplemented). It returns the mount path
// and handler.
func New(srv *server.Server, keys PreAuthKeys, adminToken string) (string, http.Handler) {
	h := &Handler{srv: srv, keys: keys}
	return vpnxv1connect.NewAdminServiceHandler(h, connect.WithInterceptors(newAuth(adminToken)))
}

// ── networks ─────────────────────────────────────────────────────────────────

func (h *Handler) CreateNetwork(ctx context.Context, req *connect.Request[v1.CreateNetworkRequest]) (*connect.Response[v1.CreateNetworkResponse], error) {
	n, err := networkFromProto(req.Msg.GetNetwork())
	if err != nil {
		return nil, toConnect(err)
	}
	if n.ID == "" {
		return nil, toConnect(fmt.Errorf("%w: network id is required", core.ErrInvalidArgument))
	}
	n.CreatedAt = time.Now()
	if err := h.srv.CreateNetwork(ctx, n); err != nil {
		return nil, toConnect(err)
	}
	return connect.NewResponse(&v1.CreateNetworkResponse{Network: networkToProto(n)}), nil
}

func (h *Handler) ListNetworks(ctx context.Context, _ *connect.Request[v1.ListNetworksRequest]) (*connect.Response[v1.ListNetworksResponse], error) {
	nets, err := h.srv.ListNetworks(ctx)
	if err != nil {
		return nil, toConnect(err)
	}
	out := &v1.ListNetworksResponse{}
	for _, n := range nets {
		out.Networks = append(out.Networks, networkToProto(n))
	}
	return connect.NewResponse(out), nil
}

func (h *Handler) UpdateNetwork(ctx context.Context, req *connect.Request[v1.UpdateNetworkRequest]) (*connect.Response[v1.UpdateNetworkResponse], error) {
	n, err := networkFromProto(req.Msg.GetNetwork())
	if err != nil {
		return nil, toConnect(err)
	}
	// Preserve the original creation time.
	if existing, err := h.srv.GetNetwork(ctx, n.ID); err == nil {
		n.CreatedAt = existing.CreatedAt
	}
	if err := h.srv.UpdateNetwork(ctx, n); err != nil {
		return nil, toConnect(err)
	}
	return connect.NewResponse(&v1.UpdateNetworkResponse{Network: networkToProto(n)}), nil
}

func (h *Handler) DeleteNetwork(ctx context.Context, req *connect.Request[v1.DeleteNetworkRequest]) (*connect.Response[v1.DeleteNetworkResponse], error) {
	if err := h.srv.DeleteNetwork(ctx, core.NetworkID(req.Msg.GetNetworkId())); err != nil {
		return nil, toConnect(err)
	}
	return connect.NewResponse(&v1.DeleteNetworkResponse{}), nil
}

// ── nodes ────────────────────────────────────────────────────────────────────

func (h *Handler) ListNodes(ctx context.Context, req *connect.Request[v1.ListNodesRequest]) (*connect.Response[v1.ListNodesResponse], error) {
	networkID := core.NetworkID(req.Msg.GetNetworkId())
	nodes, err := h.srv.ListNodes(ctx, networkID)
	if err != nil {
		return nil, toConnect(err)
	}
	out := &v1.ListNodesResponse{}
	for _, n := range nodes {
		if req.Msg.GetPendingOnly() && n.Approved {
			continue
		}
		out.Nodes = append(out.Nodes, nodeToProto(n))
	}
	return connect.NewResponse(out), nil
}

func (h *Handler) ApproveNode(ctx context.Context, req *connect.Request[v1.ApproveNodeRequest]) (*connect.Response[v1.ApproveNodeResponse], error) {
	if err := h.srv.Approve(ctx, core.NetworkID(req.Msg.GetNetworkId()), core.NodeID(req.Msg.GetNodeId())); err != nil {
		return nil, toConnect(err)
	}
	return connect.NewResponse(&v1.ApproveNodeResponse{}), nil
}

func (h *Handler) DeleteNode(ctx context.Context, req *connect.Request[v1.DeleteNodeRequest]) (*connect.Response[v1.DeleteNodeResponse], error) {
	if err := h.srv.DeleteNode(ctx, core.NetworkID(req.Msg.GetNetworkId()), core.NodeID(req.Msg.GetNodeId())); err != nil {
		return nil, toConnect(err)
	}
	return connect.NewResponse(&v1.DeleteNodeResponse{}), nil
}

func (h *Handler) ApproveRoutes(ctx context.Context, req *connect.Request[v1.ApproveRoutesRequest]) (*connect.Response[v1.ApproveRoutesResponse], error) {
	routes, err := parsePrefixes(req.Msg.GetRoutes())
	if err != nil {
		return nil, toConnect(err)
	}
	if err := h.srv.ApproveRoutes(ctx, core.NetworkID(req.Msg.GetNetworkId()), core.NodeID(req.Msg.GetNodeId()), routes); err != nil {
		return nil, toConnect(err)
	}
	return connect.NewResponse(&v1.ApproveRoutesResponse{}), nil
}

// ── pre-auth keys ────────────────────────────────────────────────────────────

func (h *Handler) CreatePreAuthKey(_ context.Context, req *connect.Request[v1.CreatePreAuthKeyRequest]) (*connect.Response[v1.CreatePreAuthKeyResponse], error) {
	if h.keys == nil {
		return nil, connect.NewError(connect.CodeUnimplemented, errors.New("pre-auth key management is not enabled"))
	}
	m := req.Msg
	key, err := h.keys.CreateKey(preauth.KeySpec{
		NetworkID:        core.NetworkID(m.GetNetworkId()),
		UserID:           core.UserID(m.GetUserId()),
		Reusable:         m.GetReusable(),
		RequiresApproval: m.GetRequiresApproval(),
		TTL:              time.Duration(m.GetTtlSeconds()) * time.Second,
		Tags:             m.GetTags(),
	})
	if err != nil {
		return nil, toConnect(err)
	}
	return connect.NewResponse(&v1.CreatePreAuthKeyResponse{Key: keyToProto(key)}), nil
}

func (h *Handler) ListPreAuthKeys(_ context.Context, _ *connect.Request[v1.ListPreAuthKeysRequest]) (*connect.Response[v1.ListPreAuthKeysResponse], error) {
	if h.keys == nil {
		return nil, connect.NewError(connect.CodeUnimplemented, errors.New("pre-auth key management is not enabled"))
	}
	out := &v1.ListPreAuthKeysResponse{}
	for _, k := range h.keys.ListKeys() {
		out.Keys = append(out.Keys, keyToProto(k))
	}
	return connect.NewResponse(out), nil
}

func (h *Handler) RevokePreAuthKey(_ context.Context, req *connect.Request[v1.RevokePreAuthKeyRequest]) (*connect.Response[v1.RevokePreAuthKeyResponse], error) {
	if h.keys == nil {
		return nil, connect.NewError(connect.CodeUnimplemented, errors.New("pre-auth key management is not enabled"))
	}
	if err := h.keys.RevokeKey(req.Msg.GetValue()); err != nil {
		return nil, toConnect(err)
	}
	return connect.NewResponse(&v1.RevokePreAuthKeyResponse{}), nil
}

// ── mapping helpers ──────────────────────────────────────────────────────────

func networkToProto(n *core.Network) *v1.AdminNetwork {
	return &v1.AdminNetwork{
		Id:            string(n.ID),
		Name:          n.Name,
		DnsNameBase:   n.DNSNameBase,
		MagicDns:      n.DNS.MagicDNS,
		Nameservers:   addrsToStrings(n.DNS.Nameservers),
		SearchDomains: n.DNS.SearchDomains,
		StunServers:   n.STUNServers,
		CreatedAt:     unixOrZero(n.CreatedAt),
	}
}

func networkFromProto(an *v1.AdminNetwork) (*core.Network, error) {
	if an == nil {
		return nil, fmt.Errorf("%w: network is required", core.ErrInvalidArgument)
	}
	ns, err := parseAddrs(an.GetNameservers())
	if err != nil {
		return nil, err
	}
	return &core.Network{
		ID:          core.NetworkID(an.GetId()),
		Name:        an.GetName(),
		DNSNameBase: an.GetDnsNameBase(),
		DNS: core.DNSConfig{
			MagicDNS:      an.GetMagicDns(),
			Nameservers:   ns,
			SearchDomains: an.GetSearchDomains(),
		},
		STUNServers: an.GetStunServers(),
	}, nil
}

func nodeToProto(n *core.Node) *v1.AdminNode {
	return &v1.AdminNode{
		NodeId:           string(n.ID),
		UserId:           string(n.UserID),
		Hostname:         n.Hostname,
		Os:               n.OS,
		Approved:         n.Approved,
		Tags:             n.Tags,
		Ips:              addrsToStrings(n.IPs),
		Endpoints:        addrPortsToStrings(n.Endpoints),
		AdvertisedRoutes: prefixesToStrings(n.AdvertisedRoutes),
		ApprovedRoutes:   prefixesToStrings(n.ApprovedRoutes),
		CreatedAt:        unixOrZero(n.CreatedAt),
		LastSeen:         unixOrZero(n.LastSeen),
	}
}

func keyToProto(k *preauth.Key) *v1.AdminPreAuthKey {
	return &v1.AdminPreAuthKey{
		Value:            k.Value,
		NetworkId:        string(k.NetworkID),
		UserId:           string(k.UserID),
		Reusable:         k.Reusable,
		RequiresApproval: k.RequiresApproval,
		Uses:             int32(k.Uses),
		Tags:             k.Tags,
		ExpiresAt:        unixOrZero(k.ExpiresAt),
		Revoked:          k.Revoked,
	}
}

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

func parseAddrs(ss []string) ([]netip.Addr, error) {
	out := make([]netip.Addr, 0, len(ss))
	for _, s := range ss {
		a, err := netip.ParseAddr(s)
		if err != nil {
			return nil, fmt.Errorf("%w: bad address %q", core.ErrInvalidArgument, s)
		}
		out = append(out, a)
	}
	return out, nil
}

func parsePrefixes(ss []string) ([]netip.Prefix, error) {
	out := make([]netip.Prefix, 0, len(ss))
	for _, s := range ss {
		p, err := netip.ParsePrefix(s)
		if err != nil {
			return nil, fmt.Errorf("%w: bad route %q", core.ErrInvalidArgument, s)
		}
		out = append(out, p)
	}
	return out, nil
}

func unixOrZero(t time.Time) int64 {
	if t.IsZero() {
		return 0
	}
	return t.Unix()
}

// toConnect maps domain errors to ConnectRPC codes.
func toConnect(err error) error {
	switch {
	case err == nil:
		return nil
	case errors.Is(err, core.ErrNotFound):
		return connect.NewError(connect.CodeNotFound, err)
	case errors.Is(err, core.ErrAlreadyExists):
		return connect.NewError(connect.CodeAlreadyExists, err)
	case errors.Is(err, core.ErrInvalidArgument), errors.Is(err, core.ErrInvalidKey):
		return connect.NewError(connect.CodeInvalidArgument, err)
	default:
		return connect.NewError(connect.CodeInternal, err)
	}
}

// ── admin-token interceptor ──────────────────────────────────────────────────

type authInterceptor struct{ token string }

func newAuth(token string) *authInterceptor { return &authInterceptor{token: token} }

func (i *authInterceptor) check(header http.Header) error {
	tok, ok := strings.CutPrefix(header.Get("Authorization"), "Bearer ")
	if i.token == "" || !ok || subtle.ConstantTimeCompare([]byte(tok), []byte(i.token)) != 1 {
		return connect.NewError(connect.CodeUnauthenticated, errors.New("admin: invalid or missing token"))
	}
	return nil
}

func (i *authInterceptor) WrapUnary(next connect.UnaryFunc) connect.UnaryFunc {
	return func(ctx context.Context, req connect.AnyRequest) (connect.AnyResponse, error) {
		if err := i.check(req.Header()); err != nil {
			return nil, err
		}
		return next(ctx, req)
	}
}

func (i *authInterceptor) WrapStreamingHandler(next connect.StreamingHandlerFunc) connect.StreamingHandlerFunc {
	return func(ctx context.Context, conn connect.StreamingHandlerConn) error {
		if err := i.check(conn.RequestHeader()); err != nil {
			return err
		}
		return next(ctx, conn)
	}
}

func (i *authInterceptor) WrapStreamingClient(next connect.StreamingClientFunc) connect.StreamingClientFunc {
	return next
}
