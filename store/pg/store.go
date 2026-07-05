package pg

import (
	"context"

	"github.com/bernardoforcillo/drops/pg"

	"github.com/bernardoforcillo/vpnx/core"
)

// notFoundIfNoRows returns ErrNotFound when an UPDATE/DELETE affected no rows.
func notFoundIfNoRows(res interface{ RowsAffected() (int64, error) }, err error) error {
	if err != nil {
		return mapErr(err)
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return core.ErrNotFound
	}
	return nil
}

// ── Networks ─────────────────────────────────────────────────────────────────

func (s *Store) CreateNetwork(ctx context.Context, n *core.Network) error {
	_, err := s.db.Insert(networks).Row(
		netID.Val(string(n.ID)),
		netName.Val(n.Name),
		netDNSBase.Val(n.DNSNameBase),
		netDNS.Val(dnsToJSON(n.DNS)),
		netSTUN.Val(marshal(n.STUNServers)),
		netCreated.Val(n.CreatedAt),
	).Exec(ctx)
	return mapErr(err)
}

func (s *Store) GetNetwork(ctx context.Context, id core.NetworkID) (*core.Network, error) {
	var r netRow
	if err := s.db.Select(netCols...).From(networks).Where(netID.Eq(string(id))).One(ctx, &r); err != nil {
		return nil, mapErr(err)
	}
	return networkFromRow(r), nil
}

func (s *Store) UpdateNetwork(ctx context.Context, n *core.Network) error {
	res, err := s.db.Update(networks).Set(
		netName.Val(n.Name),
		netDNSBase.Val(n.DNSNameBase),
		netDNS.Val(dnsToJSON(n.DNS)),
		netSTUN.Val(marshal(n.STUNServers)),
		netCreated.Val(n.CreatedAt),
	).Where(netID.Eq(string(n.ID))).Exec(ctx)
	return notFoundIfNoRows(res, err)
}

func (s *Store) ListNetworks(ctx context.Context) ([]*core.Network, error) {
	var rows []netRow
	if err := s.db.Select(netCols...).From(networks).All(ctx, &rows); err != nil {
		return nil, mapErr(err)
	}
	out := make([]*core.Network, len(rows))
	for i, r := range rows {
		out[i] = networkFromRow(r)
	}
	return out, nil
}

func (s *Store) DeleteNetwork(ctx context.Context, id core.NetworkID) error {
	res, err := s.db.Delete(networks).Where(netID.Eq(string(id))).Exec(ctx)
	return notFoundIfNoRows(res, err)
}

// ── Users ────────────────────────────────────────────────────────────────────

func (s *Store) CreateUser(ctx context.Context, u *core.User) error {
	_, err := s.db.Insert(users).Row(
		userID.Val(string(u.ID)),
		userNet.Val(string(u.NetworkID)),
		userSubject.Val(u.Subject),
		userDisplay.Val(u.Display),
		userCreated.Val(u.CreatedAt),
	).Exec(ctx)
	return mapErr(err)
}

func (s *Store) GetUser(ctx context.Context, networkID core.NetworkID, id core.UserID) (*core.User, error) {
	var r userRow
	err := s.db.Select(userCols...).From(users).
		Where(pg.And(userNet.Eq(string(networkID)), userID.Eq(string(id)))).
		One(ctx, &r)
	if err != nil {
		return nil, mapErr(err)
	}
	return userFromRow(r), nil
}

// ── Nodes ────────────────────────────────────────────────────────────────────

func (s *Store) CreateNode(ctx context.Context, n *core.Node) error {
	_, err := s.db.Insert(nodes).Row(nodeValues(n)...).Exec(ctx)
	return mapErr(err)
}

func (s *Store) GetNode(ctx context.Context, networkID core.NetworkID, id core.NodeID) (*core.Node, error) {
	var r nodeRow
	err := s.db.Select(nodeCols...).From(nodes).
		Where(pg.And(nodeNet.Eq(string(networkID)), nodeID.Eq(string(id)))).
		One(ctx, &r)
	if err != nil {
		return nil, mapErr(err)
	}
	return nodeFromRow(r)
}

func (s *Store) GetNodeByMachineKey(ctx context.Context, networkID core.NetworkID, key core.MachineKey) (*core.Node, error) {
	var r nodeRow
	err := s.db.Select(nodeCols...).From(nodes).
		Where(pg.And(nodeNet.Eq(string(networkID)), nodeMachineKey.Eq(key.Bytes()))).
		One(ctx, &r)
	if err != nil {
		return nil, mapErr(err)
	}
	return nodeFromRow(r)
}

func (s *Store) UpdateNode(ctx context.Context, n *core.Node) error {
	res, err := s.db.Update(nodes).Set(
		nodeUser.Val(string(n.UserID)),
		nodeNodeKey.Val(n.NodeKey.Bytes()),
		nodeDiscoKey.Val(n.DiscoKey.Bytes()),
		nodeMachineKey.Val(n.MachineKey.Bytes()),
		nodeIPs.Val(addrsToJSON(n.IPs)),
		nodeEndpoints.Val(addrPortsToJSON(n.Endpoints)),
		nodeTags.Val(marshal(n.Tags)),
		nodeAdvRoutes.Val(prefixesToJSON(n.AdvertisedRoutes)),
		nodeApprRoutes.Val(prefixesToJSON(n.ApprovedRoutes)),
		nodeDNSAliases.Val(marshal(n.DNSAliases)),
		nodeHostname.Val(n.Hostname),
		nodeOS.Val(n.OS),
		nodeApproved.Val(n.Approved),
		nodeLastSeen.Val(n.LastSeen),
		nodeExpiry.Val(n.Expiry),
	).Where(pg.And(nodeNet.Eq(string(n.NetworkID)), nodeID.Eq(string(n.ID)))).Exec(ctx)
	return notFoundIfNoRows(res, err)
}

func (s *Store) ListNodes(ctx context.Context, networkID core.NetworkID) ([]*core.Node, error) {
	var rows []nodeRow
	if err := s.db.Select(nodeCols...).From(nodes).Where(nodeNet.Eq(string(networkID))).All(ctx, &rows); err != nil {
		return nil, mapErr(err)
	}
	out := make([]*core.Node, 0, len(rows))
	for _, r := range rows {
		n, err := nodeFromRow(r)
		if err != nil {
			return nil, err
		}
		out = append(out, n)
	}
	return out, nil
}

func (s *Store) DeleteNode(ctx context.Context, networkID core.NetworkID, id core.NodeID) error {
	res, err := s.db.Delete(nodes).
		Where(pg.And(nodeNet.Eq(string(networkID)), nodeID.Eq(string(id)))).Exec(ctx)
	return notFoundIfNoRows(res, err)
}

// nodeValues builds the full column-value set for an INSERT.
func nodeValues(n *core.Node) []pg.ColumnValue {
	return []pg.ColumnValue{
		nodeID.Val(string(n.ID)),
		nodeNet.Val(string(n.NetworkID)),
		nodeUser.Val(string(n.UserID)),
		nodeMachineKey.Val(n.MachineKey.Bytes()),
		nodeNodeKey.Val(n.NodeKey.Bytes()),
		nodeDiscoKey.Val(n.DiscoKey.Bytes()),
		nodeIPs.Val(addrsToJSON(n.IPs)),
		nodeEndpoints.Val(addrPortsToJSON(n.Endpoints)),
		nodeTags.Val(marshal(n.Tags)),
		nodeAdvRoutes.Val(prefixesToJSON(n.AdvertisedRoutes)),
		nodeApprRoutes.Val(prefixesToJSON(n.ApprovedRoutes)),
		nodeDNSAliases.Val(marshal(n.DNSAliases)),
		nodeHostname.Val(n.Hostname),
		nodeOS.Val(n.OS),
		nodeApproved.Val(n.Approved),
		nodeCreated.Val(n.CreatedAt),
		nodeLastSeen.Val(n.LastSeen),
		nodeExpiry.Val(n.Expiry),
	}
}
