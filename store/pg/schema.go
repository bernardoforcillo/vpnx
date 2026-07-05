// Package pg is a PostgreSQL implementation of core.Datastore, built on the
// drops/pg SQL toolkit. It is the durable alternative to store/memory and passes
// the exact same store/storetest conformance suite.
//
// Schema (three tables, all network-scoped):
//
//   networks(id PK, name, dns_name_base, dns jsonb, stun_servers jsonb, created_at)
//   users(network_id → networks.id, id, ...)          PK (network_id, id)
//   nodes(network_id → networks.id, id, keys, ...)     PK (network_id, id),
//                                                       UNIQUE (network_id, machine_key)
//
// Foreign keys with ON DELETE CASCADE give network scoping and make DeleteNetwork
// remove a network's users and nodes automatically. Complex fields (IP/route/tag
// lists, DNS config) are stored as JSON of strings; keys are bytea; times are
// timestamptz.
package pg

import (
	"context"
	"database/sql"
	"strings"

	"github.com/bernardoforcillo/drops/pg"
	"github.com/bernardoforcillo/drops/stdlib"

	"github.com/bernardoforcillo/vpnx/core"
)

// ── tables & columns ─────────────────────────────────────────────────────────

var (
	networks   = pg.NewTable("networks")
	netID      = pg.Add(networks, pg.Text("id").NotNull().PrimaryKey())
	netName    = pg.Add(networks, pg.Text("name").NotNull())
	netDNSBase = pg.Add(networks, pg.Text("dns_name_base").NotNull())
	netDNS     = pg.Add(networks, pg.JSONB("dns").NotNull())
	netSTUN    = pg.Add(networks, pg.JSONB("stun_servers").NotNull())
	netCreated = pg.Add(networks, pg.Timestamp("created_at", true).NotNull())

	users       = pg.NewTable("users")
	userID      = pg.Add(users, pg.Text("id").NotNull())
	userNet     = pg.Add(users, pg.Text("network_id").NotNull().References(netID, pg.OnDelete("CASCADE")))
	userSubject = pg.Add(users, pg.Text("subject").NotNull())
	userDisplay = pg.Add(users, pg.Text("display").NotNull())
	userCreated = pg.Add(users, pg.Timestamp("created_at", true).NotNull())

	nodes          = pg.NewTable("nodes")
	nodeID         = pg.Add(nodes, pg.Text("id").NotNull())
	nodeNet        = pg.Add(nodes, pg.Text("network_id").NotNull().References(netID, pg.OnDelete("CASCADE")))
	nodeUser       = pg.Add(nodes, pg.Text("user_id").NotNull())
	nodeMachineKey = pg.Add(nodes, pg.Bytea("machine_key").NotNull())
	nodeNodeKey    = pg.Add(nodes, pg.Bytea("node_key").NotNull())
	nodeDiscoKey   = pg.Add(nodes, pg.Bytea("disco_key").NotNull())
	nodeIPs        = pg.Add(nodes, pg.JSONB("ips").NotNull())
	nodeEndpoints  = pg.Add(nodes, pg.JSONB("endpoints").NotNull())
	nodeTags       = pg.Add(nodes, pg.JSONB("tags").NotNull())
	nodeAdvRoutes  = pg.Add(nodes, pg.JSONB("advertised_routes").NotNull())
	nodeApprRoutes = pg.Add(nodes, pg.JSONB("approved_routes").NotNull())
	nodeDNSAliases = pg.Add(nodes, pg.JSONB("dns_aliases").NotNull())
	nodeHostname   = pg.Add(nodes, pg.Text("hostname").NotNull())
	nodeOS         = pg.Add(nodes, pg.Text("os").NotNull())
	nodeApproved   = pg.Add(nodes, pg.Boolean("approved").NotNull())
	nodeCreated    = pg.Add(nodes, pg.Timestamp("created_at", true).NotNull())
	nodeLastSeen   = pg.Add(nodes, pg.Timestamp("last_seen", true).NotNull())
	nodeExpiry     = pg.Add(nodes, pg.Timestamp("expiry", true).NotNull())
)

func init() {
	// Composite primary keys + the per-network machine-key uniqueness that lets a
	// duplicate INSERT surface as a unique violation.
	users.PrimaryKey(userNet, userID)
	nodes.PrimaryKey(nodeNet, nodeID)
	nodes.AddUnique("uq_nodes_machine_key", nodeNet, nodeMachineKey)
}

// ── store ────────────────────────────────────────────────────────────────────

// Store is a PostgreSQL core.Datastore. Construct with New; call Migrate once to
// create the schema.
type Store struct {
	db *pg.DB
}

// New wraps a *sql.DB (with any PostgreSQL driver, e.g. pgx) as a Store.
func New(sqlDB *sql.DB) *Store {
	return &Store{db: pg.New(stdlib.New(sqlDB))}
}

var _ core.Datastore = (*Store)(nil)

// Migrate creates the schema if it does not already exist.
//
// drops' CreateTable emits single-column keys inline but, by its own design,
// leaves composite PRIMARY KEY / multi-column UNIQUE constraints to raw SQL
// (see drops/pg/ddl.go: "PRIMARY KEY (single-column only)"). Our users and
// nodes tables are keyed on the composite (network_id, id), and nodes also
// enforces a per-network-unique machine_key — without those, a duplicate
// INSERT would silently succeed instead of surfacing ErrAlreadyExists. So we
// create the tables first, then attach the composite constraints:
//
//	CREATE TABLE …                  ← columns, single-col PKs, FKs   (drops)
//	ALTER TABLE … ADD CONSTRAINT …  ← composite PK / UNIQUE   (below, idempotent)
//
// Each ALTER is wrapped in a DO block that first checks pg_constraint, so
// re-running Migrate against an already-migrated database is a no-op rather
// than a "constraint already exists" error (Postgres has no
// ADD CONSTRAINT IF NOT EXISTS).
func (s *Store) Migrate(ctx context.Context) error {
	for _, t := range []*pg.Table{networks, users, nodes} {
		if _, err := s.db.ExecExpr(ctx, pg.CreateTableIfNotExists(t)); err != nil {
			return err
		}
	}
	for _, t := range []*pg.Table{networks, users, nodes} {
		for _, stmt := range constraintDDL(t) {
			if _, err := s.db.Exec(ctx, stmt); err != nil {
				return err
			}
		}
	}
	return nil
}

// constraintDDL returns the idempotent ALTER TABLE statements for t's composite
// PRIMARY KEY and multi-column UNIQUE constraints — the ones drops does not
// inline into CREATE TABLE.
func constraintDDL(t *pg.Table) []string {
	var out []string
	if pk := t.CompositePrimaryKey(); len(pk) > 0 {
		out = append(out, addConstraint(t.Name(), t.Name()+"_pkey", "PRIMARY KEY", pk))
	}
	for name, cols := range t.CompositeUniques() {
		out = append(out, addConstraint(t.Name(), name, "UNIQUE", cols))
	}
	return out
}

// addConstraint builds a catalog-guarded "ALTER TABLE … ADD CONSTRAINT" so it
// re-runs safely. Table/column/constraint names come from the definitions in
// this file — never from user input — so interpolating them as identifiers is
// safe.
func addConstraint(table, name, kind string, cols []*pg.Column) string {
	quoted := make([]string, len(cols))
	for i, c := range cols {
		quoted[i] = `"` + c.Name() + `"`
	}
	return `DO $$ BEGIN
  IF NOT EXISTS (
    SELECT 1 FROM pg_constraint
    WHERE conname = '` + name + `' AND conrelid = '` + table + `'::regclass
  ) THEN
    ALTER TABLE "` + table + `" ADD CONSTRAINT "` + name + `" ` + kind + ` (` + strings.Join(quoted, ", ") + `);
  END IF;
END $$;`
}
