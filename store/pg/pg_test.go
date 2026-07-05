package pg_test

import (
	"context"
	"database/sql"
	"os"
	"testing"

	_ "github.com/jackc/pgx/v5/stdlib" // register the "pgx" database/sql driver

	"github.com/bernardoforcillo/vpnx/core"
	pgstore "github.com/bernardoforcillo/vpnx/store/pg"
	"github.com/bernardoforcillo/vpnx/store/storetest"
)

// TestPGConformance runs the shared Datastore contract against a real PostgreSQL,
// proving the SQL store behaves exactly like the in-memory one. It is skipped
// unless DROPS_DSN points at a database (see scripts/test-pg-wsl.sh).
func TestPGConformance(t *testing.T) {
	dsn := os.Getenv("DROPS_DSN")
	if dsn == "" {
		t.Skip("set DROPS_DSN (e.g. postgres://user:pass@localhost:5432/db?sslmode=disable) to run")
	}

	sqlDB, err := sql.Open("pgx", dsn)
	if err != nil {
		t.Fatalf("open: %v", err)
	}
	t.Cleanup(func() { _ = sqlDB.Close() })

	ctx := context.Background()
	if err := sqlDB.PingContext(ctx); err != nil {
		t.Fatalf("ping %q: %v", dsn, err)
	}

	store := pgstore.New(sqlDB)
	if err := store.Migrate(ctx); err != nil {
		t.Fatalf("migrate: %v", err)
	}

	// The conformance suite expects a fresh, empty store per subtest; truncate
	// (cascade drops dependent users/nodes) to give it one.
	storetest.RunConformance(t, func() core.Datastore {
		if _, err := sqlDB.ExecContext(ctx, `TRUNCATE networks, users, nodes RESTART IDENTITY CASCADE`); err != nil {
			panic("truncate: " + err.Error())
		}
		return store
	})
}
