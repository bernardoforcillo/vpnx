// Package authtest holds a black-box conformance suite for core.Authenticator.
//
// Because different implementations provision credentials differently, the
// factory returns both the authenticator under test and a Fixture describing a
// credential the suite may use (a valid auth key and the identity it grants).
package authtest

import (
	"context"
	"errors"
	"testing"

	"github.com/bernardoforcillo/vpnx/core"
)

// Fixture describes a working credential for the authenticator under test.
type Fixture struct {
	Auth core.Authenticator
	// ValidAuthKey authenticates successfully; the placement it grants:
	NetworkID core.NetworkID
	UserID    core.UserID
	ValidAuthKey string
}

// RunConformance exercises the Authenticator contract. newFixture must return a
// fresh authenticator each call.
func RunConformance(t *testing.T, newFixture func() Fixture) {
	ctx := context.Background()

	t.Run("Authenticate valid vs invalid", func(t *testing.T) {
		f := newFixture()
		res, err := f.Auth.Authenticate(ctx, core.RegisterRequest{AuthKey: f.ValidAuthKey})
		if err != nil {
			t.Fatalf("Authenticate(valid): %v", err)
		}
		if res.NetworkID != f.NetworkID || res.UserID != f.UserID {
			t.Fatalf("Authenticate placement = %s/%s, want %s/%s", res.NetworkID, res.UserID, f.NetworkID, f.UserID)
		}
		if res.RequiresApproval {
			t.Fatalf("default authenticator should auto-approve")
		}
		if _, err := f.Auth.Authenticate(ctx, core.RegisterRequest{AuthKey: "bogus"}); !errors.Is(err, core.ErrUnauthenticated) {
			t.Fatalf("Authenticate(invalid) = %v, want ErrUnauthenticated", err)
		}
	})

	t.Run("Token issue/validate/revoke round-trip", func(t *testing.T) {
		f := newFixture()
		node := &core.Node{ID: "n1", NetworkID: f.NetworkID, UserID: f.UserID}
		tok, err := f.Auth.IssueToken(ctx, node)
		if err != nil {
			t.Fatalf("IssueToken: %v", err)
		}
		if tok == "" {
			t.Fatalf("IssueToken returned empty token")
		}
		id, err := f.Auth.ValidateToken(ctx, tok)
		if err != nil {
			t.Fatalf("ValidateToken: %v", err)
		}
		if id.NetworkID != f.NetworkID || id.NodeID != "n1" {
			t.Fatalf("ValidateToken identity = %s/%s, want %s/n1", id.NetworkID, id.NodeID, f.NetworkID)
		}
		// Unknown token.
		if _, err := f.Auth.ValidateToken(ctx, "not-a-real-token"); !errors.Is(err, core.ErrUnauthenticated) {
			t.Fatalf("ValidateToken(unknown) = %v, want ErrUnauthenticated", err)
		}
		// Revoke then validate fails.
		if err := f.Auth.RevokeToken(ctx, tok); err != nil {
			t.Fatalf("RevokeToken: %v", err)
		}
		if _, err := f.Auth.ValidateToken(ctx, tok); !errors.Is(err, core.ErrUnauthenticated) {
			t.Fatalf("ValidateToken(revoked) = %v, want ErrUnauthenticated", err)
		}
		// Revoking an unknown token is a no-op.
		if err := f.Auth.RevokeToken(ctx, "never-existed"); err != nil {
			t.Fatalf("RevokeToken(unknown) = %v, want nil", err)
		}
	})
}
