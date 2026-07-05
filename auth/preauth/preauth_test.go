package preauth_test

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/bernardoforcillo/vpnx/auth/authtest"
	"github.com/bernardoforcillo/vpnx/auth/preauth"
	"github.com/bernardoforcillo/vpnx/core"
)

// fakeClock is a controllable time source for expiry tests (no sleeping).
type fakeClock struct{ t time.Time }

func (c *fakeClock) Now() time.Time            { return c.t }
func (c *fakeClock) advance(d time.Duration)   { c.t = c.t.Add(d) }

func newClock() *fakeClock { return &fakeClock{t: time.Unix(1_000_000, 0)} }

// TestPreauthConformance holds the pre-auth authenticator to the shared
// Authenticator contract (a reusable key serves as the valid fixture).
func TestPreauthConformance(t *testing.T) {
	authtest.RunConformance(t, func() authtest.Fixture {
		a := preauth.New()
		key, err := a.CreateKey(preauth.KeySpec{
			Value: "reusable-fixture-key", NetworkID: "net1", UserID: "user1", Reusable: true,
		})
		if err != nil {
			t.Fatalf("CreateKey: %v", err)
		}
		return authtest.Fixture{Auth: a, NetworkID: "net1", UserID: "user1", ValidAuthKey: key.Value}
	})
}

func TestSingleUseKeyConsumed(t *testing.T) {
	a := preauth.New()
	key, err := a.CreateKey(preauth.KeySpec{NetworkID: "n", UserID: "u"}) // single-use by default
	if err != nil {
		t.Fatalf("CreateKey: %v", err)
	}
	ctx := context.Background()
	if _, err := a.Authenticate(ctx, core.RegisterRequest{AuthKey: key.Value}); err != nil {
		t.Fatalf("first use: %v", err)
	}
	if _, err := a.Authenticate(ctx, core.RegisterRequest{AuthKey: key.Value}); !errors.Is(err, core.ErrUnauthenticated) {
		t.Fatalf("second use = %v, want ErrUnauthenticated", err)
	}
}

func TestReusableKeyMultipleUses(t *testing.T) {
	a := preauth.New()
	key, _ := a.CreateKey(preauth.KeySpec{NetworkID: "n", UserID: "u", Reusable: true})
	ctx := context.Background()
	for i := range 3 {
		if _, err := a.Authenticate(ctx, core.RegisterRequest{AuthKey: key.Value}); err != nil {
			t.Fatalf("use %d: %v", i, err)
		}
	}
}

func TestKeyExpiry(t *testing.T) {
	clk := newClock()
	a := preauth.New(preauth.WithClock(clk.Now))
	key, _ := a.CreateKey(preauth.KeySpec{NetworkID: "n", UserID: "u", Reusable: true, TTL: time.Hour})
	ctx := context.Background()
	if _, err := a.Authenticate(ctx, core.RegisterRequest{AuthKey: key.Value}); err != nil {
		t.Fatalf("before expiry: %v", err)
	}
	clk.advance(2 * time.Hour)
	if _, err := a.Authenticate(ctx, core.RegisterRequest{AuthKey: key.Value}); !errors.Is(err, core.ErrUnauthenticated) {
		t.Fatalf("after expiry = %v, want ErrUnauthenticated", err)
	}
}

func TestRevokeKey(t *testing.T) {
	a := preauth.New()
	key, _ := a.CreateKey(preauth.KeySpec{NetworkID: "n", UserID: "u", Reusable: true})
	if err := a.RevokeKey(key.Value); err != nil {
		t.Fatalf("RevokeKey: %v", err)
	}
	if _, err := a.Authenticate(context.Background(), core.RegisterRequest{AuthKey: key.Value}); !errors.Is(err, core.ErrUnauthenticated) {
		t.Fatalf("revoked key = %v, want ErrUnauthenticated", err)
	}
}

func TestKeyGrantsTags(t *testing.T) {
	a := preauth.New()
	key, _ := a.CreateKey(preauth.KeySpec{NetworkID: "n", UserID: "u", Reusable: true, Tags: []string{"tag:server"}})
	res, err := a.Authenticate(context.Background(), core.RegisterRequest{AuthKey: key.Value})
	if err != nil {
		t.Fatalf("Authenticate: %v", err)
	}
	if len(res.AllowedTags) != 1 || res.AllowedTags[0] != "tag:server" {
		t.Fatalf("granted tags = %v, want [tag:server]", res.AllowedTags)
	}
}

func TestTokenTTL(t *testing.T) {
	clk := newClock()
	a := preauth.New(preauth.WithClock(clk.Now), preauth.WithTokenTTL(time.Hour))
	ctx := context.Background()
	tok, err := a.IssueToken(ctx, &core.Node{ID: "n1", NetworkID: "net1"})
	if err != nil {
		t.Fatalf("IssueToken: %v", err)
	}
	if _, err := a.ValidateToken(ctx, tok); err != nil {
		t.Fatalf("before TTL: %v", err)
	}
	clk.advance(2 * time.Hour)
	if _, err := a.ValidateToken(ctx, tok); !errors.Is(err, core.ErrUnauthenticated) {
		t.Fatalf("after TTL = %v, want ErrUnauthenticated", err)
	}
}

func TestApprovalKeyIsNotConsumed(t *testing.T) {
	a := preauth.New()
	key, err := a.CreateKey(preauth.KeySpec{NetworkID: "n", UserID: "u", RequiresApproval: true})
	if err != nil {
		t.Fatalf("CreateKey: %v", err)
	}
	ctx := context.Background()
	// A pending node polls repeatedly; the approval key must survive every poll
	// and keep reporting RequiresApproval.
	for i := range 3 {
		res, err := a.Authenticate(ctx, core.RegisterRequest{AuthKey: key.Value})
		if err != nil {
			t.Fatalf("poll %d: %v", i, err)
		}
		if !res.RequiresApproval {
			t.Fatalf("poll %d: RequiresApproval = false, want true", i)
		}
	}
}

func TestCreateKeyValidation(t *testing.T) {
	a := preauth.New()
	if _, err := a.CreateKey(preauth.KeySpec{UserID: "u"}); !errors.Is(err, core.ErrInvalidArgument) {
		t.Fatalf("missing network = %v, want ErrInvalidArgument", err)
	}
	if _, err := a.CreateKey(preauth.KeySpec{NetworkID: "n", UserID: "u", Tags: []string{"not a tag"}}); !errors.Is(err, core.ErrInvalidArgument) {
		t.Fatalf("bad tag = %v, want ErrInvalidArgument", err)
	}
}
