// Package memory provides the default, in-memory implementation of
// core.Authenticator.
//
// It models the simplest useful auth scheme:
//   - Registration is gated by a small set of pre-shared "auth keys". Each auth
//     key maps to a fixed placement (which network + user a joining node lands
//     in). This is the dev/self-host equivalent of Tailscale's pre-auth keys.
//   - Session tokens are opaque random strings held in a map. Issuing binds a
//     token to a node identity; validating looks it up; revoking deletes it.
//
// Real identity (OIDC/SSO), device-approval flows and expiring keys are a later
// milestone and will arrive as a different Authenticator implementation behind
// the same interface — the server never changes.
package memory

import (
	"context"
	"crypto/rand"
	"encoding/base64"
	"sync"

	"github.com/bernardoforcillo/vpnx/core"
)

// grant is the placement an auth key confers on a joining node.
type grant struct {
	networkID core.NetworkID
	userID    core.UserID
}

// Authenticator is an in-memory core.Authenticator. Construct it with New.
type Authenticator struct {
	mu sync.Mutex

	authKeys map[string]grant
	tokens   map[core.Token]core.NodeIdentity

	// newToken generates fresh opaque tokens. Overridable in tests for
	// determinism; defaults to 32 bytes of crypto/rand, base64url-encoded.
	newToken func() (core.Token, error)
}

// Option configures an Authenticator.
type Option func(*Authenticator)

// WithAuthKey registers a valid join credential and the network/user a node
// using it will be placed in. Call it once per credential you want to accept.
func WithAuthKey(key string, networkID core.NetworkID, userID core.UserID) Option {
	return func(a *Authenticator) {
		a.authKeys[key] = grant{networkID: networkID, userID: userID}
	}
}

// WithTokenFunc overrides token generation (used by tests).
func WithTokenFunc(fn func() (core.Token, error)) Option {
	return func(a *Authenticator) { a.newToken = fn }
}

// New builds an Authenticator with the given options.
func New(opts ...Option) *Authenticator {
	a := &Authenticator{
		authKeys: make(map[string]grant),
		tokens:   make(map[core.Token]core.NodeIdentity),
		newToken: randomToken,
	}
	for _, opt := range opts {
		opt(a)
	}
	return a
}

var _ core.Authenticator = (*Authenticator)(nil)

// randomToken returns 32 bytes of cryptographically random data, base64url
// encoded — an unguessable opaque bearer token.
func randomToken() (core.Token, error) {
	b := make([]byte, 32)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return core.Token(base64.RawURLEncoding.EncodeToString(b)), nil
}

// Authenticate validates the join credential and returns the placement decision.
// An unknown auth key is rejected as ErrUnauthenticated.
func (a *Authenticator) Authenticate(_ context.Context, req core.RegisterRequest) (core.AuthResult, error) {
	a.mu.Lock()
	defer a.mu.Unlock()
	g, ok := a.authKeys[req.AuthKey]
	if !ok {
		return core.AuthResult{}, core.ErrUnauthenticated
	}
	return core.AuthResult{
		NetworkID:        g.networkID,
		UserID:           g.userID,
		RequiresApproval: false, // the default authenticator auto-approves
	}, nil
}

// IssueToken mints and stores a token bound to the node's identity.
func (a *Authenticator) IssueToken(_ context.Context, node *core.Node) (core.Token, error) {
	tok, err := a.newToken()
	if err != nil {
		return "", err
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	a.tokens[tok] = core.NodeIdentity{NetworkID: node.NetworkID, NodeID: node.ID}
	return tok, nil
}

// ValidateToken resolves a token to its node identity, or ErrUnauthenticated.
func (a *Authenticator) ValidateToken(_ context.Context, token core.Token) (core.NodeIdentity, error) {
	a.mu.Lock()
	defer a.mu.Unlock()
	id, ok := a.tokens[token]
	if !ok {
		return core.NodeIdentity{}, core.ErrUnauthenticated
	}
	return id, nil
}

// RevokeToken deletes a token. Revoking an unknown token is a no-op.
func (a *Authenticator) RevokeToken(_ context.Context, token core.Token) error {
	a.mu.Lock()
	defer a.mu.Unlock()
	delete(a.tokens, token)
	return nil
}
