// Package preauth is a real core.Authenticator based on pre-authentication keys
// — the self-host / automation credential (the equivalent of Tailscale auth
// keys). It replaces the trivial single-static-key auth/memory with something
// operationally useful, while implementing the exact same interface, so the
// server does not change.
//
// A pre-auth key grants a joining node a placement (network + user) and,
// optionally, a fixed set of tags. Keys can be:
//   - reusable (any number of nodes) or single-use (consumed after N joins),
//   - time-limited (expire after a TTL),
//   - revoked at any time.
//
// Session tokens are opaque and may carry a TTL of their own.
//
//   CreateKey ─▶ key (value, placement, tags, uses/expiry)
//       node registers with key value
//   Authenticate(key) ─▶ valid? not expired? uses left? ─▶ AuthResult{network,user,tags}
//   IssueToken(node)   ─▶ Token (optionally expiring)
//   ValidateToken(tok) ─▶ NodeIdentity   (rejects expired/revoked)
package preauth

import (
	"context"
	"crypto/rand"
	"encoding/base64"
	"fmt"
	"sync"
	"time"

	"github.com/bernardoforcillo/vpnx/core"
)

// Key is a pre-auth credential.
type Key struct {
	Value     string
	NetworkID core.NetworkID
	UserID    core.UserID
	Reusable  bool
	MaxUses   int // for single-use keys; ignored when Reusable
	Uses      int
	Tags      []string  // tags granted to nodes that use this key
	ExpiresAt time.Time // zero => never expires
	Revoked   bool
	// RequiresApproval marks nodes joining with this key as pending: they are
	// recorded but must be approved before becoming active. Such keys are not
	// consumed by the pending registration — the approval gate controls admission.
	RequiresApproval bool
	CreatedAt        time.Time
}

// KeySpec describes a key to create. Value may be left empty to auto-generate an
// unguessable one (the common case); a fixed value is handy for bootstrap/tests.
type KeySpec struct {
	Value     string
	NetworkID core.NetworkID
	UserID    core.UserID
	Reusable  bool
	MaxUses   int           // single-use default is 1 when Reusable is false
	TTL       time.Duration // 0 => never expires
	Tags      []string
	// RequiresApproval makes nodes using this key start as pending (see Key).
	RequiresApproval bool
}

// tokenInfo is a stored session token's backing data.
type tokenInfo struct {
	identity  core.NodeIdentity
	expiresAt time.Time // zero => never expires
}

// Authenticator is a pre-auth-key core.Authenticator. Construct it with New.
type Authenticator struct {
	mu       sync.Mutex
	now      func() time.Time
	tokenTTL time.Duration
	keys     map[string]*Key
	tokens   map[core.Token]tokenInfo
}

// Option configures an Authenticator.
type Option func(*Authenticator)

// WithClock overrides the time source (tests inject a controllable clock).
func WithClock(now func() time.Time) Option {
	return func(a *Authenticator) { a.now = now }
}

// WithTokenTTL makes issued session tokens expire after d (0 = never).
func WithTokenTTL(d time.Duration) Option {
	return func(a *Authenticator) { a.tokenTTL = d }
}

// New builds an Authenticator with no keys; add them with CreateKey.
func New(opts ...Option) *Authenticator {
	a := &Authenticator{
		now:    time.Now,
		keys:   make(map[string]*Key),
		tokens: make(map[core.Token]tokenInfo),
	}
	for _, opt := range opts {
		opt(a)
	}
	return a
}

var _ core.Authenticator = (*Authenticator)(nil)

// ── key management ───────────────────────────────────────────────────────────

// CreateKey registers a new pre-auth key and returns a copy of it (including the
// generated Value, if none was supplied).
func (a *Authenticator) CreateKey(spec KeySpec) (*Key, error) {
	if spec.NetworkID == "" || spec.UserID == "" {
		return nil, fmt.Errorf("%w: network and user are required", core.ErrInvalidArgument)
	}
	if err := core.ValidateTags(spec.Tags); err != nil {
		return nil, err
	}

	value := spec.Value
	if value == "" {
		v, err := randomKeyValue()
		if err != nil {
			return nil, err
		}
		value = v
	}
	maxUses := spec.MaxUses
	if !spec.Reusable && maxUses <= 0 {
		maxUses = 1
	}

	a.mu.Lock()
	defer a.mu.Unlock()
	if _, exists := a.keys[value]; exists {
		return nil, core.ErrAlreadyExists
	}
	now := a.now()
	key := &Key{
		Value:            value,
		NetworkID:        spec.NetworkID,
		UserID:           spec.UserID,
		Reusable:         spec.Reusable,
		MaxUses:          maxUses,
		Tags:             append([]string(nil), spec.Tags...),
		RequiresApproval: spec.RequiresApproval,
		CreatedAt:        now,
	}
	if spec.TTL > 0 {
		key.ExpiresAt = now.Add(spec.TTL)
	}
	a.keys[value] = key
	return cloneKey(key), nil
}

// RevokeKey disables a key. Revoking an unknown key is a no-op.
func (a *Authenticator) RevokeKey(value string) error {
	a.mu.Lock()
	defer a.mu.Unlock()
	if k, ok := a.keys[value]; ok {
		k.Revoked = true
	}
	return nil
}

// ListKeys returns copies of all registered keys.
func (a *Authenticator) ListKeys() []*Key {
	a.mu.Lock()
	defer a.mu.Unlock()
	out := make([]*Key, 0, len(a.keys))
	for _, k := range a.keys {
		out = append(out, cloneKey(k))
	}
	return out
}

// ── core.Authenticator ───────────────────────────────────────────────────────

// Authenticate validates the join key and, on success, consumes one use (for
// single-use keys) and returns the placement plus any tags the key grants.
func (a *Authenticator) Authenticate(_ context.Context, req core.RegisterRequest) (core.AuthResult, error) {
	a.mu.Lock()
	defer a.mu.Unlock()

	key, ok := a.keys[req.AuthKey]
	if !ok || key.Revoked {
		return core.AuthResult{}, core.ErrUnauthenticated
	}
	if !key.ExpiresAt.IsZero() && a.now().After(key.ExpiresAt) {
		return core.AuthResult{}, core.ErrUnauthenticated
	}

	// Approval-required keys are not consumed here: the node is admitted only
	// once approved, so a single-use approval key must survive the node's polling
	// re-registrations. Non-approval keys are consumed on each successful join.
	if !key.RequiresApproval {
		if !key.Reusable && key.Uses >= key.MaxUses {
			return core.AuthResult{}, core.ErrUnauthenticated
		}
		key.Uses++
	}

	return core.AuthResult{
		NetworkID:        key.NetworkID,
		UserID:           key.UserID,
		RequiresApproval: key.RequiresApproval,
		AllowedTags:      append([]string(nil), key.Tags...),
	}, nil
}

// IssueToken mints an opaque session token (optionally expiring) bound to node.
func (a *Authenticator) IssueToken(_ context.Context, node *core.Node) (core.Token, error) {
	tok, err := randomToken()
	if err != nil {
		return "", err
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	info := tokenInfo{identity: core.NodeIdentity{NetworkID: node.NetworkID, NodeID: node.ID}}
	if a.tokenTTL > 0 {
		info.expiresAt = a.now().Add(a.tokenTTL)
	}
	a.tokens[tok] = info
	return tok, nil
}

// ValidateToken resolves a token, rejecting (and purging) expired ones.
func (a *Authenticator) ValidateToken(_ context.Context, token core.Token) (core.NodeIdentity, error) {
	a.mu.Lock()
	defer a.mu.Unlock()
	info, ok := a.tokens[token]
	if !ok {
		return core.NodeIdentity{}, core.ErrUnauthenticated
	}
	if !info.expiresAt.IsZero() && a.now().After(info.expiresAt) {
		delete(a.tokens, token)
		return core.NodeIdentity{}, core.ErrUnauthenticated
	}
	return info.identity, nil
}

// RevokeToken deletes a token (no-op if unknown).
func (a *Authenticator) RevokeToken(_ context.Context, token core.Token) error {
	a.mu.Lock()
	defer a.mu.Unlock()
	delete(a.tokens, token)
	return nil
}

// ── helpers ──────────────────────────────────────────────────────────────────

func cloneKey(k *Key) *Key {
	c := *k
	c.Tags = append([]string(nil), k.Tags...)
	return &c
}

// randomKeyValue returns a human-recognizable, unguessable key value.
func randomKeyValue() (string, error) {
	b := make([]byte, 18)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return "bk_" + base64.RawURLEncoding.EncodeToString(b), nil
}

func randomToken() (core.Token, error) {
	b := make([]byte, 32)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return core.Token(base64.RawURLEncoding.EncodeToString(b)), nil
}
