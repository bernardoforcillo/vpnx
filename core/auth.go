package core

import "context"

// Authenticator is the identity/authorization seam. It governs two things:
//
//  1. Registration: is this device allowed to join, and as which user/network?
//  2. Session tokens: mint, validate and revoke the bearer token that
//     authenticates every subsequent RPC.
//
// The default implementation (auth/memory) accepts a single pre-configured dev
// auth key and issues opaque random tokens. A later milestone replaces it with
// pre-auth keys, OIDC/SSO and an operator approval flow — WITHOUT touching
// the server, precisely because that logic lives behind this interface.
//
//   RegisterNode ─▶ Authenticate(req) ─▶ AuthResult{network, user, approval?}
//                       server creates Node
//   RegisterNode ─▶ IssueToken(node)  ─▶ Token ──┐
//                                                 ▼
//   every later RPC header ─▶ interceptor ─▶ ValidateToken(token) ─▶ NodeIdentity
//   Logout ─▶ RevokeToken(token)
type Authenticator interface {
	// Authenticate validates a join credential and decides which network/user
	// the node joins. It does NOT create the node; the server does that using
	// the returned AuthResult.
	Authenticate(ctx context.Context, req RegisterRequest) (AuthResult, error)

	// IssueToken mints a session token bound to an already-created node.
	IssueToken(ctx context.Context, node *Node) (Token, error)

	// ValidateToken resolves a bearer token to the node identity it represents.
	// Returns ErrUnauthenticated for unknown/expired/revoked tokens. Called by
	// the server interceptor on every authenticated RPC.
	ValidateToken(ctx context.Context, token Token) (NodeIdentity, error)

	// RevokeToken invalidates a token (used by Logout). Revoking an unknown
	// token is a no-op, not an error.
	RevokeToken(ctx context.Context, token Token) error
}

// RegisterRequest is the authentication-relevant subset of a RegisterNode call.
// We pass a purpose-built struct rather than the raw proto so the Authenticator
// stays decoupled from the wire format.
type RegisterRequest struct {
	MachineKey    MachineKey
	NodeKey       NodeKey
	AuthKey       string
	RequestedTags []string
	Hostname      string
	OS            string
}

// AuthResult is the outcome of Authenticate: the placement decision for the node.
type AuthResult struct {
	NetworkID NetworkID
	UserID    UserID
	// RequiresApproval, when true, tells the server to record the node but keep
	// it inactive (no token issued, invisible to peers) until it is approved —
	// by an operator or by completing an interactive login.
	RequiresApproval bool
	// AuthURL, when set, is surfaced to the joining node so the user can complete
	// an interactive login (e.g. OIDC). Empty for plain admin-approval flows.
	AuthURL string
	// AllowedTags, when non-empty, are the tags ASSIGNED to the node — they
	// override whatever tags the node requested, so the credential dictates the
	// node's categorization (e.g. a pre-auth key that grants "tag:server").
	// Empty means "accept the node's requested tags as-is".
	AllowedTags []string
}

// Token is an opaque bearer credential. Its internal structure is entirely up
// to the Authenticator implementation (random string, signed JWT, …); the rest
// of the system treats it as an opaque handle.
type Token string

// NodeIdentity is what a valid token resolves to: enough to locate the node.
type NodeIdentity struct {
	NetworkID NetworkID
	NodeID    NodeID
}
