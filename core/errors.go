package core

import "errors"

// Sentinel errors returned by the core interfaces and their implementations.
//
// The philosophy: implementations (in-memory, SQL, OIDC, …) return these
// domain-level errors, and the ConnectRPC server maps them to the appropriate
// connect.Code exactly once, at the API boundary (see server/errors.go). This
// keeps every implementation free of transport concerns — a Datastore does not
// know or care that it is being served over ConnectRPC.
//
// Always wrap with %w when adding context so callers can still use
// errors.Is(err, core.ErrNotFound):
//
//	return fmt.Errorf("get node %q: %w", id, core.ErrNotFound)
var (
	// ErrNotFound: a requested entity does not exist.
	ErrNotFound = errors.New("vpnx: not found")

	// ErrAlreadyExists: creating an entity that already exists (e.g. a node
	// with a machine key already registered in the network).
	ErrAlreadyExists = errors.New("vpnx: already exists")

	// ErrUnauthenticated: missing/invalid/expired session token, or a bad join
	// credential during registration.
	ErrUnauthenticated = errors.New("vpnx: unauthenticated")

	// ErrInvalidArgument: a request field failed validation (bad key length,
	// malformed address, illegal tag, …).
	ErrInvalidArgument = errors.New("vpnx: invalid argument")

	// ErrInvalidKey: a key could not be parsed (wrong length) — a specialization
	// of ErrInvalidArgument kept separate because key handling is pervasive.
	ErrInvalidKey = errors.New("vpnx: invalid key")

	// ErrPoolExhausted: the IP allocator has no free addresses left in a network.
	ErrPoolExhausted = errors.New("vpnx: address pool exhausted")

	// ErrNeedsApproval: registration succeeded but an operator must approve the
	// node before it becomes active. Reserved for a future auth milestone.
	ErrNeedsApproval = errors.New("vpnx: node needs approval")
)
