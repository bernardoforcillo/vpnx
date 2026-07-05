package server

import (
	"errors"

	"connectrpc.com/connect"

	"github.com/bernardoforcillo/vpnx/core"
)

// toConnectError is the single boundary that turns core's transport-agnostic
// sentinel errors into ConnectRPC status codes. Handlers simply
// `return toConnectError(err)` and never construct connect.Error themselves for
// domain failures. Anything unrecognized becomes CodeInternal — a conservative
// default that avoids leaking internal detail as a client-actionable code.
func toConnectError(err error) error {
	switch {
	case err == nil:
		return nil
	case errors.Is(err, core.ErrNotFound):
		return connect.NewError(connect.CodeNotFound, err)
	case errors.Is(err, core.ErrAlreadyExists):
		return connect.NewError(connect.CodeAlreadyExists, err)
	case errors.Is(err, core.ErrUnauthenticated):
		return connect.NewError(connect.CodeUnauthenticated, err)
	case errors.Is(err, core.ErrInvalidKey), errors.Is(err, core.ErrInvalidArgument):
		return connect.NewError(connect.CodeInvalidArgument, err)
	case errors.Is(err, core.ErrPoolExhausted):
		return connect.NewError(connect.CodeResourceExhausted, err)
	case errors.Is(err, core.ErrNeedsApproval):
		return connect.NewError(connect.CodeFailedPrecondition, err)
	default:
		return connect.NewError(connect.CodeInternal, err)
	}
}
