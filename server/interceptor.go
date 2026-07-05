package server

import (
	"context"
	"errors"
	"net/http"
	"strings"

	"connectrpc.com/connect"

	"github.com/bernardoforcillo/vpnx/core"
	"github.com/bernardoforcillo/vpnx/gen/vpnx/v1/vpnxv1connect"
)

// ctxKey is a private context-key type so our values cannot collide with keys
// set by other packages.
type ctxKey int

const (
	identityCtxKey ctxKey = iota
	tokenCtxKey
)

// identityFromContext returns the authenticated node identity attached by the
// interceptor. ok is false on the unauthenticated RegisterNode path.
func identityFromContext(ctx context.Context) (core.NodeIdentity, bool) {
	id, ok := ctx.Value(identityCtxKey).(core.NodeIdentity)
	return id, ok
}

// tokenFromContext returns the raw bearer token (needed by Logout to revoke it).
func tokenFromContext(ctx context.Context) (core.Token, bool) {
	tok, ok := ctx.Value(tokenCtxKey).(core.Token)
	return tok, ok
}

// authInterceptor enforces bearer-token authentication on every RPC EXCEPT
// RegisterNode (the bootstrap call that carries a join credential instead). On
// success it stashes the resolved identity and the raw token in the context.
//
// It implements connect.Interceptor, which is why it wraps both the unary and
// the streaming handler paths — StreamNetworkMap must be authenticated too.
type authInterceptor struct {
	auth core.Authenticator
}

func newAuthInterceptor(auth core.Authenticator) *authInterceptor {
	return &authInterceptor{auth: auth}
}

// authorize extracts and validates the bearer token from request headers.
func (i *authInterceptor) authorize(ctx context.Context, header http.Header) (context.Context, error) {
	token, ok := strings.CutPrefix(header.Get("Authorization"), "Bearer ")
	if !ok || token == "" {
		return ctx, connect.NewError(connect.CodeUnauthenticated, errors.New("missing bearer token"))
	}
	id, err := i.auth.ValidateToken(ctx, core.Token(token))
	if err != nil {
		return ctx, connect.NewError(connect.CodeUnauthenticated, err)
	}
	ctx = context.WithValue(ctx, identityCtxKey, id)
	ctx = context.WithValue(ctx, tokenCtxKey, core.Token(token))
	return ctx, nil
}

func (i *authInterceptor) WrapUnary(next connect.UnaryFunc) connect.UnaryFunc {
	return func(ctx context.Context, req connect.AnyRequest) (connect.AnyResponse, error) {
		if req.Spec().Procedure == vpnxv1connect.CoordinationServiceRegisterNodeProcedure {
			return next(ctx, req) // unauthenticated bootstrap
		}
		ctx, err := i.authorize(ctx, req.Header())
		if err != nil {
			return nil, err
		}
		return next(ctx, req)
	}
}

func (i *authInterceptor) WrapStreamingHandler(next connect.StreamingHandlerFunc) connect.StreamingHandlerFunc {
	return func(ctx context.Context, conn connect.StreamingHandlerConn) error {
		// RegisterNode is unary, but guarding here too keeps the rule in one place.
		if conn.Spec().Procedure == vpnxv1connect.CoordinationServiceRegisterNodeProcedure {
			return next(ctx, conn)
		}
		ctx, err := i.authorize(ctx, conn.RequestHeader())
		if err != nil {
			return err
		}
		return next(ctx, conn)
	}
}

// WrapStreamingClient is a no-op: this interceptor only guards the server side.
func (i *authInterceptor) WrapStreamingClient(next connect.StreamingClientFunc) connect.StreamingClientFunc {
	return next
}
