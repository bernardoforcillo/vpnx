// Package server implements the vpnx control plane: a ConnectRPC service
// that coordinates a mesh network on top of the four core seams (Datastore,
// Authenticator, IPAllocator, PolicyEngine).
//
// This file is the COMPOSITION ROOT. A vertical product builds its own Server by
// passing the implementations it wants:
//
//	srv, _ := server.New(
//	    server.WithDatastore(mypostgres.New(dsn)),   // durable storage
//	    server.WithAuthenticator(myoidc.New(cfg)),   // real SSO
//	    // IPAllocator and PolicyEngine fall back to the built-in defaults
//	)
//	path, handler := srv.Handler()
//	mux.Handle(path, handler)                        // mount in any net/http server
//
// Anything not supplied falls back to the in-memory / batteries-included default,
// so server.New() with no options is a complete, runnable (if empty) control
// plane — ideal for tests and local development.
package server

import (
	"crypto/rand"
	"encoding/base64"
	"net/http"
	"sync/atomic"

	"connectrpc.com/connect"

	authmemory "github.com/bernardoforcillo/vpnx/auth/memory"
	"github.com/bernardoforcillo/vpnx/core"
	"github.com/bernardoforcillo/vpnx/gen/vpnx/v1/vpnxv1connect"
	"github.com/bernardoforcillo/vpnx/ipam/cgnat"
	"github.com/bernardoforcillo/vpnx/policy/allowall"
	storememory "github.com/bernardoforcillo/vpnx/store/memory"
)

// Server is the control-plane service. Construct it with New; the zero value is
// not usable.
type Server struct {
	store    core.Datastore
	auth     core.Authenticator
	ipam     core.IPAllocator
	policy   core.PolicyEngine
	notifier *notifier

	// idgen produces node IDs. Overridable for deterministic tests.
	idgen func() string

	// autoApproveRoutes, when set, approves every advertised subnet route on
	// registration. A dev/self-host convenience; production keeps the default
	// (routes require an explicit ApproveRoutes call).
	autoApproveRoutes bool

	// version is a process-wide, monotonically increasing counter stamped onto
	// every network map so clients can order and dedupe updates.
	version atomic.Uint64
}

// Compile-time check that *Server implements the generated handler interface.
var _ vpnxv1connect.CoordinationServiceHandler = (*Server)(nil)

// Option configures a Server.
type Option func(*Server)

// WithDatastore overrides the persistence implementation.
func WithDatastore(d core.Datastore) Option { return func(s *Server) { s.store = d } }

// WithAuthenticator overrides the identity/auth implementation.
func WithAuthenticator(a core.Authenticator) Option { return func(s *Server) { s.auth = a } }

// WithIPAllocator overrides the address allocation implementation.
func WithIPAllocator(a core.IPAllocator) Option { return func(s *Server) { s.ipam = a } }

// WithPolicyEngine overrides the access-control implementation.
func WithPolicyEngine(p core.PolicyEngine) Option { return func(s *Server) { s.policy = p } }

// WithIDGenerator overrides node ID generation (useful in tests).
func WithIDGenerator(fn func() string) Option { return func(s *Server) { s.idgen = fn } }

// WithAutoApproveRoutes makes the server approve advertised subnet routes
// automatically on registration (dev/self-host convenience).
func WithAutoApproveRoutes() Option { return func(s *Server) { s.autoApproveRoutes = true } }

// New builds a Server, filling any unset seam with its in-memory default. It
// returns an error type for forward-compatibility (future validation of
// supplied implementations); today it never fails.
func New(opts ...Option) (*Server, error) {
	s := &Server{
		notifier: newNotifier(),
		idgen:    randomID,
	}
	for _, opt := range opts {
		opt(s)
	}
	if s.store == nil {
		s.store = storememory.New()
	}
	if s.auth == nil {
		s.auth = authmemory.New()
	}
	if s.ipam == nil {
		s.ipam = cgnat.New()
	}
	if s.policy == nil {
		s.policy = allowall.New()
	}
	return s, nil
}

// Handler returns the mount path and the http.Handler for the coordination
// service, with the bearer-token auth interceptor already installed.
func (s *Server) Handler() (string, http.Handler) {
	return vpnxv1connect.NewCoordinationServiceHandler(
		s,
		connect.WithInterceptors(newAuthInterceptor(s.auth)),
	)
}

// randomID returns a short, URL-safe, unguessable node identifier.
func randomID() string {
	b := make([]byte, 12)
	_, _ = rand.Read(b)
	return base64.RawURLEncoding.EncodeToString(b)
}
