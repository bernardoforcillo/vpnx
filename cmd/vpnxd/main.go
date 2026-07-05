// Command vpnxd is the batteries-included vpnx control plane.
//
// It is the "default composition" of the SDK: it wires the in-memory Datastore,
// Authenticator, CGNAT IPAllocator and allow-all PolicyEngine together, bootstraps
// a single network + user + dev auth key, and serves the coordination API. It
// exists both as a ready-to-run server for local development and as a worked
// example of how a vertical product assembles its own binary — swap any
// `server.WithXxx(...)` line for a custom implementation and you have a new product.
//
// ┌────────────────────────────────────────────────────────────────────────┐
// │  bootstrap                                                              │
// │    store.CreateNetwork(default)                                        │
// │    store.CreateUser(admin)                                             │
// │    auth = memory.New(WithAuthKey(devKey → network/user))              │
// │                                                                        │
// │  compose                                                               │
// │    srv = server.New(WithDatastore, WithAuthenticator, WithIPAllocator) │
// │    path, handler = srv.Handler()                                       │
// │                                                                        │
// │  serve                                                                  │
// │    http.Server{ Handler: h2c(mux) }  ── ConnectRPC over HTTP/1.1+h2c   │
// └────────────────────────────────────────────────────────────────────────┘
package main

import (
	"context"
	"crypto/rand"
	"encoding/base64"
	"errors"
	"flag"
	"log"
	"net/http"
	"net/netip"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"github.com/bernardoforcillo/vpnx/admin"
	"github.com/bernardoforcillo/vpnx/auth/preauth"
	"github.com/bernardoforcillo/vpnx/core"
	"github.com/bernardoforcillo/vpnx/ipam/cgnat"
	"github.com/bernardoforcillo/vpnx/policy/acl"
	"github.com/bernardoforcillo/vpnx/relay"
	"github.com/bernardoforcillo/vpnx/server"
	storememory "github.com/bernardoforcillo/vpnx/store/memory"
)

func main() {
	// ── configuration ──────────────────────────────────────────────────────
	var (
		listen      = flag.String("listen", ":8080", "address to serve the coordination API on")
		networkID   = flag.String("network-id", "default", "ID of the bootstrapped network")
		networkName = flag.String("network-name", "default", "human-readable network name")
		dnsBase     = flag.String("dns-base", "vpnx.internal", "MagicDNS base domain (node -> <hostname>.<base>)")
		magicDNS    = flag.Bool("magic-dns", true, "enable MagicDNS (resolve mesh node names)")
		dnsServers  = flag.String("dns-nameservers", "", "comma-separated upstream DNS servers for non-mesh queries")
		stunServers = flag.String("stun-servers", "", "comma-separated STUN servers to advertise to nodes for NAT discovery")
		adminToken  = flag.String("admin-token", "", "bearer token for the admin API (empty disables it)")
		withRelay   = flag.Bool("relay", false, "also serve a DERP-style relay at /relay on this same port (single-port mode)")
		userID      = flag.String("user", "admin", "ID of the bootstrapped owner user")
		ipPrefix    = flag.String("ip-prefix", "100.64.0.0/10", "CGNAT pool to allocate node addresses from")
		authKey     = flag.String("auth-key", "", "dev join credential; a random one is generated if empty")
		autoRoutes  = flag.Bool("auto-approve-routes", false, "auto-approve advertised subnet routes (dev convenience)")
		aclFile     = flag.String("acl-file", "", "path to a JSON ACL policy file (default: allow-all)")
	)
	flag.Parse()

	prefix, err := netip.ParsePrefix(*ipPrefix)
	if err != nil {
		log.Fatalf("invalid -ip-prefix %q: %v", *ipPrefix, err)
	}

	// A random dev key is generated when none is supplied, and printed below so
	// operators can enroll nodes. In production a real Authenticator replaces this.
	joinKey := *authKey
	if joinKey == "" {
		joinKey = randomKey()
	}

	// ── bootstrap ──────────────────────────────────────────────────────────
	ctx := context.Background()
	store := storememory.New()
	now := time.Now()
	nameservers, err := parseNameservers(*dnsServers)
	if err != nil {
		log.Fatalf("invalid -dns-nameservers: %v", err)
	}
	if err := store.CreateNetwork(ctx, &core.Network{
		ID:          core.NetworkID(*networkID),
		Name:        *networkName,
		DNSNameBase: *dnsBase,
		DNS:         core.DNSConfig{MagicDNS: *magicDNS, Nameservers: nameservers},
		STUNServers: splitCSV(*stunServers),
		CreatedAt:   now,
	}); err != nil {
		log.Fatalf("bootstrap network: %v", err)
	}
	if err := store.CreateUser(ctx, &core.User{
		ID:        core.UserID(*userID),
		NetworkID: core.NetworkID(*networkID),
		Display:   *userID,
		CreatedAt: now,
	}); err != nil {
		log.Fatalf("bootstrap user: %v", err)
	}

	// Seed a reusable pre-auth key (with the operator-supplied or generated
	// value) so nodes can join. In production, mint scoped/expiring keys via the
	// preauth manager instead of a single shared reusable one.
	auth := preauth.New()
	if _, err := auth.CreateKey(preauth.KeySpec{
		Value:     joinKey,
		NetworkID: core.NetworkID(*networkID),
		UserID:    core.UserID(*userID),
		Reusable:  true,
	}); err != nil {
		log.Fatalf("seed pre-auth key: %v", err)
	}

	// ── compose ────────────────────────────────────────────────────────────
	opts := []server.Option{
		server.WithDatastore(store),
		server.WithAuthenticator(auth),
		server.WithIPAllocator(cgnat.New(cgnat.WithPrefix(prefix))),
		// PolicyEngine intentionally omitted → defaults to allow-all.
	}
	if *autoRoutes {
		opts = append(opts, server.WithAutoApproveRoutes())
	}
	if *aclFile != "" {
		data, err := os.ReadFile(*aclFile)
		if err != nil {
			log.Fatalf("read acl file: %v", err)
		}
		pol, err := acl.ParsePolicy(data)
		if err != nil {
			log.Fatalf("acl policy: %v", err)
		}
		opts = append(opts, server.WithPolicyEngine(acl.New(pol)))
	}
	srv, err := server.New(opts...)
	if err != nil {
		log.Fatalf("build server: %v", err)
	}

	path, handler := srv.Handler()
	mux := http.NewServeMux()
	mux.Handle(path, handler)

	// Optional operator API, guarded by the admin token. The preauth authenticator
	// doubles as the pre-auth key manager.
	if *adminToken != "" {
		apath, ahandler := admin.New(srv, auth, *adminToken)
		mux.Handle(apath, ahandler)
		log.Printf("admin API enabled at %s", apath)
	}

	// Single-port mode: serve the relay on the same listener as the control plane,
	// so nodes behind restrictive firewalls need only this one port.
	if *withRelay {
		mux.Handle("/relay", relay.NewServer().HTTPHandler())
		log.Printf("relay enabled at /relay (single-port mode)")
	}

	// One cleartext listener serves the Connect protocol (HTTP/1.1) AND
	// gRPC/gRPC-Web (HTTP/2) using Go's native unencrypted-HTTP/2 support — no TLS
	// and no h2c wrapper. Terminate TLS in front of this in production.
	protocols := new(http.Protocols)
	protocols.SetHTTP1(true)
	protocols.SetUnencryptedHTTP2(true)
	httpServer := &http.Server{
		Addr:              *listen,
		Handler:           mux,
		Protocols:         protocols,
		ReadHeaderTimeout: 10 * time.Second,
	}

	// ── serve with graceful shutdown ─────────────────────────────────────────
	shutdownCtx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()

	go func() {
		<-shutdownCtx.Done()
		log.Println("shutting down…")
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_ = httpServer.Shutdown(ctx)
	}()

	log.Printf("vpnxd listening on %s", *listen)
	log.Printf("network:  %s (%s)", *networkName, *networkID)
	log.Printf("join key: %s", joinKey)
	log.Printf("ip pool:  %s", prefix)

	if err := httpServer.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
		log.Fatalf("serve: %v", err)
	}
	log.Println("stopped")
}

// parseNameservers parses a comma-separated list of upstream DNS server IPs.
func parseNameservers(s string) ([]netip.Addr, error) {
	if s == "" {
		return nil, nil
	}
	var out []netip.Addr
	for part := range strings.SplitSeq(s, ",") {
		if part = strings.TrimSpace(part); part == "" {
			continue
		}
		a, err := netip.ParseAddr(part)
		if err != nil {
			return nil, err
		}
		out = append(out, a)
	}
	return out, nil
}

// splitCSV parses a comma-separated list, trimming and dropping empties.
func splitCSV(s string) []string {
	if s == "" {
		return nil
	}
	var out []string
	for part := range strings.SplitSeq(s, ",") {
		if part = strings.TrimSpace(part); part != "" {
			out = append(out, part)
		}
	}
	return out
}

// randomKey returns an unguessable base64url dev join credential.
func randomKey() string {
	b := make([]byte, 24)
	_, _ = rand.Read(b)
	return base64.RawURLEncoding.EncodeToString(b)
}
