package stun_test

import (
	"net"
	"net/netip"
	"testing"

	"github.com/bernardoforcillo/vpnx/agent/stun"
)

func freePort(t *testing.T) uint16 {
	t.Helper()
	pc, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("pick port: %v", err)
	}
	port := netip.MustParseAddrPort(pc.LocalAddr().String()).Port()
	_ = pc.Close()
	return port
}

// TestDiscoverRoundTrip runs the STUN client against the STUN server over
// loopback and checks the client learns its own source address (which, with no
// NAT in the path, is exactly the local address it sent from).
func TestDiscoverRoundTrip(t *testing.T) {
	spc, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("stun server listen: %v", err)
	}
	go func() { _ = stun.Serve(spc) }()
	t.Cleanup(func() { _ = spc.Close() })

	localPort := freePort(t)
	got, err := stun.Discover(spc.LocalAddr().String(), localPort)
	if err != nil {
		t.Fatalf("Discover: %v", err)
	}
	if got.Addr().String() != "127.0.0.1" {
		t.Fatalf("reflexive addr = %v, want 127.0.0.1", got.Addr())
	}
	if got.Port() != localPort {
		t.Fatalf("reflexive port = %d, want %d (the source port)", got.Port(), localPort)
	}
}
