//go:build linux

package wireguard

import (
	"encoding/hex"
	"fmt"
	"net"
	"net/netip"
	"strings"
	"sync"

	"golang.zx2c4.com/wireguard/conn"

	"github.com/bernardoforcillo/vpnx/relay"
)

// relayPrefix marks a UAPI endpoint string as a relay endpoint: "relay:<hexkey>".
const relayPrefix = "relay:"

// relayEndpoint is a conn.Endpoint that addresses a peer through the relay by its
// WireGuard public key (rather than by IP:port).
type relayEndpoint struct{ key relay.Key }

func (e *relayEndpoint) ClearSrc()           {}
func (e *relayEndpoint) SrcToString() string { return "" }
func (e *relayEndpoint) DstToString() string { return relayPrefix + hex.EncodeToString(e.key[:]) }
func (e *relayEndpoint) DstToBytes() []byte  { return append([]byte(nil), e.key[:]...) }
func (e *relayEndpoint) DstIP() netip.Addr   { return netip.Addr{} }
func (e *relayEndpoint) SrcIP() netip.Addr   { return netip.Addr{} }

// relayBind is a conn.Bind that sends/receives WireGuard packets either directly
// over UDP (via the wrapped standard bind) or through the relay (for relay:
// endpoints). It is how "WireGuard over the relay" is spliced into wireguard-go
// without wireguard-go knowing a relay exists.
//
// The relay connection is (re)dialed inside Open, NOT ahead of time: wireguard-go
// closes and reopens the bind (e.g. on Up / port change), so tying the relay
// client to a single dial would leave it dead after the first Close.
type relayBind struct {
	std      conn.Bind
	relayURL string
	selfKey  relay.Key

	mu     sync.Mutex
	client *relay.Client
}

func newRelayBind(relayURL string, selfKey relay.Key) *relayBind {
	return &relayBind{std: conn.NewStdNetBind(), relayURL: relayURL, selfKey: selfKey}
}

var _ conn.Bind = (*relayBind)(nil)

func (b *relayBind) Open(port uint16) ([]conn.ReceiveFunc, uint16, error) {
	fns, actualPort, err := b.std.Open(port)
	if err != nil {
		return nil, 0, err
	}
	client, err := relay.DialHTTP(b.relayURL, b.selfKey)
	if err != nil {
		_ = b.std.Close()
		return nil, 0, fmt.Errorf("relay dial %s: %w", b.relayURL, err)
	}
	b.mu.Lock()
	b.client = client
	b.mu.Unlock()
	return append(fns, b.receiveRelay), actualPort, nil
}

// receiveRelay delivers one packet read from the relay, tagged with the source
// peer's relay endpoint. It returns an error (e.g. net.ErrClosed) once the relay
// connection is closed, which stops wireguard-go from calling it again.
func (b *relayBind) receiveRelay(packets [][]byte, sizes []int, eps []conn.Endpoint) (int, error) {
	b.mu.Lock()
	client := b.client
	b.mu.Unlock()
	if client == nil {
		return 0, net.ErrClosed
	}
	src, payload, err := client.Recv()
	if err != nil {
		return 0, err
	}
	sizes[0] = copy(packets[0], payload)
	eps[0] = &relayEndpoint{key: src}
	return 1, nil
}

func (b *relayBind) Send(bufs [][]byte, ep conn.Endpoint) error {
	re, ok := ep.(*relayEndpoint)
	if !ok {
		return b.std.Send(bufs, ep)
	}
	b.mu.Lock()
	client := b.client
	b.mu.Unlock()
	if client == nil {
		return net.ErrClosed
	}
	for _, buf := range bufs {
		if err := client.Send(re.key, buf); err != nil {
			return err
		}
	}
	return nil
}

func (b *relayBind) ParseEndpoint(s string) (conn.Endpoint, error) {
	hexKey, ok := strings.CutPrefix(s, relayPrefix)
	if !ok {
		return b.std.ParseEndpoint(s)
	}
	raw, err := hex.DecodeString(hexKey)
	if err != nil || len(raw) != len(relay.Key{}) {
		return nil, fmt.Errorf("invalid relay endpoint %q", s)
	}
	var k relay.Key
	copy(k[:], raw)
	return &relayEndpoint{key: k}, nil
}

func (b *relayBind) Close() error {
	err := b.std.Close()
	b.mu.Lock()
	if b.client != nil {
		_ = b.client.Close()
		b.client = nil
	}
	b.mu.Unlock()
	return err
}

func (b *relayBind) SetMark(mark uint32) error { return b.std.SetMark(mark) }
func (b *relayBind) BatchSize() int            { return b.std.BatchSize() }
