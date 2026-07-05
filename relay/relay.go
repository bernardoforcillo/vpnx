// Package relay is a minimal DERP-style packet relay. When two nodes cannot
// reach each other directly (both behind symmetric NAT, or only a single TCP
// port is open), they each hold a connection to a relay server and address
// WireGuard packets to each other BY KEY; the relay forwards them.
//
// The relay speaks over an HTTP upgrade (like DERP), so it can be served on the
// SAME port as the control plane — a node then needs only one open port:
//
//   client ──HTTP GET /relay, Upgrade: vpnx-relay──▶ server
//   server ──101 Switching Protocols──▶ (connection hijacked)
//   ...then the length-prefixed frame protocol flows over the raw connection.
//
// Frame format (length-prefixed, big-endian):
//
//   ┌──────────┬────────┬──────────┬─────────────────┐
//   │ len (4)  │ type(1)│ key (32) │ payload (len-33) │
//   └──────────┴────────┴──────────┴─────────────────┘
//
// The key is the node's WireGuard public key: on a "hello" frame it registers
// the sender; on a client's "data" frame it is the DESTINATION; on a data frame
// the server sends to a client it is the SOURCE.
package relay

import (
	"bufio"
	"encoding/binary"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strings"
	"sync"
)

// Key identifies a node on the relay — its 32-byte WireGuard public key.
type Key = [32]byte

const (
	// relayProto is the HTTP Upgrade token identifying a relay connection.
	relayProto = "vpnx-relay"

	frameHello byte = 0
	frameData  byte = 1

	keyLen   = 32
	hdrLen   = 4 + 1 + keyLen // len + type + key
	maxFrame = 1 << 16        // generous cap for a WireGuard packet + header
)

// ── framing ──────────────────────────────────────────────────────────────────

// writeFrame writes one framed message to w under mu (writes must be atomic so
// concurrent forwards to the same connection don't interleave).
func writeFrame(w io.Writer, mu *sync.Mutex, typ byte, key Key, payload []byte) error {
	total := 1 + keyLen + len(payload)
	buf := make([]byte, hdrLen+len(payload))
	binary.BigEndian.PutUint32(buf[0:4], uint32(total))
	buf[4] = typ
	copy(buf[5:5+keyLen], key[:])
	copy(buf[hdrLen:], payload)

	mu.Lock()
	defer mu.Unlock()
	_, err := w.Write(buf)
	return err
}

// readFrame reads one framed message from r.
func readFrame(r io.Reader) (typ byte, key Key, payload []byte, err error) {
	var lenb [4]byte
	if _, err = io.ReadFull(r, lenb[:]); err != nil {
		return
	}
	total := binary.BigEndian.Uint32(lenb[:])
	if total < 1+keyLen || total > maxFrame {
		err = fmt.Errorf("relay: bad frame length %d", total)
		return
	}
	body := make([]byte, total)
	if _, err = io.ReadFull(r, body); err != nil {
		return
	}
	typ = body[0]
	copy(key[:], body[1:1+keyLen])
	payload = body[1+keyLen:]
	return
}

// ── client ───────────────────────────────────────────────────────────────────

// Client is a node's connection to a relay server.
type Client struct {
	conn net.Conn
	r    *bufio.Reader // reads go through here (may hold post-upgrade buffered bytes)
	wmu  sync.Mutex
}

// DialHTTP connects to the relay at relayURL (e.g. "http://host:8080/relay") via
// an HTTP upgrade and registers this node under selfKey.
func DialHTTP(relayURL string, selfKey Key) (*Client, error) {
	u, err := url.Parse(relayURL)
	if err != nil {
		return nil, fmt.Errorf("relay url %q: %w", relayURL, err)
	}
	if u.Host == "" {
		return nil, fmt.Errorf("relay url %q missing host", relayURL)
	}
	conn, err := net.Dial("tcp", u.Host)
	if err != nil {
		return nil, fmt.Errorf("relay dial: %w", err)
	}

	req, err := http.NewRequest(http.MethodGet, relayURL, nil)
	if err != nil {
		_ = conn.Close()
		return nil, err
	}
	req.Header.Set("Connection", "Upgrade")
	req.Header.Set("Upgrade", relayProto)
	if err := req.Write(conn); err != nil {
		_ = conn.Close()
		return nil, fmt.Errorf("relay upgrade write: %w", err)
	}

	br := bufio.NewReader(conn)
	resp, err := http.ReadResponse(br, req)
	if err != nil {
		_ = conn.Close()
		return nil, fmt.Errorf("relay upgrade read: %w", err)
	}
	if resp.StatusCode != http.StatusSwitchingProtocols {
		_ = conn.Close()
		return nil, fmt.Errorf("relay upgrade rejected: %s", resp.Status)
	}

	c := &Client{conn: conn, r: br}
	if err := writeFrame(conn, &c.wmu, frameHello, selfKey, nil); err != nil {
		_ = conn.Close()
		return nil, fmt.Errorf("relay hello: %w", err)
	}
	return c, nil
}

// Send delivers payload to the node registered under dst.
func (c *Client) Send(dst Key, payload []byte) error {
	return writeFrame(c.conn, &c.wmu, frameData, dst, payload)
}

// Recv blocks for the next data frame, returning the source key and payload.
func (c *Client) Recv() (src Key, payload []byte, err error) {
	for {
		typ, key, pl, err := readFrame(c.r)
		if err != nil {
			return Key{}, nil, err
		}
		if typ == frameData {
			return key, pl, nil
		}
	}
}

// Close closes the relay connection.
func (c *Client) Close() error { return c.conn.Close() }

// ── server ───────────────────────────────────────────────────────────────────

// peerConn is a registered client connection with a write lock.
type peerConn struct {
	conn net.Conn
	wmu  sync.Mutex
}

// Server forwards frames between connected nodes keyed by their public key.
type Server struct {
	mu    sync.Mutex
	peers map[Key]*peerConn
}

// NewServer creates an empty relay server.
func NewServer() *Server { return &Server{peers: make(map[Key]*peerConn)} }

// HTTPHandler returns the relay's HTTP endpoint. Mount it (e.g. at "/relay") on
// any http.Server — including the control plane's — to share a single port. On a
// valid upgrade it hijacks the connection and runs the frame protocol.
func (s *Server) HTTPHandler() http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !strings.EqualFold(r.Header.Get("Upgrade"), relayProto) {
			http.Error(w, "expected "+relayProto+" upgrade", http.StatusBadRequest)
			return
		}
		hj, ok := w.(http.Hijacker)
		if !ok {
			http.Error(w, "connection hijacking unsupported", http.StatusInternalServerError)
			return
		}
		conn, brw, err := hj.Hijack()
		if err != nil {
			return
		}
		if _, err := io.WriteString(conn, "HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: "+relayProto+"\r\n\r\n"); err != nil {
			_ = conn.Close()
			return
		}
		s.handleConn(conn, brw.Reader)
	})
}

func (s *Server) handleConn(conn net.Conn, r *bufio.Reader) {
	defer conn.Close()

	// The first frame must be a hello that registers the node's key.
	typ, self, _, err := readFrame(r)
	if err != nil || typ != frameHello {
		return
	}
	pc := &peerConn{conn: conn}

	s.mu.Lock()
	s.peers[self] = pc
	s.mu.Unlock()
	defer func() {
		s.mu.Lock()
		if s.peers[self] == pc {
			delete(s.peers, self)
		}
		s.mu.Unlock()
	}()

	for {
		typ, dst, payload, err := readFrame(r)
		if err != nil {
			return
		}
		if typ != frameData {
			continue
		}
		s.forward(self, dst, payload)
	}
}

// forward relays a payload from src to the connection registered under dst.
func (s *Server) forward(src, dst Key, payload []byte) {
	s.mu.Lock()
	pc := s.peers[dst]
	s.mu.Unlock()
	if pc == nil {
		return // destination not connected; drop
	}
	_ = writeFrame(pc.conn, &pc.wmu, frameData, src, payload)
}
