// Package stun is a minimal STUN (RFC 5389) client and server, just enough for
// mesh endpoint discovery: a node asks a STUN server "what public address do you
// see me coming from?" and gets back its NAT-reflexive ip:port. Advertising that
// address lets peers behind other NATs reach it (combined with keepalive to hold
// the NAT mapping open).
//
//   node ──Binding Request──▶ STUN server
//   node ◀─Binding Response── (XOR-MAPPED-ADDRESS = node's public ip:port)
//
// Only IPv4 and the single XOR-MAPPED-ADDRESS attribute are implemented — the
// bare minimum for discovery. Robust traversal (symmetric NATs) needs a relay,
// which is separate.
package stun

import (
	"crypto/rand"
	"encoding/binary"
	"fmt"
	"net"
	"net/netip"
	"time"
)

const (
	bindingRequest      = 0x0001
	bindingSuccess      = 0x0101
	magicCookie         = 0x2112A442
	attrMappedAddress   = 0x0001
	attrXORMappedAddr   = 0x0020
	familyIPv4          = 0x01
	headerLen           = 20
	defaultQueryTimeout = 3 * time.Second
)

// Discover binds a UDP socket on localPort (0 = ephemeral), queries the STUN
// server, and returns the reflexive (public) address the server observed. The
// socket is closed before returning; callers that need the mapping preserved for
// WireGuard rely on the NAT keeping the same external port for the same internal
// port (endpoint-independent mapping).
func Discover(server string, localPort uint16) (netip.AddrPort, error) {
	conn, err := net.ListenUDP("udp4", &net.UDPAddr{Port: int(localPort)})
	if err != nil {
		return netip.AddrPort{}, fmt.Errorf("stun listen: %w", err)
	}
	defer conn.Close()

	raddr, err := net.ResolveUDPAddr("udp4", server)
	if err != nil {
		return netip.AddrPort{}, fmt.Errorf("resolve %q: %w", server, err)
	}

	req, txid := newBindingRequest()
	if err := conn.SetDeadline(time.Now().Add(defaultQueryTimeout)); err != nil {
		return netip.AddrPort{}, err
	}
	if _, err := conn.WriteToUDP(req, raddr); err != nil {
		return netip.AddrPort{}, fmt.Errorf("stun send: %w", err)
	}

	buf := make([]byte, 512)
	n, _, err := conn.ReadFromUDP(buf)
	if err != nil {
		return netip.AddrPort{}, fmt.Errorf("stun read: %w", err)
	}
	return parseResponse(buf[:n], txid)
}

// Serve answers STUN binding requests on pc, replying with the source address as
// XOR-MAPPED-ADDRESS. It blocks until pc is closed.
func Serve(pc net.PacketConn) error {
	buf := make([]byte, 512)
	for {
		n, from, err := pc.ReadFrom(buf)
		if err != nil {
			return err
		}
		if !isBindingRequest(buf[:n]) {
			continue
		}
		ap, perr := netip.ParseAddrPort(from.String())
		if perr != nil {
			continue
		}
		if ap.Addr().Is4In6() {
			ap = netip.AddrPortFrom(ap.Addr().Unmap(), ap.Port())
		}
		if !ap.Addr().Is4() {
			continue // IPv4 only for now
		}
		_, _ = pc.WriteTo(buildResponse(buf[8:20], ap), from)
	}
}

// ── encoding ─────────────────────────────────────────────────────────────────

func newBindingRequest() (msg []byte, txid []byte) {
	msg = make([]byte, headerLen)
	binary.BigEndian.PutUint16(msg[0:2], bindingRequest)
	binary.BigEndian.PutUint16(msg[2:4], 0) // no attributes
	binary.BigEndian.PutUint32(msg[4:8], magicCookie)
	tx := make([]byte, 12)
	_, _ = rand.Read(tx)
	copy(msg[8:20], tx)
	return msg, tx
}

func isBindingRequest(msg []byte) bool {
	return len(msg) >= headerLen &&
		binary.BigEndian.Uint16(msg[0:2]) == bindingRequest &&
		binary.BigEndian.Uint32(msg[4:8]) == magicCookie
}

// buildResponse creates a binding success response carrying an XOR-MAPPED-ADDRESS
// for the given (IPv4) reflexive address.
func buildResponse(txid []byte, ap netip.AddrPort) []byte {
	addr := ap.Addr().As4()
	// XOR-MAPPED-ADDRESS value: reserved(1) family(1) x-port(2) x-addr(4) = 8 bytes.
	value := make([]byte, 8)
	value[0] = 0
	value[1] = familyIPv4
	binary.BigEndian.PutUint16(value[2:4], ap.Port()^uint16(magicCookie>>16))
	xorAddr := binary.BigEndian.Uint32(addr[:]) ^ magicCookie
	binary.BigEndian.PutUint32(value[4:8], xorAddr)

	// Attribute: type(2) len(2) value(8).
	attr := make([]byte, 4+len(value))
	binary.BigEndian.PutUint16(attr[0:2], attrXORMappedAddr)
	binary.BigEndian.PutUint16(attr[2:4], uint16(len(value)))
	copy(attr[4:], value)

	msg := make([]byte, headerLen+len(attr))
	binary.BigEndian.PutUint16(msg[0:2], bindingSuccess)
	binary.BigEndian.PutUint16(msg[2:4], uint16(len(attr)))
	binary.BigEndian.PutUint32(msg[4:8], magicCookie)
	copy(msg[8:20], txid)
	copy(msg[20:], attr)
	return msg
}

// parseResponse extracts the reflexive address from a binding success response,
// checking the transaction id and preferring XOR-MAPPED-ADDRESS.
func parseResponse(msg, txid []byte) (netip.AddrPort, error) {
	if len(msg) < headerLen {
		return netip.AddrPort{}, fmt.Errorf("stun: short response")
	}
	if binary.BigEndian.Uint16(msg[0:2]) != bindingSuccess {
		return netip.AddrPort{}, fmt.Errorf("stun: not a success response")
	}
	if binary.BigEndian.Uint32(msg[4:8]) != magicCookie {
		return netip.AddrPort{}, fmt.Errorf("stun: bad magic cookie")
	}
	if string(msg[8:20]) != string(txid) {
		return netip.AddrPort{}, fmt.Errorf("stun: transaction id mismatch")
	}

	attrs := msg[headerLen:]
	for len(attrs) >= 4 {
		atype := binary.BigEndian.Uint16(attrs[0:2])
		alen := int(binary.BigEndian.Uint16(attrs[2:4]))
		if 4+alen > len(attrs) {
			break
		}
		val := attrs[4 : 4+alen]
		switch atype {
		case attrXORMappedAddr:
			return decodeAddr(val, true)
		case attrMappedAddress:
			return decodeAddr(val, false)
		}
		// Attributes are padded to 4-byte boundaries.
		advance := 4 + alen
		if pad := alen % 4; pad != 0 {
			advance += 4 - pad
		}
		attrs = attrs[advance:]
	}
	return netip.AddrPort{}, fmt.Errorf("stun: no mapped address in response")
}

func decodeAddr(val []byte, xor bool) (netip.AddrPort, error) {
	if len(val) < 8 || val[1] != familyIPv4 {
		return netip.AddrPort{}, fmt.Errorf("stun: unsupported address")
	}
	port := binary.BigEndian.Uint16(val[2:4])
	raw := binary.BigEndian.Uint32(val[4:8])
	if xor {
		port ^= uint16(magicCookie >> 16)
		raw ^= magicCookie
	}
	var a4 [4]byte
	binary.BigEndian.PutUint32(a4[:], raw)
	return netip.AddrPortFrom(netip.AddrFrom4(a4), port), nil
}
