package core

// This file defines the three public-key types used throughout vpnx.
//
// ┌────────────┬──────────────────┬────────────────────────────────────────────┐
// │ Key        │ Algorithm (pub)  │ Role                                         │
// ├────────────┼──────────────────┼────────────────────────────────────────────┤
// │ MachineKey │ Ed25519          │ Stable node IDENTITY. Never rotates. Proves  │
// │            │                  │ "this is the same device" across key changes.│
// │ NodeKey    │ Curve25519 (WG)  │ WireGuard tunnel key. Rotatable without       │
// │            │                  │ changing the node's identity.                │
// │ DiscoKey   │ Curve25519       │ NAT-traversal handshake key. RESERVED — set   │
// │            │                  │ but unused as of now; may be the zero value. │
// └────────────┴──────────────────┴────────────────────────────────────────────┘
//
// IMPORTANT: only PUBLIC halves ever exist in this codebase or on the wire. The
// matching private keys are generated on the device by the agent and never
// leave it. That is why every type here is "just" 32 bytes with no signing or
// key-exchange methods — the control plane only stores and compares public keys.

import (
	"encoding/base64"
	"fmt"
)

// keyLen is the byte length of every public key kind above. Ed25519 and
// Curve25519 public keys are both exactly 32 bytes.
const keyLen = 32

// MachineKey is a node's stable Ed25519 identity public key.
type MachineKey [keyLen]byte

// NodeKey is a node's rotatable WireGuard (Curve25519) public key.
type NodeKey [keyLen]byte

// DiscoKey is a node's NAT-traversal public key. Reserved for later; it is valid
// for this value to be the zero key, meaning "not set".
type DiscoKey [keyLen]byte

// parseKey32 validates that b is exactly keyLen bytes and copies it into a fixed
// array. It is the shared core of the NewXxxKey constructors below.
func parseKey32(b []byte) ([keyLen]byte, error) {
	var k [keyLen]byte
	if len(b) != keyLen {
		return k, fmt.Errorf("%w: expected %d-byte key, got %d", ErrInvalidKey, keyLen, len(b))
	}
	copy(k[:], b)
	return k, nil
}

// isZero32 reports whether every byte of k is zero (an unset/invalid key).
func isZero32(k [keyLen]byte) bool {
	var zero [keyLen]byte
	return k == zero
}

// NewMachineKey parses raw bytes (as received on the wire) into a MachineKey.
// It enforces the length only; callers that require a *present* identity should
// additionally reject the zero key via IsZero.
func NewMachineKey(b []byte) (MachineKey, error) {
	k, err := parseKey32(b)
	return MachineKey(k), err
}

// Bytes returns a copy of the raw key material (safe to mutate by the caller).
func (k MachineKey) Bytes() []byte { return append([]byte(nil), k[:]...) }

// String returns the standard base64 encoding, the canonical text form for keys.
func (k MachineKey) String() string { return base64.StdEncoding.EncodeToString(k[:]) }

// IsZero reports whether the key is unset (all zero bytes).
func (k MachineKey) IsZero() bool { return isZero32(k) }

// NewNodeKey parses raw bytes into a WireGuard NodeKey (length-checked).
func NewNodeKey(b []byte) (NodeKey, error) {
	k, err := parseKey32(b)
	return NodeKey(k), err
}

func (k NodeKey) Bytes() []byte  { return append([]byte(nil), k[:]...) }
func (k NodeKey) String() string { return base64.StdEncoding.EncodeToString(k[:]) }
func (k NodeKey) IsZero() bool    { return isZero32(k) }

// NewDiscoKey parses raw bytes into a DiscoKey. Because the disco key is
// reserved for now, an EMPTY input is accepted and yields the zero DiscoKey
// ("not set") rather than an error. A non-empty input must be exactly keyLen.
func NewDiscoKey(b []byte) (DiscoKey, error) {
	if len(b) == 0 {
		return DiscoKey{}, nil
	}
	k, err := parseKey32(b)
	return DiscoKey(k), err
}

func (k DiscoKey) Bytes() []byte  { return append([]byte(nil), k[:]...) }
func (k DiscoKey) String() string { return base64.StdEncoding.EncodeToString(k[:]) }
func (k DiscoKey) IsZero() bool    { return isZero32(k) }
