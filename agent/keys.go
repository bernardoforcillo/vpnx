package agent

import (
	"crypto/ed25519"
	"crypto/rand"

	"golang.org/x/crypto/curve25519"
)

// This file generates the agent's two keypairs on the device. Only the public
// halves are ever sent to the control plane; the private halves live in the
// agent's local state file and never leave the machine.
//
//   MachineKey (Ed25519)   → stable identity, registered once, never rotated
//   WireGuardKey (X25519)  → the actual tunnel key

// generateMachineKey returns a fresh Ed25519 identity private key. The public
// half is the trailing 32 bytes (see State.MachinePublicKey).
func generateMachineKey() (ed25519.PrivateKey, error) {
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	return priv, err
}

// generateWireGuardPrivate returns a fresh, clamped Curve25519 private key. The
// clamping (bit-fiddling below) is exactly what WireGuard requires of X25519
// scalars: clear the low 3 bits, clear the top bit, set the second-highest bit.
func generateWireGuardPrivate() ([32]byte, error) {
	var priv [32]byte
	if _, err := rand.Read(priv[:]); err != nil {
		return priv, err
	}
	priv[0] &= 248
	priv[31] &= 127
	priv[31] |= 64
	return priv, nil
}

// wireGuardPublic derives the public key from a WireGuard private key by scalar
// multiplication with the Curve25519 base point.
func wireGuardPublic(priv [32]byte) ([32]byte, error) {
	var pub [32]byte
	p, err := curve25519.X25519(priv[:], curve25519.Basepoint)
	if err != nil {
		return pub, err
	}
	copy(pub[:], p)
	return pub, nil
}
