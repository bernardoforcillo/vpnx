package agent

import (
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"os"
)

// State is the agent's persistent identity: the two private keys. It is created
// on first run and reloaded thereafter, so a node keeps the same identity (and
// therefore the same registration) across restarts.
type State struct {
	MachinePrivate   ed25519.PrivateKey
	WireGuardPrivate [32]byte
}

// persistedState is the on-disk JSON shape (keys base64-encoded).
type persistedState struct {
	MachinePrivate string `json:"machine_private"`
	WGPrivate      string `json:"wireguard_private"`
}

// LoadOrCreateState loads the agent state from path, generating and saving a
// fresh one if the file does not exist. If path is empty, a fresh in-memory
// state is returned and NOT persisted (handy for tests and ephemeral nodes).
func LoadOrCreateState(path string) (*State, error) {
	if path != "" {
		data, err := os.ReadFile(path)
		switch {
		case err == nil:
			return decodeState(data)
		case !errors.Is(err, os.ErrNotExist):
			return nil, fmt.Errorf("read state: %w", err)
		}
	}

	st, err := newState()
	if err != nil {
		return nil, err
	}
	if path != "" {
		if err := saveState(path, st); err != nil {
			return nil, err
		}
	}
	return st, nil
}

func newState() (*State, error) {
	machine, err := generateMachineKey()
	if err != nil {
		return nil, fmt.Errorf("generate machine key: %w", err)
	}
	wg, err := generateWireGuardPrivate()
	if err != nil {
		return nil, fmt.Errorf("generate wireguard key: %w", err)
	}
	return &State{MachinePrivate: machine, WireGuardPrivate: wg}, nil
}

func decodeState(data []byte) (*State, error) {
	var p persistedState
	if err := json.Unmarshal(data, &p); err != nil {
		return nil, fmt.Errorf("parse state: %w", err)
	}
	machine, err := base64.StdEncoding.DecodeString(p.MachinePrivate)
	if err != nil || len(machine) != ed25519.PrivateKeySize {
		return nil, fmt.Errorf("state: invalid machine key")
	}
	wg, err := base64.StdEncoding.DecodeString(p.WGPrivate)
	if err != nil || len(wg) != 32 {
		return nil, fmt.Errorf("state: invalid wireguard key")
	}
	st := &State{MachinePrivate: ed25519.PrivateKey(machine)}
	copy(st.WireGuardPrivate[:], wg)
	return st, nil
}

func saveState(path string, st *State) error {
	p := persistedState{
		MachinePrivate: base64.StdEncoding.EncodeToString(st.MachinePrivate),
		WGPrivate:      base64.StdEncoding.EncodeToString(st.WireGuardPrivate[:]),
	}
	data, err := json.MarshalIndent(p, "", "  ")
	if err != nil {
		return err
	}
	// 0600: the file holds private keys — owner-only.
	return os.WriteFile(path, data, 0o600)
}

// MachinePublicKey returns the 32-byte Ed25519 identity public key.
func (s *State) MachinePublicKey() [32]byte {
	var pub [32]byte
	copy(pub[:], s.MachinePrivate.Public().(ed25519.PublicKey))
	return pub
}

// WireGuardPublicKey derives the WireGuard public key from the private key.
func (s *State) WireGuardPublicKey() ([32]byte, error) {
	return wireGuardPublic(s.WireGuardPrivate)
}
