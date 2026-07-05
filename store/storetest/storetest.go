// Package storetest holds a black-box conformance suite for core.Datastore.
//
// Any Datastore implementation proves itself by calling RunConformance from a
// test, passing a factory that returns a fresh, empty store:
//
//	func TestMyStore(t *testing.T) {
//	    storetest.RunConformance(t, func() core.Datastore { return mystore.New() })
//	}
//
// Writing the contract once, here, means the in-memory store and a future SQL
// store are held to the exact same behavior — the payoff of the interface-first
// SDK design.
package storetest

import (
	"bytes"
	"context"
	"errors"
	"testing"
	"time"

	"github.com/bernardoforcillo/vpnx/core"
)

// mkMachineKey builds a deterministic non-zero MachineKey from a seed byte, so
// tests can create distinct, reproducible identities without real crypto.
func mkMachineKey(t *testing.T, seed byte) core.MachineKey {
	t.Helper()
	k, err := core.NewMachineKey(bytes.Repeat([]byte{seed}, 32))
	if err != nil {
		t.Fatalf("NewMachineKey: %v", err)
	}
	return k
}

func mkNodeKey(t *testing.T, seed byte) core.NodeKey {
	t.Helper()
	k, err := core.NewNodeKey(bytes.Repeat([]byte{seed}, 32))
	if err != nil {
		t.Fatalf("NewNodeKey: %v", err)
	}
	return k
}

// seedNetwork creates a network and one user in it, returning their IDs. Many
// subtests need this baseline.
func seedNetwork(t *testing.T, ctx context.Context, s core.Datastore, id core.NetworkID) (core.NetworkID, core.UserID) {
	t.Helper()
	if err := s.CreateNetwork(ctx, &core.Network{ID: id, Name: string(id), CreatedAt: time.Unix(0, 0)}); err != nil {
		t.Fatalf("CreateNetwork(%s): %v", id, err)
	}
	uid := core.UserID(string(id) + "-user")
	if err := s.CreateUser(ctx, &core.User{ID: uid, NetworkID: id, Subject: "owner@example.com"}); err != nil {
		t.Fatalf("CreateUser: %v", err)
	}
	return id, uid
}

// RunConformance executes the full contract against a fresh store per subtest.
func RunConformance(t *testing.T, newStore func() core.Datastore) {
	ctx := context.Background()

	t.Run("Network create/get/duplicate/missing", func(t *testing.T) {
		s := newStore()
		net := &core.Network{ID: "net1", Name: "First", DNSNameBase: ".vpnx.internal"}
		if err := s.CreateNetwork(ctx, net); err != nil {
			t.Fatalf("CreateNetwork: %v", err)
		}
		got, err := s.GetNetwork(ctx, "net1")
		if err != nil {
			t.Fatalf("GetNetwork: %v", err)
		}
		if got.Name != "First" || got.DNSNameBase != ".vpnx.internal" {
			t.Fatalf("GetNetwork returned %+v", got)
		}
		if err := s.CreateNetwork(ctx, net); !errors.Is(err, core.ErrAlreadyExists) {
			t.Fatalf("duplicate CreateNetwork = %v, want ErrAlreadyExists", err)
		}
		if _, err := s.GetNetwork(ctx, "missing"); !errors.Is(err, core.ErrNotFound) {
			t.Fatalf("GetNetwork(missing) = %v, want ErrNotFound", err)
		}
	})

	t.Run("User create requires network, isolation, duplicate", func(t *testing.T) {
		s := newStore()
		// Creating a user before its network exists must fail.
		if err := s.CreateUser(ctx, &core.User{ID: "u1", NetworkID: "nope"}); !errors.Is(err, core.ErrNotFound) {
			t.Fatalf("CreateUser without network = %v, want ErrNotFound", err)
		}
		seedNetwork(t, ctx, s, "net1")
		seedNetwork(t, ctx, s, "net2")
		if err := s.CreateUser(ctx, &core.User{ID: "shared", NetworkID: "net1"}); err != nil {
			t.Fatalf("CreateUser: %v", err)
		}
		if err := s.CreateUser(ctx, &core.User{ID: "shared", NetworkID: "net1"}); !errors.Is(err, core.ErrAlreadyExists) {
			t.Fatalf("duplicate CreateUser = %v, want ErrAlreadyExists", err)
		}
		// The same user ID in a different network must be invisible from net1's view.
		if _, err := s.GetUser(ctx, "net2", "shared"); !errors.Is(err, core.ErrNotFound) {
			t.Fatalf("cross-network GetUser = %v, want ErrNotFound", err)
		}
	})

	t.Run("Node create/get/byMachineKey/duplicates", func(t *testing.T) {
		s := newStore()
		nid, uid := seedNetwork(t, ctx, s, "net1")
		mk := mkMachineKey(t, 0x11)
		node := &core.Node{
			ID: "n1", NetworkID: nid, UserID: uid,
			MachineKey: mk, NodeKey: mkNodeKey(t, 0x11),
			Tags: []string{"tag:server"},
		}
		if err := s.CreateNode(ctx, node); err != nil {
			t.Fatalf("CreateNode: %v", err)
		}
		got, err := s.GetNode(ctx, nid, "n1")
		if err != nil {
			t.Fatalf("GetNode: %v", err)
		}
		if got.MachineKey != mk {
			t.Fatalf("GetNode machine key mismatch")
		}
		byKey, err := s.GetNodeByMachineKey(ctx, nid, mk)
		if err != nil || byKey.ID != "n1" {
			t.Fatalf("GetNodeByMachineKey = %v, %v", byKey, err)
		}
		// Duplicate node ID.
		if err := s.CreateNode(ctx, node); !errors.Is(err, core.ErrAlreadyExists) {
			t.Fatalf("duplicate node ID = %v, want ErrAlreadyExists", err)
		}
		// Same machine key, different ID → still a duplicate identity.
		dup := &core.Node{ID: "n2", NetworkID: nid, UserID: uid, MachineKey: mk, NodeKey: mkNodeKey(t, 0x22)}
		if err := s.CreateNode(ctx, dup); !errors.Is(err, core.ErrAlreadyExists) {
			t.Fatalf("duplicate machine key = %v, want ErrAlreadyExists", err)
		}
		// Unknown machine key.
		if _, err := s.GetNodeByMachineKey(ctx, nid, mkMachineKey(t, 0x99)); !errors.Is(err, core.ErrNotFound) {
			t.Fatalf("GetNodeByMachineKey(unknown) = %v, want ErrNotFound", err)
		}
	})

	t.Run("Node update/list/delete and network isolation", func(t *testing.T) {
		s := newStore()
		seedNetwork(t, ctx, s, "net1")
		seedNetwork(t, ctx, s, "net2")
		mustNode := func(net core.NetworkID, id core.NodeID, seed byte) {
			n := &core.Node{ID: id, NetworkID: net, UserID: core.UserID(string(net) + "-user"), MachineKey: mkMachineKey(t, seed), NodeKey: mkNodeKey(t, seed)}
			if err := s.CreateNode(ctx, n); err != nil {
				t.Fatalf("CreateNode(%s/%s): %v", net, id, err)
			}
		}
		mustNode("net1", "a", 0x01)
		mustNode("net1", "b", 0x02)
		mustNode("net2", "c", 0x03)

		// ListNodes is per-network.
		l1, _ := s.ListNodes(ctx, "net1")
		if len(l1) != 2 {
			t.Fatalf("ListNodes(net1) len = %d, want 2", len(l1))
		}
		l2, _ := s.ListNodes(ctx, "net2")
		if len(l2) != 1 {
			t.Fatalf("ListNodes(net2) len = %d, want 1", len(l2))
		}

		// Update an existing node.
		n, _ := s.GetNode(ctx, "net1", "a")
		n.Hostname = "renamed"
		if err := s.UpdateNode(ctx, n); err != nil {
			t.Fatalf("UpdateNode: %v", err)
		}
		reread, _ := s.GetNode(ctx, "net1", "a")
		if reread.Hostname != "renamed" {
			t.Fatalf("UpdateNode did not persist hostname")
		}
		// Update a missing node.
		missing := &core.Node{ID: "ghost", NetworkID: "net1"}
		if err := s.UpdateNode(ctx, missing); !errors.Is(err, core.ErrNotFound) {
			t.Fatalf("UpdateNode(missing) = %v, want ErrNotFound", err)
		}

		// Delete.
		if err := s.DeleteNode(ctx, "net1", "b"); err != nil {
			t.Fatalf("DeleteNode: %v", err)
		}
		if _, err := s.GetNode(ctx, "net1", "b"); !errors.Is(err, core.ErrNotFound) {
			t.Fatalf("GetNode after delete = %v, want ErrNotFound", err)
		}
		if err := s.DeleteNode(ctx, "net1", "b"); !errors.Is(err, core.ErrNotFound) {
			t.Fatalf("DeleteNode(missing) = %v, want ErrNotFound", err)
		}
	})

	t.Run("Reads return deep copies (no aliasing into the store)", func(t *testing.T) {
		s := newStore()
		nid, uid := seedNetwork(t, ctx, s, "net1")
		if err := s.CreateNode(ctx, &core.Node{ID: "n1", NetworkID: nid, UserID: uid, MachineKey: mkMachineKey(t, 0x55), NodeKey: mkNodeKey(t, 0x55), Tags: []string{"tag:a"}}); err != nil {
			t.Fatalf("CreateNode: %v", err)
		}
		got, _ := s.GetNode(ctx, nid, "n1")
		// Mutating the returned value must not affect what the store holds.
		got.Tags[0] = "tag:mutated"
		got.Hostname = "mutated"
		fresh, _ := s.GetNode(ctx, nid, "n1")
		if fresh.Tags[0] != "tag:a" || fresh.Hostname != "" {
			t.Fatalf("store state leaked through returned pointer: %+v", fresh)
		}
	})

	t.Run("Network list/update/delete", func(t *testing.T) {
		s := newStore()
		seedNetwork(t, ctx, s, "net1")
		seedNetwork(t, ctx, s, "net2")

		nets, err := s.ListNetworks(ctx)
		if err != nil {
			t.Fatalf("ListNetworks: %v", err)
		}
		if len(nets) != 2 {
			t.Fatalf("ListNetworks len = %d, want 2", len(nets))
		}

		n, _ := s.GetNetwork(ctx, "net1")
		n.Name = "renamed"
		if err := s.UpdateNetwork(ctx, n); err != nil {
			t.Fatalf("UpdateNetwork: %v", err)
		}
		if got, _ := s.GetNetwork(ctx, "net1"); got.Name != "renamed" {
			t.Fatalf("UpdateNetwork did not persist the name")
		}
		if err := s.UpdateNetwork(ctx, &core.Network{ID: "ghost"}); !errors.Is(err, core.ErrNotFound) {
			t.Fatalf("UpdateNetwork(missing) = %v, want ErrNotFound", err)
		}

		// Deleting a network removes its nodes too.
		if err := s.CreateNode(ctx, &core.Node{ID: "n1", NetworkID: "net1", UserID: "net1-user", MachineKey: mkMachineKey(t, 0x77), NodeKey: mkNodeKey(t, 0x77)}); err != nil {
			t.Fatalf("CreateNode: %v", err)
		}
		if err := s.DeleteNetwork(ctx, "net1"); err != nil {
			t.Fatalf("DeleteNetwork: %v", err)
		}
		if _, err := s.GetNetwork(ctx, "net1"); !errors.Is(err, core.ErrNotFound) {
			t.Fatalf("network still present after delete")
		}
		if _, err := s.GetNode(ctx, "net1", "n1"); !errors.Is(err, core.ErrNotFound) {
			t.Fatalf("node not removed with its network")
		}
		if err := s.DeleteNetwork(ctx, "gone"); !errors.Is(err, core.ErrNotFound) {
			t.Fatalf("DeleteNetwork(missing) = %v, want ErrNotFound", err)
		}
	})
}
