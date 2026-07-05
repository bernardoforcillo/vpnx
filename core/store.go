package core

import "context"

// Datastore is the persistence seam. It stores networks, users and nodes and is
// the ONLY place vpnx keeps durable state. The default implementation
// (store/memory) keeps everything in maps; a SQL-backed one comes later. Both are
// exercised by the same conformance suite (see store/storetest) so swapping
// implementations is safe.
//
// Every method is scoped by NetworkID where an entity lives inside a network,
// enforcing tenant isolation at the interface level: there is deliberately no
// "list all nodes across every network" method.
//
// Concurrency: implementations MUST be safe for concurrent use — the server
// calls the store from many in-flight RPCs at once.
type Datastore interface {
	// Networks.
	CreateNetwork(ctx context.Context, n *Network) error
	GetNetwork(ctx context.Context, id NetworkID) (*Network, error)
	// UpdateNetwork replaces an existing network's mutable settings.
	UpdateNetwork(ctx context.Context, n *Network) error
	// ListNetworks returns every network (operator/admin view).
	ListNetworks(ctx context.Context) ([]*Network, error)
	// DeleteNetwork removes a network together with all its users and nodes.
	DeleteNetwork(ctx context.Context, id NetworkID) error

	// Users.
	CreateUser(ctx context.Context, u *User) error
	GetUser(ctx context.Context, networkID NetworkID, id UserID) (*User, error)

	// Nodes.
	CreateNode(ctx context.Context, n *Node) error
	GetNode(ctx context.Context, networkID NetworkID, id NodeID) (*Node, error)
	// GetNodeByMachineKey resolves a node by its stable identity. Used during
	// registration to detect a device that is re-registering.
	GetNodeByMachineKey(ctx context.Context, networkID NetworkID, key MachineKey) (*Node, error)
	UpdateNode(ctx context.Context, n *Node) error
	// ListNodes returns every node in a network. The server calls this to build
	// each node's peer list, then hands the result to the PolicyEngine.
	ListNodes(ctx context.Context, networkID NetworkID) ([]*Node, error)
	DeleteNode(ctx context.Context, networkID NetworkID, id NodeID) error
}
