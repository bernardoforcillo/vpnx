package server

import (
	"sync"

	"github.com/bernardoforcillo/vpnx/core"
)

// notifier is an in-memory publish/subscribe hub that wakes open
// StreamNetworkMap handlers when their network's topology changes. It carries no
// payload — only an edge-triggered "something changed, recompute your map"
// signal, coalesced per subscriber so a burst of changes collapses into one wake.
//
//                         notifyNetwork("net1")
//                                 │
//             ┌───────────────────┼───────────────────┐
//             ▼                   ▼                    ▼
//       wake ch (nodeA)     wake ch (nodeB)      wake ch (nodeC)
//             │                   │                    │
//        handler A            handler B            handler C
//     recompute + send    recompute + send     recompute + send
//
// Each wake channel has capacity 1 and is written with a NON-BLOCKING send, so:
//   - notifyNetwork never blocks on a slow/stuck subscriber, and
//   - if a wake is already pending, additional notifications are dropped
//     (coalesced) — the handler will send one fresh, fully up-to-date map anyway.
type notifier struct {
	mu   sync.Mutex
	subs map[core.NetworkID]map[core.NodeID]chan struct{}
}

func newNotifier() *notifier {
	return &notifier{subs: make(map[core.NetworkID]map[core.NodeID]chan struct{})}
}

// subscribe registers interest in a network's changes and returns a wake channel
// plus an unsubscribe function that MUST be called when the stream ends.
func (n *notifier) subscribe(networkID core.NetworkID, nodeID core.NodeID) (<-chan struct{}, func()) {
	ch := make(chan struct{}, 1)

	n.mu.Lock()
	if n.subs[networkID] == nil {
		n.subs[networkID] = make(map[core.NodeID]chan struct{})
	}
	n.subs[networkID][nodeID] = ch
	n.mu.Unlock()

	unsubscribe := func() {
		n.mu.Lock()
		if peers := n.subs[networkID]; peers != nil {
			delete(peers, nodeID)
			if len(peers) == 0 {
				delete(n.subs, networkID)
			}
		}
		n.mu.Unlock()
	}
	return ch, unsubscribe
}

// notifyNetwork wakes every subscriber in the given network.
func (n *notifier) notifyNetwork(networkID core.NetworkID) {
	n.mu.Lock()
	defer n.mu.Unlock()
	for _, ch := range n.subs[networkID] {
		select {
		case ch <- struct{}{}:
		default: // a wake is already pending; coalesce
		}
	}
}
