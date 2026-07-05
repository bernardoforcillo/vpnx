package relay_test

import (
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/bernardoforcillo/vpnx/relay"
)

func key(b byte) relay.Key {
	var k relay.Key
	for i := range k {
		k[i] = b
	}
	return k
}

// TestRelayForwarding checks two nodes exchange a payload purely through the
// relay (addressed by key), over the HTTP-upgrade transport.
func TestRelayForwarding(t *testing.T) {
	mux := http.NewServeMux()
	mux.Handle("/relay", relay.NewServer().HTTPHandler())
	ts := httptest.NewServer(mux)
	t.Cleanup(ts.Close)
	relayURL := ts.URL + "/relay"

	keyA, keyB := key(0xAA), key(0xBB)
	a, err := relay.DialHTTP(relayURL, keyA)
	if err != nil {
		t.Fatalf("dial A: %v", err)
	}
	t.Cleanup(func() { _ = a.Close() })
	b, err := relay.DialHTTP(relayURL, keyB)
	if err != nil {
		t.Fatalf("dial B: %v", err)
	}
	t.Cleanup(func() { _ = b.Close() })

	got := make(chan []byte, 1)
	go func() {
		src, pl, err := b.Recv()
		if err == nil && src == keyA {
			got <- pl
		}
	}()

	// Registration is asynchronous (no ack), so retry the send until it lands.
	payload := []byte("hello over relay")
	deadline := time.After(2 * time.Second)
	for {
		if err := a.Send(keyB, payload); err != nil {
			t.Fatalf("send: %v", err)
		}
		select {
		case pl := <-got:
			if string(pl) != string(payload) {
				t.Fatalf("payload = %q, want %q", pl, payload)
			}
			return
		case <-time.After(50 * time.Millisecond):
		case <-deadline:
			t.Fatal("B never received the relayed frame")
		}
	}
}
