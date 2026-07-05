// Command vpnx-relay is a DERP-style packet relay server. Nodes that cannot
// connect directly hold a TCP connection to it and exchange WireGuard packets by
// key; the relay forwards them. It runs anywhere both nodes can reach (typically
// a public host on TCP :443/:8443).
package main

import (
	"flag"
	"log"
	"net/http"

	"github.com/bernardoforcillo/vpnx/relay"
)

func main() {
	listen := flag.String("listen", ":8443", "address to serve the relay on")
	path := flag.String("path", "/relay", "HTTP path to serve the relay upgrade on")
	flag.Parse()

	mux := http.NewServeMux()
	mux.Handle(*path, relay.NewServer().HTTPHandler())
	log.Printf("vpnx-relay listening on %s%s", *listen, *path)
	log.Fatal(http.ListenAndServe(*listen, mux))
}
