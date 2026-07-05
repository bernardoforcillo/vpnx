// Command vpnx-stun is a minimal STUN server for NAT endpoint discovery.
// Nodes query it to learn their public (NAT-reflexive) address. It is a tiny
// standalone binary so it can run anywhere reachable by the nodes (and is used
// by the double-NAT end-to-end test).
package main

import (
	"flag"
	"log"
	"net"

	"github.com/bernardoforcillo/vpnx/agent/stun"
)

func main() {
	listen := flag.String("listen", ":3478", "UDP address to serve STUN on")
	flag.Parse()

	pc, err := net.ListenPacket("udp4", *listen)
	if err != nil {
		log.Fatalf("listen: %v", err)
	}
	log.Printf("vpnx-stun listening on %s", pc.LocalAddr())
	log.Fatal(stun.Serve(pc))
}
