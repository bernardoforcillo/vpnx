# vpnx

A **customizable mesh-networking foundation** in Go — a Tailscale-style control
plane built on **WireGuard** and **ConnectRPC**, designed as an **SDK** from which
vertical products are derived rather than a single fixed product.

The core is a set of well-factored Go packages with four clean extension points.
Swap any one of them (storage, identity, IP allocation, access policy) and you
have a new product — while a batteries-included default binary runs out of the box.

> **Status:** control plane + agent with a real WireGuard data plane. Nodes
> register, receive a live-streamed network map, and bring up genuine encrypted
> WireGuard tunnels between each other (verified end-to-end: two agents ping
> across the tunnel). NAT traversal, real auth/SSO, ACL enforcement, an admin
> API, and SQL persistence are implemented (see the roadmap below).

## Architecture

```
┌─────────────────────────────────────────────────────────┐
│  cmd/vpnxd  — batteries-included default binary      │
├─────────────────────────────────────────────────────────┤
│  server/  — control plane (ConnectRPC coordination API)  │
│    RegisterNode · StreamNetworkMap · UpdateEndpoints ·   │
│    Logout  +  bearer-token interceptor  +  notifier      │
├──────────────┬──────────────┬──────────────┬────────────┤
│ Authenticator│ PolicyEngine │ IPAllocator  │ Datastore  │  ← the four seams
│  (identity)  │   (ACLs)     │  (addresses) │ (storage)  │
├──────────────┴──────────────┴──────────────┴────────────┤
│  core/  — domain types + interfaces (the SDK, zero I/O)  │
└─────────────────────────────────────────────────────────┘
        gen/  — generated ConnectRPC code (from proto/)
```

Everything depends on `core/`; `core/` depends on nothing. Domain types are plain
Go structs — the server maps them to/from protobuf only at the API boundary.

### The four seams (`core/`)

| Interface       | Responsibility                    | Default implementation         |
|-----------------|-----------------------------------|--------------------------------|
| `Datastore`     | persist networks / users / nodes  | `store/memory` (in-memory) · `store/pg` (PostgreSQL) |
| `Authenticator` | join credential + session tokens  | `auth/memory` · `preauth` · `oidc` |
| `IPAllocator`   | hand out mesh addresses           | `ipam/cgnat` (100.64.0.0/10)   |
| `PolicyEngine`  | who-may-reach-whom                | `policy/allowall` · `policy/acl` (tags) |

The control plane is **multi-tenant**: every entity is scoped to a `Network`.

## Repository layout

```
proto/       protobuf sources (vpnx.v1)
gen/         generated ConnectRPC + message code
core/        domain types, typed keys, sentinel errors, the four interfaces
server/      the coordination server, interceptor, notifier, domain↔proto mapping
store/       memory/ (default Datastore) + pg/ (PostgreSQL, drops) + storetest/ (conformance suite)
auth/        memory/ (trivial), preauth/ (keys), oidc/ (SSO login), authtest/ (suite)
ipam/        cgnat/ (default IPAllocator) + ipamtest/ (conformance suite)
policy/      allowall/ (default flat mesh) + acl/ (tag-based ACL engine)
relay/       DERP-style packet relay over HTTP-upgrade (WireGuard-over-TCP)
admin/       operator AdminService: network/device/route + pre-auth key management
agent/       the node agent: DataPlane seam, key/state, ConnectRPC client, Run loop
             fake/      in-memory DataPlane (tests)
             wireguard/ real userspace WireGuard backend (Linux, build-tagged)
             magicdns/  DNS resolver (mesh names, tag-services, split-DNS, forward)
             dnsos/     Linux /etc/resolv.conf manager (build-tagged)
             stun/      minimal STUN client + server (NAT endpoint discovery)
cmd/vpnxd/       the control-plane binary
cmd/vpnx-agent/  the node agent binary
cmd/vpnx-stun/   a tiny STUN server binary
cmd/vpnx-relay/  a DERP-style relay server binary
examples/tagpolicy/  worked "derive a vertical" example (custom PolicyEngine)
scripts/e2e-wsl.sh          real two-node tunnel+ping test (Linux/WSL, root)
scripts/e2e-subnet-wsl.sh   real subnet-router test: client reaches a service behind a router
scripts/e2e-dns-wsl.sh      real MagicDNS test: resolve a node by name and ping it
scripts/e2e-nat-wsl.sh      real double-NAT test: two nodes behind separate NATs connect directly
scripts/e2e-relay-wsl.sh    real relay-only test: nodes connect via the relay (direct path blocked)
```

## The agent

The node agent (`cmd/vpnx-agent`) registers, streams its network map, and
drives a WireGuard tunnel from it. Its tunnel backend is a swappable `DataPlane`:
a fake for cross-platform tests, and a real userspace **wireguard-go** backend on
Linux. The whole orchestration is tested against a real control server with the
fake backend, and the real backend is proven end-to-end:

```sh
# On Linux (or WSL) as root: two agents in separate netns build a real encrypted
# tunnel coordinated by the control server, then ping across it.
sudo scripts/e2e-wsl.sh
# → ... 3 packets transmitted, 3 received, 0% packet loss ... E2E-TUNNEL-OK
```

## Quick start

```sh
# Generate code (only needed after editing proto/):
buf generate

# Build & test everything:
go test ./...

# Run the default control plane (prints a generated join key):
go run ./cmd/vpnxd -listen 127.0.0.1:8080
```

Register a node over the Connect JSON protocol (keys are 32 raw bytes, base64):

```sh
curl -X POST http://127.0.0.1:8080/vpnx.v1.CoordinationService/RegisterNode \
  -H "Content-Type: application/json" \
  -d '{"machineKey":"<b64-32b>","nodeKey":"<b64-32b>","authKey":"<join-key>","hostname":"laptop"}'
# → { "status":"REGISTRATION_STATUS_REGISTERED", "assignedIps":["100.64.0.1"], ... }
```

## Deriving a vertical product

Because customization is interface-first, a vertical product is just a different
composition. Replace only what you need:

```go
db, _ := sql.Open("pgx", dsn)                      // any database/sql PG driver
store := pg.New(db)                                // store/pg: PostgreSQL Datastore
_ = store.Migrate(ctx)                             // create schema if absent

srv, _ := server.New(
    server.WithDatastore(store),                   // durable PostgreSQL storage
    server.WithAuthenticator(myoidc.New(cfg)),     // real SSO
    server.WithPolicyEngine(tagpolicy.New()),      // custom ACLs
    // IPAllocator falls back to the built-in CGNAT default
)
path, handler := srv.Handler()
mux.Handle(path, handler) // mount in any net/http server
```

See [`examples/tagpolicy`](examples/tagpolicy) for a complete, tested example that
swaps **one** interface (same-tag isolation) and its behavioral proof.

## Testing

Each seam ships a **reusable conformance suite** (`storetest`, `authtest`,
`ipamtest`). Any implementation proves itself in one line:

```go
func TestMyStore(t *testing.T) {
    storetest.RunConformance(t, func() core.Datastore { return mystore.New() })
}
```

The server's end-to-end acceptance test (`server/server_test.go`) registers two
nodes, opens their map streams, asserts they see each other as peers, and checks
that an endpoint update propagates over the stream.

## Roadmap

- ✅ **Agent + WireGuard data plane** — tunnels come up from the network map.
- ✅ **Real identity** — pre-auth keys (`auth/preauth`), device approval flow
  (pending → approve), and OIDC/SSO browser login (`auth/oidc`).
- ✅ **Subnet routing / connectors** — a node advertises a CIDR into the mesh
  (e.g. a Kubernetes Service/Pod network); operator-approved routes let peers
  reach hosts behind that subnet-router node (Linux forwarding + NAT).
- ✅ **ACL enforcement** — tag-based policy engine (`policy/acl`): rules
  `src → dst` over tags/`*` shape each node's network map; load via
  `vpnxd -acl-file policy.json`.
- ✅ **MagicDNS** — configurable, default-on DNS (`agent/magicdns`): resolve mesh
  node names + tag-based service names, split-DNS, upstream forwarding; ACL-aware
  (built from the filtered map). OS integration via `vpnx-agent -dns`.
- ✅ **NAT traversal** — STUN endpoint discovery + keepalive hole-punching for
  cone NATs (`agent/stun`, direct UDP), **plus a DERP-style relay** (`relay/`,
  `cmd/vpnx-relay`) that tunnels WireGuard over TCP for hard/symmetric NATs
  and restrictive firewalls. Both proven under WSL (double-NAT direct;
  relay-only with the direct path blocked). The relay also opens the door to
  running everything over a single `:443`.
- ✅ **Admin API** — ConnectRPC `AdminService` (`admin/`): network CRUD, device
  approve/delete/list (+ pending), subnet-route approval, and pre-auth key
  management; guarded by an admin bearer token (`vpnxd -admin-token`).
- ✅ **Single-port mode** — the relay runs over an HTTP upgrade and shares
  `vpnxd`'s port (`vpnxd -relay`), so a node needs only that one port for
  both control and relayed data. Proven under WSL (relay tunnel on the control port).
- ✅ **Persistence** — SQL-backed `Datastore` (`store/pg`, PostgreSQL via the
  [drops](https://github.com/bernardoforcillo/drops) toolkit): networks/users/nodes
  with composite network-scoped keys and `ON DELETE CASCADE`, passing the exact
  same `store/storetest` conformance suite as the in-memory store. Verified
  against a real PostgreSQL (`scripts/test-pg-wsl.sh`, Podman `postgres:16`).
- **Web dashboard / CLI** — a UI over the admin API.
