# oneqnode-go (v0.1.0) — experimental

A Go reimplementation of the `tunmesh-pq/v2` node protocol (`server/meshproto.py` + the primitives
it reuses from `server/oneqtunel.py`), with a real TUN interface. Built 2026-11-09 as a sizing/
speed prototype alongside `server-go/` (the relay prototype) — **not** a replacement for the Rust
client or Python node in any deployment. Versioned independently (bump `Version` in `version.go`
whenever this directory's behavior changes).

## Why this is notable

Unlike the Rust client (`client/core`), which stores the ML-KEM-768 private key in its fully
expanded form (2432 bytes total with the X25519 key) and so **cannot** load a key the Python node
generated, Go's `crypto/mlkem` standard-library package uses the same compact 64-byte seed format
as Python's `cryptography` library. `IdentityFromBytes`/`ToBytes` in `crypto.go` round-trip a
Python-generated identity exactly — see `crypto_test.go`'s `TestHandshakeInteropWithPython`, which:

1. Loads two identities the real `server/oneqtunel.Identity.generate()` produced (checked into the
   test as fixed vectors) and confirms their public keys match.
2. Builds an INIT in Go and has the **real** `meshproto.init_consume`/`resp_create` (run via WSL —
   the test skips, not fails, where that isn't set up) consume it and answer.
3. Confirms the derived session keys match exactly in both directions (Go's send key = Python's
   recv key and vice versa).
4. Encrypts a DATA packet in Go and has Python's real `meshproto.MSession.decrypt` decrypt it
   correctly.

So a Go node, a Python node and the Rust client all speak the identical wire protocol — just not
all three can *load* each other's exported private keys (Rust needs a fresh identity, matching the
2026-11-08 session's finding when migrating a host from the Python node to the Rust client).

## Real TUN, real ping — twice

Two instances of this binary were run with real TUN interfaces and **`ping` between them worked**,
0% packet loss, real ICMP packets round-tripping through TUN → encrypt → transport → decrypt → TUN
on both sides. First in **direct P2P mode** (`10.77.0.1`/`10.77.0.2`, UDP on loopback). Then, after
2026-11-09's relay integration, in **relay mode** (`10.77.1.x` addresses, allocated by a running
`server-go` relay, not typed in): both nodes logged in with a relay account, registered their keys,
looked each other's public key up by node id, connected over the relay's `/v1/relay` WebSocket, did
the handshake over that transport, and `ping` worked in both directions — forced through each node's
own TUN device with policy routing (`ip rule`/`ip route ... table N`), since testing two nodes of
one mesh on a single host puts both TUN interfaces on the same `/24` and the kernel can't otherwise
tell them apart; a real deployment (separate machines) doesn't have this wrinkle.

## What's implemented

- The full `tunmesh-pq/v2` handshake: INIT/RESP (`InitCreate`/`InitConsume`/`RespCreate`/
  `RespConsume`), hybrid X25519 + ML-KEM-768, matching `meshproto.py` byte for byte.
- Transport encryption: `MSession` (ChaCha20-Poly1305, DATA/RLY framing, 1024-bit replay window —
  `oneqtunel.ReplayWindow`'s exact semantics, not a smaller stand-in).
- A real TUN interface (`golang.zx2c4.com/wireguard/tun`, the same library WireGuard itself uses),
  with IP packets flowing end to end between two instances.
- Two transports behind one `transport` interface (`transport.go`): direct UDP P2P (the original
  mode), and **via a `server-go` relay** (`relayclient.go`): login (`POST /v1/login`), register this
  node's key for an address (`PUT /v1/c/{comm}/nodes/{nid}`), look up a named peer's public key
  (`GET /v1/c/{comm}/nodes`), then connect the data plane over `/v1/relay`'s WebSocket (bearer-token
  authenticated, matching the relay's `claims()` check). `handshake()`/the TUN pumps run unchanged
  over either transport.

## What's not implemented (see the project's actual node — `server/oneqnode.py` / the Rust client —
for all of this)

- Multi-peer mesh: relay mode still talks to exactly **one** named peer (`-peer-node-id`), not every
  online community member — a real node keeps a session per reachable peer.
- Falling back from direct to relay (or trying both): it's one or the other, chosen at startup by
  which flags are given, not negotiated/attempted per peer.
- NAT traversal / STUN client, port mapping, NAT classification — relay mode sidesteps needing this
  for connectivity (the relay forwards everything), but a real deployment still wants direct paths
  when possible.
- Fragmentation (`FRAG`/`T_PUNCH` messages) — packets larger than fit in one UDP datagram are not
  split; the TUN MTU (1220) keeps this from mattering in the ping test, but a real deployment needs
  it.
- Re-handshake / session rotation (`REJECT_AFTER` is honored — the session simply stops working —
  but nothing automatically re-handshakes), roaming (peer address changes), keepalives.
- macOS/Windows interface configuration (`configureInterface` in `main.go` only runs `ip addr`/
  `ip link` — Linux only; the project's own `client/core/src/routes_os.rs` is the model for adding
  the other platforms).
- Persistence beyond the on-disk identity file.

## Build

```sh
go build -o oneqnode-go .                                 # current OS (TUN creation needs root/administrator)
GOOS=linux GOARCH=amd64 go build -o oneqnode-go-linux .    # or darwin/amd64, darwin/arm64, windows/amd64 —
                                                            # Go cross-compiles natively
./oneqnode-go -version
```

## Run (two instances, direct P2P — see the file header in `main.go`)

```sh
# generate each side's identity first
./oneqnode-go -key-file a.key -genkey-only
./oneqnode-go -key-file b.key -genkey-only
# give each side the other's public key (a.key.pub / b.key.pub)

sudo ./oneqnode-go -key-file a.key -peer-pub-file b.key.pub -tun-ip 10.77.0.1/24 -ifname oneqA \
  -listen 127.0.0.1:51820 -peer 127.0.0.1:51821 -initiate
sudo ./oneqnode-go -key-file b.key -peer-pub-file a.key.pub -tun-ip 10.77.0.2/24 -ifname oneqB \
  -listen 127.0.0.1:51821 -peer 127.0.0.1:51820
# then, from a third shell: ping 10.77.0.2
```

Exactly one side must pass `-initiate`.

## Run (two instances, via a `server-go` relay)

```sh
# a server-go relay must already be running with a community+user both nodes can log into, e.g.:
#   oneqrelay-go -addr :8095 -community oneq/10.77.1.0/24 -seed-user oneq/admin/<password>/user
echo <password> > pw
./oneqnode-go -key-file a.key -genkey-only   # note each side's printed node_id
./oneqnode-go -key-file b.key -genkey-only

sudo ./oneqnode-go -key-file a.key -ifname oneqA -relay-url http://127.0.0.1:8095 \
  -community oneq -user admin -password-file pw -peer-node-id <b's node_id> -initiate
sudo ./oneqnode-go -key-file b.key -ifname oneqB -relay-url http://127.0.0.1:8095 \
  -community oneq -user admin -password-file pw -peer-node-id <a's node_id>
```

Each side logs in, registers its key (the relay allocates the TUN address — `-tun-ip` is only
needed to override it), looks the other up by node id (retrying for ~15s in case it hasn't
registered yet), then connects the data plane over `/v1/relay`. No `-peer`/`-peer-pub-file`/
`-listen` needed — the relay replaces the out-of-band key exchange and the direct UDP socket.

## Test

```sh
go test ./...
```

`TestHandshakeInteropWithPython` needs the project's WSL trixie chroot (see `CLAUDE.md` /
`crypto_test.go`'s `runWSL`) — it skips cleanly, rather than failing, where that isn't available.
