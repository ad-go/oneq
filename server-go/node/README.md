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

## Real TUN, real ping

Beyond the protocol-level proof above, two instances of this binary were run with real TUN
interfaces (`10.77.0.1` and `10.77.0.2`, direct UDP on loopback) and **`ping` between them worked**:
0% packet loss, real ICMP packets round-tripping through TUN → encrypt → UDP → decrypt → TUN on
both sides. That exercises the full data path, not just the handshake math.

## What's implemented

- The full `tunmesh-pq/v2` handshake: INIT/RESP (`InitCreate`/`InitConsume`/`RespCreate`/
  `RespConsume`), hybrid X25519 + ML-KEM-768, matching `meshproto.py` byte for byte.
- Transport encryption: `MSession` (ChaCha20-Poly1305, DATA/RLY framing, 1024-bit replay window —
  `oneqtunel.ReplayWindow`'s exact semantics, not a smaller stand-in).
- A real TUN interface (`golang.zx2c4.com/wireguard/tun`, the same library WireGuard itself uses),
  with IP packets flowing end to end between two instances.

## What's not implemented (see the project's actual node — `server/oneqnode.py` / the Rust client —
for all of this)

- Relay registration or relaying: this is **direct point-to-point only**. Peer address and public
  key are given on the command line / a file, not discovered via `oneqrelay`'s node registry (which
  `server-go/`'s relay prototype *does* implement — a Go node that also talks to `server-go/`'s
  `/v1/c/{comm}/nodes` API and connects via its `/v1/relay` WS endpoint is the natural next step,
  not yet done).
- NAT traversal / STUN client, port mapping, NAT classification.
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

## Test

```sh
go test ./...
```

`TestHandshakeInteropWithPython` needs the project's WSL trixie chroot (see `CLAUDE.md` /
`crypto_test.go`'s `runWSL`) — it skips cleanly, rather than failing, where that isn't available.
