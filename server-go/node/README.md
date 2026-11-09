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

## Real TUN, real ping — six times

Real TUN interfaces, real ICMP packets round-tripping through TUN → encrypt → transport → decrypt →
TUN, **0% packet loss**, proven six times with growing scope, all 2026-11-09 except the first:

1. **Direct P2P** (`10.77.0.1`/`10.77.0.2`, UDP on loopback): two instances, manual key exchange.
2. **Relay, one peer**: both nodes logged in with a relay account, registered their keys, looked
   each other's public key up by node id, connected over the relay's `/v1/relay` WebSocket, did the
   handshake over that transport.
3. **Relay, full mesh (3 nodes)**: all three logged in, registered, and discovered *every other*
   community member automatically (no peer specified at all) via `GET /v1/c/{comm}/nodes`; each
   pair independently agreed on who initiates by comparing node ids (lower id goes first — no
   coordination, no `-initiate` flag); all 3 pairwise handshakes completed and **all 6 directional
   pings (3 pairs × 2 directions) succeeded**, 0% loss each.
4. **Session renewal past the old cliff**: two nodes meshed, pinged at t=0/60/120/160/195s. Before
   this day's session-maintenance work (`mesh.go`/`direct.go`'s `tick`), a session simply stopped
   working once it turned 180s old (`REJECT_AFTER` in `crypto.go`) — nothing re-handshook. The log
   shows a second `session established` line at t≈132s (the initiator renewing at `REKEY_AFTER`,
   120s, plus its retry spacing), zero `session expired` lines, and **every ping through t=195s
   still 0% loss** — 15s past where the old cliff would have broken it.
5. **Re-discovery without a restart**: node A started alone (no peers — it now proceeds instead of
   exiting), node C joined ~18s later; A's log shows `meshing with newly discovered <C's id>` at the
   next 30s poll, a session came up, and the ping succeeded — no restart of A involved.
6. **Direct P2P again, now with fragmented handshakes**: the same two-instance direct mode as test
   1, but with the INIT/RESP now actually split into `FRAG` datagrams on the wire (see "What's
   implemented" below) instead of one oversized raw datagram — a regression check after that
   framing change, not just the cross-language fragment/reassemble proof in `fragment_test.go`.

Tests 2, 3 and 4 forced each ping through its own TUN device with policy routing (`ip rule`/`ip
route ... table N`), since testing several nodes of the *same* mesh on *one* test host puts every
TUN interface on the same `/24` and the kernel can't otherwise tell them apart; a real deployment
(separate machines) doesn't have this wrinkle.

## What's implemented

- The full `tunmesh-pq/v2` handshake: INIT/RESP (`InitCreate`/`InitConsume`/`RespCreate`/
  `RespConsume`), hybrid X25519 + ML-KEM-768, matching `meshproto.py` byte for byte.
- Transport encryption: `MSession` (ChaCha20-Poly1305, DATA/RLY framing, 1024-bit replay window —
  `oneqtunel.ReplayWindow`'s exact semantics, not a smaller stand-in).
- A real TUN interface (`golang.zx2c4.com/wireguard/tun`, the same library WireGuard itself uses).
- **Direct UDP P2P** (`transport.go`'s `udpTransport`, `main.go`'s `runDirectMode`): exactly two
  instances, peer address/public key given on the command line / a file, unchanged since first
  written.
- **Via a `server-go` relay** (`main.go`'s `runRelayMode`, `relayclient.go`, `mesh.go`): login
  (`POST /v1/login`), register this node's key for an address (`PUT /v1/c/{comm}/nodes/{nid}`),
  discover every other community member (or just one, with `-peer-node-id`) via
  `GET /v1/c/{comm}/nodes`, then mesh with each of them over one multiplexed `/v1/relay` WebSocket
  (bearer-token authenticated, matching the relay's `claims()` check): one handshake and one
  `MSession` per peer, TUN packets routed to the right peer by matching the packet's IPv4
  destination against the relay-allocated address of each (`mesh.go`'s `byIP`).
- **Session maintenance** (`mesh.go`'s `tick`/`direct.go`'s `tick`, both modes), mirroring
  `oneqtunel.py`'s `Peer._tick`: a session is renewed (fresh INIT) once it's `REKEY_AFTER` (120s)
  old, retried every `HS_RETRY` (5s) until it lands, well before the hard `REJECT_AFTER` cutoff
  (180s) where it would otherwise just stop working — proven live, see "Real TUN, real ping" above.
  An established session with no other traffic for `KEEPALIVE` (25s) gets an empty DATA packet.
- **Re-discovery** (`main.go`'s `discoverNewPeers`, relay mode only): re-polls `GET
  /v1/c/{comm}/nodes` every 30s and meshes with anyone new, so a community member that joins after
  this node started still gets found — also proven live. Starting with zero peers (nobody else
  registered yet) no longer exits; it proceeds and keeps looking.
- **macOS/Windows TUN interface configuration** (`main.go`'s `configureInterface`, added this day):
  best-effort `ifconfig`/`netsh` commands for assigning the address — see the gap below, this one
  is unverified.
- **Handshake fragmentation** (`fragment.go`'s `Fragment`/`Reassembler`, direct UDP mode only):
  INIT (2349B) and RESP (2233B) are both bigger than `maxDgram` (1200B), so the real Python node
  *always* splits them into `FRAG` datagrams on the wire — before this, a direct-mode Go node sent
  each as one raw oversized UDP datagram, which two Go instances could still talk to each other
  with (hence the earlier "real ping" tests passing), but which a **real Python node could not have
  understood at all** (its `on_udp` only recognizes `T_FRAG`-wrapped chunks for handshake
  messages) — a genuine wire-interop gap, not just a robustness nice-to-have. Proven both ways
  against the real `oneqtunel.py`: Go fragments, the real `Reassembler` reassembles it correctly;
  the real `fragment()` splits a message, Go's `Reassembler` reassembles that correctly too (see
  `fragment_test.go`'s `TestFragmentInteropWithPython`). DATA packets are never fragmented, in
  Python or here. Relay mode is unaffected (handshake messages travel over a WebSocket frame, not
  a UDP datagram, so there's no MTU to split around).
- **NAT classification** (`nat.go`, a STUN *client* mirroring `oneqnat.py`'s `classify`/
  `NatProber`/`predict_delta`/`double_nat`/`can_punch`): three Binding-request transactions against
  a relay's STUN service (to its main port, its alt port, and the main port with CHANGE-REQUEST)
  tell apart `open`/`cone`/`port-restricted`/`symmetric`/`blocked`, exactly like the real node.
  Exposed as a standalone tool, `-natcheck host:port`, mirroring the project's existing `natcheck`
  (Rust) and `nat_check` (Python CLI) — run it against any relay's `-stun-port`. Verified live
  against the real `server-go` relay's real STUN server: classified `open` on localhost (correctly
  — no NAT between a process and itself), mapped port matching the local port. The decision logic
  itself (`PredictDelta`/`DoubleNAT`/`CanPunch`) is unit-tested against worked examples from
  `oneqnat.py`'s own logic, traced through by hand.

## What's not implemented (see the project's actual node — `server/oneqnode.py` / the Rust client —
for all of this)

- Falling back from direct to relay (or trying both): it's one or the other, chosen at startup by
  which flags are given, not negotiated/attempted per peer.
- IPv6: not actually a gap for this project — `meshdb.create_community` only accepts IPv4 subnets,
  so a mesh's own traffic is always IPv4; `mesh.go`'s `ipv4Dst` matches that.
- **Using** the NAT classification above: nothing feeds it into the mesh yet — no candidate
  gathering, no hole punching (`T_PUNCH`), no automatically sending a measured `nat` field on
  `PUT .../nodes/{nid}` (the relay already accepts and stores one, see `server-go/README.md`), no
  port mapping (`oneqportmap.py`'s PCP/NAT-PMP/UPnP — not ported at all), roaming (the peer's
  address changing). `nat.go`'s classifier is a correct, verified building block, not yet wired to
  anything; direct mode still needs its one fixed peer address to work and has no fallback to relay
  if that breaks.
- macOS/Windows TUN interface configuration is implemented (see above) but **untested** — no
  macOS/Windows host was exercised for this session's change, only read against the common
  `ifconfig utunN`/`netsh interface ip` patterns; `client/core/src/routes_os.rs` remains the
  project's actual, tested cross-platform reference.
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

## Run (any number of instances, via a `server-go` relay — a real mesh)

```sh
# a server-go relay must already be running with a community+user every node can log into, e.g.:
#   oneqrelay-go -addr :8095 -community oneq/10.77.1.0/24 -seed-user oneq/admin/<password>/user
echo <password> > pw
./oneqnode-go -key-file a.key -genkey-only   # not required, just handy to see each node_id logged

sudo ./oneqnode-go -key-file a.key -ifname oneqA -relay-url http://127.0.0.1:8095 \
  -community oneq -user admin -password-file pw -name nodeA
sudo ./oneqnode-go -key-file b.key -ifname oneqB -relay-url http://127.0.0.1:8095 \
  -community oneq -user admin -password-file pw -name nodeB
sudo ./oneqnode-go -key-file c.key -ifname oneqC -relay-url http://127.0.0.1:8095 \
  -community oneq -user admin -password-file pw -name nodeC
```

Each instance logs in, registers its key (the relay allocates the TUN address — `-tun-ip` is only
needed to override it), lists the community (retrying for ~15s in case nobody else has registered
yet, but proceeding either way) and meshes with **every other member it finds** — no
`-peer`/`-peer-pub-file`/`-listen`/`-initiate` needed: the relay replaces the out-of-band key
exchange and the direct UDP socket, and each pair decides who sends the first handshake message by
comparing node ids, not a flag. Add `-peer-node-id <hex>` to connect to only that one member instead
of the whole community. Every 30s it re-checks the community for anyone new (`discoverNewPeers`) —
no restart needed when a member joins later — and keeps each session renewed indefinitely (see
"Real TUN, real ping" above).

## Test

```sh
go test ./...
```

`TestHandshakeInteropWithPython` needs the project's WSL trixie chroot (see `CLAUDE.md` /
`crypto_test.go`'s `runWSL`) — it skips cleanly, rather than failing, where that isn't available.
