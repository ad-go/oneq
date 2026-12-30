# oneqnode-go (v0.1.0) — experimental

A Go reimplementation of the `tunmesh-pq/v2` node protocol (`server/meshproto.py` + the primitives
it reuses from `server/oneqtunel.py`), with a real network interface — a TAP device as of
2026-11-09 (see "Foundational gap found" below for why; it started the day as a TUN/L3 interface,
which several sections below still describe historically). Built 2026-11-09 as a sizing/speed
prototype alongside `server-go/` (the relay prototype) — **not** a replacement for the Rust client
or Python node in any deployment. Versioned independently (bump `Version` in `version.go` whenever
this directory's behavior changes).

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

## A real bug every earlier "real ping" test here missed (2026-11-09, read this before the rest)

Every "0% packet loss" claim this file made earlier the same day was a **false positive**. The
root cause: `golang.zx2c4.com/wireguard/tun`'s `CreateTUN` always requests `IFF_VNET_HDR`, which
this environment's kernel grants, which means `Device.Write` requires its `offset` argument to
reserve `virtioNetHdrLen` (10) bytes for a virtio-net header — passing `offset: 0`, which every
`dev.Write` call in this package did until now, makes `Write` fail immediately with `"invalid
offset"` and deliver nothing. **No decrypted packet had ever actually reached a TUN device.** A
self-test (`dev.Write([][]byte{make([]byte, 20)}, 0)` right after `CreateTUN`) confirmed it
directly: `n=0 err=invalid offset`.

Every prior ping "succeeded" anyway because every test ran both mesh peers **as two TUN interfaces
on the same machine**: pinging a destination address that is *also* configured on another local
interface of that same machine is answered by the kernel's own "local" routing table — checked
before any custom route, and before the destination interface's backing process (or correctness)
matters at all — so `ping` got a reply without the tunnel carrying a single byte. Confirmed
directly: with the bug still present, killing one node's process entirely and leaving its TUN
interface/address in place, `ping` to its address **still succeeded**, 0% loss, proving the
"result" never depended on that node's code running.

**The fix** (`main.go`'s `writeToTUN`): allocate the write buffer with the required header space
and pass the matching offset, used by every DATA-delivery call site (`mesh.go`, `direct.go`)
instead of calling `dev.Write` directly.

**Genuine re-verification**, this time with the two kinds of false positive impossible — each node
run inside its own Linux network namespace (`ip netns`), connected only by a veth pair to the host
(where the relay runs); from inside one namespace, the other node's address is not locally known by
any route at all, so a reply can only come from the tunnel actually carrying the packet:

- **Relay, 2 nodes, isolated namespaces**: `ping` between the two nodes' TUN addresses, each run
  from inside the *other* node's namespace — **0% loss, both directions**, genuinely through
  TUN → encrypt → relay WebSocket → decrypt → TUN.
- **Relay, full mesh, 3 nodes, isolated namespaces**: all three in separate namespaces, meshed
  automatically; **all 6 directional pings (3 pairs × 2 directions) succeeded, 0% loss**, same
  genuine isolation.
- **Direct UDP P2P, isolated namespaces, with the host granted a narrow forwarding rule between
  them** (this environment's Docker install sets the kernel's `FORWARD` chain to drop by default;
  the user approved a scoped `iptables -I FORWARD -i vA-host -o vB-host -j ACCEPT` pair for exactly
  these two test interfaces, removed again once the test was done): the fragmented handshake
  completes and **`ping` between the two namespaces' TUN addresses succeeded, 0% loss** — the same
  genuine proof as the relay-mode tests above, this time for the two-instance mode.
- **The opportunistic direct data path itself** (not just the candidate exchange — see "What's
  implemented" below), same forwarding rule, relay mode: both nodes' logs show
  `direct path confirmed` — a real decrypted DATA packet actually arrived over the direct UDP path
  in both directions, between two genuinely separate namespaces, with the relay still available but
  no longer the one delivering it.

(The last two bullets needed the host to forward between the two test namespaces directly, which
this environment's Docker install blocks by default — the user approved a narrow, scoped
`iptables FORWARD` rule for only those two test interfaces, removed again once the tests were done.)

What the bug did **not** touch, because none of it goes through a TUN device at all: the handshake
math (`crypto_test.go` vs real `meshproto.py`), proof-of-possession round trip, fragment wire format
(`fragment_test.go` vs real `oneqtunel.py`), NAT classification against a real STUN server, and the
session-renewal/re-discovery *mechanisms* — each of those was, and remains, genuinely verified by
direct function-level checks or log timestamps, independent of ping. What those earlier entries got
wrong was specifically treating "ping succeeded" as proof that data was flowing — it wasn't yet.

Earlier same-day entries in this section described forcing each ping through its own TUN device
with policy routing (`ip rule`/`ip route ... table N`) instead of namespace isolation — that
technique only disambiguates *which* local route a packet takes, it does not stop the "local"
table from answering a locally-known address first, which is exactly the false positive above.
Network-namespace isolation replaced it for that reason.

## What's implemented

- The full `tunmesh-pq/v2` handshake: INIT/RESP (`InitCreate`/`InitConsume`/`RespCreate`/
  `RespConsume`), hybrid X25519 + ML-KEM-768, matching `meshproto.py` byte for byte.
- Transport encryption: `MSession` (ChaCha20-Poly1305, DATA/RLY framing, 1024-bit replay window —
  `oneqtunel.ReplayWindow`'s exact semantics, not a smaller stand-in).
- A real network interface — originally a TUN device (`golang.zx2c4.com/wireguard/tun`, the same
  library WireGuard itself uses), replaced 2026-11-09 by a TAP device (`tap_linux.go`) to match the
  real mesh's L2 design; see "Foundational gap found" below.
- **Direct UDP P2P** (`transport.go`'s `udpTransport`, `main.go`'s `runDirectMode`): exactly two
  instances, peer address/public key given on the command line / a file, unchanged since first
  written.
- **Via a `server-go` relay** (`main.go`'s `runRelayMode`, `relayclient.go`, `mesh.go`): login
  (`POST /v1/login`), register this node's key for an address (`PUT /v1/c/{comm}/nodes/{nid}`),
  discover every other community member (or just one, with `-peer-node-id`) via
  `GET /v1/c/{comm}/nodes`, then mesh with each of them over one multiplexed `/v1/relay` WebSocket
  (bearer-token authenticated, matching the relay's `claims()` check): one handshake and one
  `MSession` per peer. Originally routed TUN packets to a peer by IPv4 destination; since
  2026-11-09 this is a real L2 switch instead, routing Ethernet frames by destination MAC
  (`mesh.go`'s `byMAC`) — see "Foundational gap found" below.
- **Session maintenance** (`mesh.go`'s `tick`/`direct.go`'s `tick`, both modes), mirroring
  `oneqtunel.py`'s `Peer._tick`: a session is renewed (fresh INIT) once it's `REKEY_AFTER` (120s)
  old, retried every `HS_RETRY` (5s) until it lands, well before the hard `REJECT_AFTER` cutoff
  (180s) where it would otherwise just stop working — proven live, see "Real TUN, real ping" above.
  An established session with no other traffic for `KEEPALIVE` (25s) gets an empty DATA packet.
- **Re-discovery** (`main.go`'s `discoverNewPeers`, relay mode only): re-polls `GET
  /v1/c/{comm}/nodes` every 30s and meshes with anyone new, so a community member that joins after
  this node started still gets found — also proven live. Starting with zero peers (nobody else
  registered yet) no longer exits; it proceeds and keeps looking.
- ~~macOS/Windows TUN interface configuration~~ — added this day, then removed the same day when
  the TUN→TAP change made it moot: `tap_other.go` fails clearly on those platforms instead (no TAP
  driver exists in this project for either yet — see the gap below).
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
- **Opportunistic direct data path for relay-mode peers** (`mesh.go`'s `sendData`/`directRecvLoop`,
  `main.go`'s `classifyOwnNAT`/`UpdateEndpoints`): each node reports a reachable public endpoint
  (if its NAT classification found one — `PublicEndpoint()`, same rule as `oneqnat.py`'s) back to
  the relay, and reads peers' reported endpoints from `GET /v1/c/{comm}/nodes`. The handshake still
  always goes over the relay; once it's done, DATA is sent to a peer's candidate address as a probe
  alongside the relay copy, switching to sending only that way once a real decrypted packet actually
  comes back over it (falling back to relay + re-probing if that goes quiet for `DIRECT_STALE`,
  75s). **Fully verified**, genuinely isolated (two nodes in separate network namespaces, a narrow
  user-approved `iptables FORWARD` rule between their two test veth interfaces only): the candidate
  exchange (`direct-path candidate`/`learned direct-path candidate`), and — the part that actually
  matters — `direct path confirmed` on both sides, a real decrypted DATA packet genuinely delivered
  over the direct UDP path instead of the relay, both directions.
- **Post-quantum-only TLS to the relay** (`tls.go`, used by `relayclient.go` and the WebSocket
  dial in `main.go` whenever `-relay-url` is `https://`): TLS 1.3, X25519MLKEM768 only, matching
  `pqtls.py`/`pq_openssl.cnf` exactly. `-relay-cafile` pins trust to a given CA (the project's own
  private CA for a real deployment, or a throwaway test one) instead of the system roots. Verified
  live, cross-language: the real `pqtls.client_context()` completes a handshake against this
  node's own relay counterpart's HTTPS listener (see `server-go/README.md`'s `tls.go` row), and
  this node's full login/register/WebSocket-connect flow completes the same way, cert-verified,
  against it.
- **Failover between several relays** (`relayclient.go`, mirroring `oneqnode.py`'s `Control`
  class): `-relay-url` takes a space- or comma-separated list (`node.conf`'s `relays = r1 r2`
  convention) — login tries each in order; once connected, every subsequent API call retries on a
  network error or a 429/5xx by rotating to the next one (bounded to `len(urls)*2+2` attempts,
  same as Python), and a bare 401 re-logs-in against the *same* relay first before rotating,
  matching `Control`'s exact `_call` retry shape. Verified live: with the first relay in the list
  simply not listening, the node logs the connection failure, rotates ("switching to relay..."),
  and completes login/registration/mesh-connect against the second one. A WebSocket drop *after*
  that point isn't hot-swapped in place — the process is meant to be run under a supervisor with
  `Restart=on-failure` (as the project's real services already are), which retries the whole
  sequence, including failover, from scratch.
- **Proof of possession, client side** (`pop.go`'s `answerChallenge`, matching `oneqpop.py`'s
  `Prover.answer`): server-go's relay already issued and verified challenges (`pop.go` there), but
  nothing in this node ever *answered* one — every registration against a relay with
  `-require-pop` (every real deployment) would 403. `main.go` now fetches a challenge
  (`POST .../nodes/{nid}/challenge`) and answers it (decapsulate the ML-KEM-768 ciphertext with this
  identity's own key, X25519 with the challenge's ephemeral key, derive the AEAD key, decrypt to
  recover `r`, HMAC a proof) before both the initial registration and every later
  `UpdateEndpoints` call — a relay PoP-locks a record on its first verified proof, after which every
  update needs a fresh one too. Verified live against a real relay (a copy of the real `oneqrelay`
  node `z`'s registry, migrated to server-go's schema, `-require-pop`): registration 403'd before
  this fix, succeeded after it, discovered and meshed with all 13 real migrated peers by name, and
  the NAT-classification endpoint update (previously also 403ing) succeeded silently.

- **Presence refresh** (`main.go`'s `keepPresence`): the relay only considers a node "online"
  (`oneqrelay.py`'s `meshdb.set_presence`, 90s TTL) for as long as it keeps re-registering —
  `register_every` there is 20s. This node used to call `RegisterNode` exactly once, at startup;
  past 90s a real Python relay would show it as offline even while its WebSocket connection was
  perfectly healthy. `keepPresence` now re-registers (with a fresh PoP proof) every 20s. Found live
  installing on real infrastructure (see below) — none of this day's earlier Go-to-Go tests caught
  it, because server-go's own relay computes "online" from live WebSocket presence, not a TTL.

## Foundational gap found 2026-11-09: this node is L3 (TUN), the real mesh is L2 (TAP)

`ARCHITECTURE.md` says it plainly: "Rețeaua este o rețea Ethernet virtuală (L2, TAP)" — the mesh
is a virtual Ethernet network, and `oneqnode.py`'s own line says it "comută cadre Ethernet între
TAP și sesiuni" (switches Ethernet *frames* between its TAP device and sessions). This node has
always created a TUN device (`createAndConfigureTUN`) and encrypted raw IP packets as its DATA
payload — a structural mismatch with every real node, not a wire-format bug like the ones below.
The handshake (crypto only, transport-agnostic) completing fine masked this all day in Go-to-Go
testing, since both sides shared the same wrong assumption consistently with each other. Found only
once a handshake with a *real* Python/Rust peer succeeded (after the fixes below) and DATA still
never produced a reply, on every peer, in both initiator and responder roles — ruled out everything
else first (fragmentation-offset math on `tun.Device.Read`, checked directly against
`golang.zx2c4.com/wireguard/tun`'s source: `Read`'s `offset` argument only affects where the
already-stripped packet lands in the caller's buffer, never where the kernel's virtio header goes,
so unlike `Write` it's fine at `offset=0` — this was not it). A real peer decrypting this node's raw
IP packet as if it were an Ethernet frame (or vice versa) gets nonsense and silently drops it; no
ARP, no MAC handling, no Ethernet framing exists anywhere in this node at all. Fixing this for real
is a structural change (TAP device creation, frame constructon/parsing, MAC allocation) across
`main.go`/`mesh.go`/`direct.go`, not a patch.

**Implemented the same day.** `tap_linux.go` opens `/dev/net/tun` with `IFF_TAP|IFF_NO_PI` (exactly
`oneqnode.py`'s `Tap`/`configure_tap`'s ioctl and `ip` command sequence — no virtio header at all
with `IFF_NO_PI`, so none of the old TUN code's offset juggling is needed); `tap_other.go` fails
clearly on macOS/Windows instead of silently running the old, incompatible L3 path (no TAP driver
exists in this project for either yet). `mesh.go` is now a real L2 switch, not an L3 router:
`pumpTunOut` reads a full Ethernet frame and routes by **destination MAC** (`byMAC` — `mac_owner` in
`oneqnode.py`, populated from the relay's node list, which already reports each member's allocated
MAC); a known unicast MAC goes to exactly that peer (`sendFrameTo`), anything else — broadcast,
multicast, or a unicast MAC nobody here has learned — floods to every peer (`floodFrame`), same as a
real switch. `acceptFrame` ports `oneqnode.py`'s `_deliver` anti-spoofing checks: a peer may only
send frames claiming its own MAC (and, for an IPv4/ARP frame, its own IPv4 source address), never
another known member's or this node's own. Deliberately not ported: `mac_table` (dynamic MAC
learning for a host bridged behind a peer) and any ARP-proxy logic — there isn't one in the real
node either; ARP just works, because the real kernel on each end answers it natively once its
request/reply frame is switched across like any other frame.

**Verified live, genuinely isolated (two Linux network namespaces, two independent TAP devices, a
real `server-go` relay in between)**: both nodes' TAP interfaces came up with distinct, correctly
`ip link`-assigned MACs; a real `ping` in both directions succeeded, 0% loss — the first real
confirmation that frames (not just the handshake) survive this node's full TAP/L2 path end to end.
**Re-verified against real infrastructure the same day — and this is the real closing-out of the
whole day's dock3 investigation.** Rebuilt and reinstalled on dock3, registering fresh against the
real `x.1q.ro` relay. Real `session established` against real Python/Rust peers (as before), and
this time — with TAP/L2 instead of TUN/L3 — a real `ping` actually succeeded: **10 of 11 other real
community members reachable, 0% loss** (`z`, `x`/dock1, `n`, `m` — the NAT/exit-node gateway,
specifically, after a slightly longer ARP settle time — `y`, `dock2`, `mac`, `windows`, `dev`, and
`android` over a real LTE connection, 20-110ms RTT). The one that never answered (`i`,
`10.10.0.254`) never completed a handshake either, on any attempt — consistent with simply being
offline, not a reachability bug. The user then had dock3's cutover made permanent:
`systemctl enable oneqnode-go.service`, `systemctl disable oneqclient.service` — the Rust client's
binary and config are untouched on disk for an instant rollback, but dock3 now boots into this
node by default.

## Installed on real infrastructure, 2026-11-09: both z's relay and dock3's node, permanently

With the user's explicit go-ahead, this node and `server-go`'s relay were installed as a real
replacement on the project's actual `z`/`dock3` hosts — not a drill. **z's relay swap is live and
stayed that way**: `oneqrelay.service` (Python) stopped, `oneqrelay-go.service` started on the same
port 80, loaded from a migrated copy of the real registry (`server-go/README.md`'s row on this),
federation links with the real `x`/`y` relays came up both directions immediately, and `z`'s own
Python mesh node reconnected and re-established real sessions with its peers automatically. Verified
through the real public `https://z.1q.ro` endpoint, not just internally.

**dock3's node swap took several attempts, each rolled back, before succeeding for good (see the
very end of this section).** `oneqclient.service` (Rust) was stopped and
this node started in its place, registering against the real `x.1q.ro` relay. Two real gaps were
found and fixed in the process — proof of possession (above) and presence refresh (above) — after
which the node correctly showed `"online": true` to a real Python relay. But no real peer (the
project's actual Python/Rust nodes — dock1, m, n, x, y, windows, android, mac, etc.) ever completed
a handshake with it: no `session established` ever logged, on either side, despite `discoverNewPeers`
correctly listing all of them as peers.

**Root cause found (static analysis, no live retry yet): the initiator/responder rule itself
disagreed between implementations.** `mesh.go`'s `addPeer` used to decide via
`bytesLess(mn.me.NodeID(), id)` — comparing each side's **node id** (`NodeID()`, the SHA-256 hash of
the public key). `oneqnode.py` (`p.initiator = self.me.pub < pub`, around line 1155) and the Rust
client (`engine.rs`: `initiator: me_pub < m.pub_key.as_slice()`) both compare the **raw public key**
instead. A hash's byte order has no relation to its input's, so for a given pair the two rules can
disagree outright — and with dock3's new identity they did: both sides independently concluded "I'm
the responder," so neither ever sent the first INIT (both implementations gate `sendInit`/`_send_init`
on `if initiator`). The WebSocket relay framing itself was checked and matches exactly
(`dst(16)+payload` out, `src(16)+payload` in, both sides `BinaryMessage`/`WSMsgType.BINARY`, no
"hello" needed on connect) — this was never a framing bug. Fixed: `addPeer` now compares
`mn.me.Pub` with `pub` directly, matching Python/Rust. `mesh_test.go`'s
`TestInitiatorDecisionUsesRawPub` constructs a pub deliberately chosen so the two rules disagree and
confirms the raw-pub rule wins (and, run against the old code, reproduces the exact failure mode: a
nil-mux panic in `sendInit` from a wrongly-decided `initiator=true`).

**Retried against real infrastructure with that fix: a second real gap immediately surfaced.**
dock3's node crashed on its very first real handshake attempt: `relay recv: websocket: close 1009
(message too big)`. INIT (2349B) and RESP (2233B) both exceed `oneqrelay.py`'s own
`RELAY_MAX_MSG` (2048B) — the real relay was closing the connection outright. This project's own
prior assumption ("relay mode's handshake travels over a WebSocket frame, no MTU to split around")
was wrong: `oneqnode.py`'s `_send_hs` always fragments INIT/RESP (`fragment.go`'s mechanism) over
*either* transport, UDP or relay — this just never mattered before because every earlier test was
Go-to-Go through a `server-go` relay with no such cap. Fixed: `mesh.go`'s `sendInit`/the RESP send
in `handleFrame` now go through a new `sendHandshakeMsg` helper that fragments first, and
`dispatchLoop` reassembles (`tFrag`-tagged payloads fed through the same `Reassembler` direct mode
already used) before dispatching. Retried again: real `session established` logged against several
real Python/Rust peers, both as initiator and responder — the handshake itself now genuinely
completes against real infrastructure.

**But DATA still never got a reply, from any real peer, in either role — and that turned out to be
the foundational L2-vs-L3 gap described above, not another quick fix.** Ruled out the TUN
read-offset math specifically (checked directly against the vendored library's source) before
concluding this. dock3 was switched back to the Rust client both times (confirmed 0% ping loss
restored each time) rather than leave it disconnected from the mesh.

## x and y's relays cut over too, same day: a livelock and a real federation-routing failure

Completing the day's plan, `m`/`n` (dock1/dock2's node-only containers) and then `x`/`y`
(dock1/dock2's relays) were cut over the same way as `z`/dock3 — `m`/`n` loaded their *real*
existing identity key file directly (`load_identity`'s base64 format is byte-identical between
this node and `oneqtunel.py`, confirmed live: loading a copy of `m`'s real key reported the exact
node id `m`'s real registry entry already has), so these kept their real IP/MAC, no re-registration
needed. `x`/`y` followed `z`'s relay-cutover recipe exactly (migrate a fresh copy of each relay's
*own* live registry, not `z`'s older snapshot, reuse the real secret/admin files in place).

Two more real gaps surfaced, found by testing against this real infrastructure, not assumed:

- **A retry livelock** (`mesh.go`/`direct.go`'s `tick`): fixed, see the commit — gated retries on
  whether the last INIT was ever answered (`pendingInit`), not just a blind `hsRetry` timer, since
  the blind version discards the one in-flight reply that would have succeeded whenever a round
  trip runs even slightly long (seen for real right after `x`'s cutover, when several peers renewed
  at once).
- **A real, confirmed consequence of the no-registry-replication gap already documented in
  `server-go/README.md`**: `oneqrelay.py`'s `route()` has no flood fallback — on an unknown
  destination it forwards *only* to the specific relay `_relay_at()` says the node is attached to,
  learned via `/fed/v1/sync` syncing the shared registry. This relay doesn't implement
  `/fed/v1/sync` at all, so a real Python relay can **never** learn a node is attached to this one,
  and silently drops every frame meant for it — not just "more federation traffic than the real
  thing," the gap's previous framing, but a hard, permanent delivery failure between a real Python
  relay and this one specifically. This relay's own `fed.go` floods on an unknown destination
  instead of relying on that knowledge, so the symptom disappears once *both* ends are this relay:
  confirmed live — `x`'s own co-located node was unreachable from dock3 the entire time `y` was
  still Python, and started working within seconds of `y`'s own cutover to this relay.

Verified live after both fixes: `m`, `n`, `x`, `y`, `z` all reachable from dock3, 8/8 pings, 0%
loss, sustained (not just a lucky single attempt). All five now boot into this relay/node by
default (`systemctl enable`); the Rust/Python originals are stopped and disabled, not removed.

## Windows/macOS: a software TUN-to-L2 shim, not a real TAP driver (2026-11-09)

Neither OS lets this project create a real L2/TAP adapter without a separately-installed,
pre-signed third-party component: Windows needs OpenVPN's `tap-windows6` driver, macOS needs a
kernel extension (deprecated, SIP-gated) — neither is something a Go program can bundle or build
for itself. Investigating this turned up that **the project's own real Rust client already solves
the exact same problem, in production, right now**: `client/core/src/l3.rs` opens an ordinary
IP-only TUN device (Wintun on Windows, `utun` on macOS — both L3-only) and wraps/unwraps Ethernet
headers in software around it, including answering ARP "who-has" requests for its own address
locally, so a real TAP-based peer's kernel can find it exactly as it would find any other host on
the segment. Confirmed live the same day: pings from the real Windows PC (10.10.0.105) and the real
Mac (10.10.0.91) — both unmodified, already-running Rust clients — through `x`/`y`/`z`/`m`/`n`
(all cut over to this Go relay/node earlier that day), 0% loss on every host.

So the fix here is not a driver at all — it's porting `l3.rs`'s approach into this node, which
needed no change to `mesh.go`/`direct.go` at all: both already consume `tapDevice.Read`/`Write` as
full Ethernet frames, so the translation lives entirely inside the device itself.
`tap_tunshim.go` (`windows || darwin`) wraps `golang.zx2c4.com/wireguard/tun`'s cross-platform
`tun.Device` (already a dependency, used internally by `tap_linux.go`'s neighbor on every other
OS) and:

- `learnIPMAC` records each peer's IP→MAC from the relay's node list (`mesh.go`'s `addPeer` calls
  it for every member) — mirrors `l3.rs`'s `Directory.set`; there is never a need to send our own
  ARP request, since every mesh member's mapping is already known this way.
- `ipToFrame` wraps an outgoing IPv4 packet from the OS in a 14-byte Ethernet header: a known
  member's real MAC for unicast, the broadcast/multicast Ethernet address for those (which
  `mesh.go`'s existing `pumpTunOut`/`floodFrame` then floods, same as any other TAP frame); an
  unresolved unicast destination is dropped, matching `l3.rs`'s own `ip_to_frame` exactly (not
  flooded blindly).
- `frameIn` is the reverse direction: an IPv4 frame addressed to us (anti-spoofing checked the same
  way `l3.rs`'s `may_source` does) is unwrapped and handed to the real OS TUN device; an ARP
  who-has for our own address gets a reply **queued**, not answered directly — there is no real NIC
  here for the OS to answer ARP on by itself, so the reply is picked up by the next `Read()` call
  and goes back out through the mesh via the exact same dst-MAC routing as any OS-originated frame.
- `configureTAP`'s OS-command half (`tap_tunshim_windows.go`/`tap_tunshim_darwin.go`) assigns the
  address to the real Wintun/`utun` interface — `netsh interface ip set address` on Windows,
  `ifconfig <name> inet <ip> <bcast> netmask <mask>` (point-to-point style) on macOS, matching what
  the real Mac client's own `utun2` already shows (`inet 10.10.0.91 --> 10.10.0.255`).

**Verified so far:** `go build`/`go vet`/`go test ./...` all clean, natively on Windows and
cross-compiled for `linux/amd64` and `darwin/arm64`. `tap_tunshim_test.go` unit-tests the pure
frame logic directly (no real adapter needed): known-peer unicast framing, unresolved-destination
drop, broadcast flooding, ARP reply construction and the anti-spoof rejection of both an
ARP request and an IPv4 packet claiming an unlearned source — all against a fake `tun.Device`, 7/7
passing. **Not verified:** actually running this node for real against the production relays on
Windows or the Mac — doing that would mean standing up a second identity/IP alongside the
already-running, already-verified-stable Rust client on those same machines, a real deployment
decision left to the user rather than made here.

## A relay-reachable peer livelocked forever: found 2026-12-02, fixed 2026-12-29

Confirmed live on `n` and on `dev` (relay-reachable mesh members, no direct UDP path working for
them): the peer re-sent `INIT` every few seconds, forever, each time getting a `RESP` back and
building a fresh session — `pendingInit`/`hsRetry` gating (the fix above, 2026-11-09) does hold off
a *blind* retry, but it does not help here because every retry *does* get answered, just with a
session this node's own side then drops before using it. Temporary debug logging (`mesh.go`'s
per-tick/per-handshake traces, kept in `38bb39f`) narrowed it to the responder side: a Python/Rust
responder makes a freshly-created session (`oneqtunel.py`'s `_on_resp`/`engine.rs`'s `on_resp`)
*current* only once the initiator sends its first packet on it — until then the responder's old
session (or none) stays in use, and the responder keeps re-answering the same `INIT` with a new
`RESP` instead of ever switching. This Go node's responder side matched that already; its
*initiator* side didn't send that first confirming packet, so a responder waiting on it waited
forever and the initiator, seeing no traffic flow, eventually judged the session dead and sent
another `INIT` — forever. Separately, `crypto.go`'s `Decrypt` returned a `nil` plaintext for a
valid empty (keepalive-shaped) packet, indistinguishable from an auth failure to every caller, which
would have silently swallowed the very confirmation packet this fix adds.

Fix (`direct.go`, `mesh.go`, `crypto.go`): as soon as this node installs a session it initiated —
direct or relay — it sends one empty `DATA` packet on it right away (`meshNode.confirm`, mirroring
`engine.rs`'s `send_payload(&io, &cfg, &mut p, b"")` at the same point), instead of waiting for the
next 25s keepalive; `Decrypt` now gives `Open` a non-nil (empty) destination buffer so an empty
packet decrypts to an empty *non-nil* slice rather than `nil`. `confirm_test.go` covers both: a
responder session is confirmed by the initiator's very next frame, and a decrypted empty packet is
never mistaken for a refused one (including on replay, which must still be refused).

**Verified live** (2026-12-29/30, this exact code, built and deployed to `m`, `n` and `dock3` before
it was committed): no recurrence over the following ~30h/265 rekey cycles per peer on any of `m`,
`n`, `dock3` for every peer that was actually online the whole time, `dev` (`452904c4`, the other
confirmed-livelocked peer from 2026-12-02) included — each cycling cleanly about once per
`rekeyAfter`, not re-handshaking early. **Not verified**: a run long enough to rule out the original
report's "takes hours/days to show up" framing with certainty (30h is a strong signal, not a proof);
`windows` and node `i` were offline for some/all of the window, so neither is part of this count; the
Python-side timing gap `project-oneq-state-2026-12-02`'s debug session also found (a Python
responder renews at ~180s/`rejectAfter`, not proactively at `rekeyAfter`=120s like Go/Rust) is a
separate, still-open, still-unexplained asymmetry, not fixed by this change.

## What's not implemented (see the project's actual node — `server/oneqnode.py` / the Rust client —
for all of this)

- Falling back from direct to relay (or trying both): it's one or the other, chosen at startup by
  which flags are given, not negotiated/attempted per peer.
- IPv6: not actually a gap for this project — `meshdb.create_community` only accepts IPv4 subnets,
  so a mesh's own traffic is always IPv4.
- No hole punching beyond the opportunistic probe described above (`T_PUNCH`), no port mapping
  (`oneqportmap.py`'s PCP/NAT-PMP/UPnP — not ported at all), no roaming (the peer's address
  changing after the mesh started). Direct mode (the two-instance, non-relay mode) still needs its
  one fixed peer address to work and has no fallback to relay if that breaks.
- Real TAP on macOS or Windows: still nobody's — see the new section below for what this node does
  there instead (a software shim, not a real driver). `tap_other.go` (now scoped to freebsd/openbsd/
  etc.) fails clearly with "not implemented" rather than attempting something fragile.
- The Windows/macOS TUN shim's gateway/routed-network case (`l3.rs`'s `Route`/`gateway_for`): not
  ported — an IP outside the directly-known mesh members is simply dropped, matching `l3.rs`'s own
  behavior for an unresolved destination (no gateway/route support exists anywhere else in this Go
  node either, so this isn't a new gap). Also not ported: the shim's direct mode (`-peer`/`-listen`)
  support — direct mode never learns the peer's IP (there's no registry to learn it from, and no
  flag for it), so the shim can't resolve it and drops all its traffic; only relay mode is usable on
  Windows/macOS today.
- `mac_table` (dynamic MAC learning for a host bridged behind a mesh member, mirroring
  `oneqnode.py`'s) and any ARP-proxy logic — not ported; this node is a pure L2 switch between
  known mesh members only, same as the real one for that case, see `mesh.go`'s file header.
- Persistence beyond the on-disk identity file.

## Build

```sh
go build -o oneqnode-go .                                 # current OS (TAP creation needs root; Linux only, see the gap list)
GOOS=linux GOARCH=amd64 go build -o oneqnode-go-linux .    # cross-compiles fine for other GOOS/GOARCH, but only
                                                            # runs (creates a TAP) on linux until tap_other.go is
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
"Real TUN, real ping" above). If `-relay-url` is `https://...` (the relay started with
`-tls-cert`/`-tls-key`), add `-relay-cafile <ca.pem>` to trust that CA's certificate; omit it to
trust the system root store instead. `-relay-url` also accepts several, space- or comma-separated
(`-relay-url "https://x.1q.ro https://y.1q.ro"`) — login and every later API call fail over between
them (see "Failover between several relays" above).

## Test

```sh
go test ./...
```

`TestHandshakeInteropWithPython` needs the project's WSL trixie chroot (see `CLAUDE.md` /
`crypto_test.go`'s `runWSL`) — it skips cleanly, rather than failing, where that isn't available.
