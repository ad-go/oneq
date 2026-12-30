# oneqnode-go (v0.1.0) — experimental

A Go implementation of the `tunmesh-pq/v2` node protocol, with a real network interface — a TAP
device, matching the real mesh's L2 design (see "Architecture: TAP, not TUN" below). Built as a
sizing/speed prototype alongside `server-go/` (the relay prototype). Versioned independently (bump
`Version` in `version.go` whenever this directory's behavior changes).

## Why this is notable

Unlike the Rust client (`client/core`), which stores the ML-KEM-768 private key in its fully
expanded form (2432 bytes total with the X25519 key) and so **cannot** load a key the project's
historical Python node generated, Go's `crypto/mlkem` standard-library package uses the same
compact 64-byte seed format Python's `cryptography` library used. `IdentityFromBytes`/`ToBytes` in
`crypto.go` round-trip a Python-generated identity exactly — see `crypto_test.go`'s
`TestHandshakeInteropWithPython`, which:

1. Loads two identities the historical Python implementation's `Identity.generate()` produced
   (checked into the test as fixed vectors) and confirms their public keys match.
2. Builds an INIT in Go and has the historical Python implementation's `init_consume`/
   `resp_create` (run via WSL — the test skips, not fails, where that isn't set up) consume it and
   answer.
3. Confirms the derived session keys match exactly in both directions (Go's send key = Python's
   recv key and vice versa).
4. Encrypts a DATA packet in Go and has that implementation's `MSession.decrypt` decrypt it
   correctly.

So a Go node, the historical Python node and the Rust client all speak the identical wire
protocol — just not all three can *load* each other's exported private keys: migrating a host
from the Python node to the Rust client needs a fresh identity, not a key import.

## Testing note: a same-host ping does not prove the tunnel works

Pinging a destination address that is also configured on another local interface of the same
machine can be answered by the kernel's own local routing table — checked before any custom route,
and before the destination interface's backing process (or correctness) matters at all. Two mesh
peers run as two TAP/TUN interfaces on the same host can therefore report "0% loss" even though the
tunnel between them carries nothing at all; killing one peer's process while leaving its interface
and address in place still gets ping replies.

The reliable way to verify a real data path is to run each peer inside its own Linux network
namespace (`ip netns`), connected only by a veth pair to the host: from inside one namespace, the
other peer's address is not locally known by any route, so a reply can only come from the tunnel
actually carrying the packet. This is how the relay-mode, direct-UDP-mode and
opportunistic-direct-path claims below are verified — each with both peers in separate namespaces
and, where direct connectivity between namespaces is needed, a narrow `iptables FORWARD` rule
scoped to exactly the two test interfaces involved.

What this does *not* call into question: the handshake math (`crypto_test.go`, cross-checked
against the historical Python implementation), the proof-of-possession round trip, the fragment
wire format (`fragment_test.go`, likewise cross-checked), NAT classification against a real STUN
server, and the session-renewal/
re-discovery *mechanisms* — none of those go through a TAP/TUN device at all, so they're verified
by direct function-level checks or log timestamps, independent of ping.

## Architecture: TAP, not TUN — the mesh is L2

`ARCHITECTURE.md` says it plainly: "Rețeaua este o rețea Ethernet virtuală (L2, TAP)" — the mesh is
a virtual Ethernet network, and the project's historical node description put it as "comută cadre
Ethernet între TAP și sesiuni" (switches Ethernet *frames* between its TAP device and sessions). A
node that instead
created a TUN device and encrypted raw IP packets as its DATA payload would be a structural
mismatch with every real node, not a wire-format bug: a real peer decrypting this node's raw IP
packet as if it were an Ethernet frame (or vice versa) gets nonsense and silently drops it, and the
handshake (crypto only, transport-agnostic) completing fine gives no indication anything is wrong —
it would only show up once DATA is exchanged with a real peer and never produces a reply, in both
initiator and responder roles. This node avoids that mismatch structurally rather than patching a
TUN device after the fact: TAP device creation, frame construction/parsing and MAC allocation span
`main.go`/`mesh.go`/`direct.go`.

`tap_linux.go` opens `/dev/net/tun` with `IFF_TAP|IFF_NO_PI` (exactly matching the project's
historical `Tap`/`configure_tap` ioctl and `ip` command sequence — `IFF_NO_PI` means no virtio
header at all, so no offset juggling is needed on reads or writes); `tap_other.go` fails clearly on
macOS/Windows instead of silently running an incompatible L3 path (see "Windows/macOS" below for
what those two platforms do instead). `mesh.go` is a real L2 switch, not an L3 router: `pumpTunOut`
reads a full Ethernet frame and routes by **destination MAC** (`byMAC`, populated from the relay's
node list, which already reports each member's allocated MAC); a known unicast MAC goes to exactly
that peer (`sendFrameTo`), anything else — broadcast, multicast, or a unicast MAC nobody here has
learned — floods to every peer (`floodFrame`), same as a real switch. `acceptFrame` carries over the
project's historical anti-spoofing checks: a peer may only send frames claiming its own
MAC (and, for an IPv4/ARP frame, its own IPv4 source address), never another known member's or this
node's own. Deliberately not ported: `mac_table` (dynamic MAC learning for a host bridged behind a
peer) and any ARP-proxy logic — there isn't one in the real node either; ARP just works, because the
real kernel on each end answers it natively once its request/reply frame is switched across like
any other frame.

Verified genuinely isolated (see "Testing note" above): both nodes' TAP interfaces come up with
distinct, correctly `ip link`-assigned MACs, and a real `ping` in both directions succeeds, 0%
loss — frames (not just the handshake) survive this node's full TAP/L2 path end to end. The same
code is deployed against real infrastructure (dock3's node, cut over from the Rust client):
registering against a real relay, a real `ping` reaches other real community members at 0% loss,
with the NAT/exit-node gateway needing a slightly longer ARP settle time than the rest. A peer that
never answers any handshake attempt at all is consistent with simply being offline, not a
reachability bug.

## What's implemented

- The full `tunmesh-pq/v2` handshake: INIT/RESP (`InitCreate`/`InitConsume`/`RespCreate`/
  `RespConsume`), hybrid X25519 + ML-KEM-768, matching the `tunmesh-pq/v2` wire format byte for byte.
- Transport encryption: `MSession` (ChaCha20-Poly1305, DATA/RLY framing, 1024-bit replay window —
  `oneqtunel.ReplayWindow`'s exact semantics, not a smaller stand-in).
- **Direct UDP P2P** (`transport.go`'s `udpTransport`, `main.go`'s `runDirectMode`): exactly two
  instances, peer address and public key given on the command line or a file.
- **Via a `server-go` relay** (`main.go`'s `runRelayMode`, `relayclient.go`, `mesh.go`): login
  (`POST /v1/login`), register this node's key for an address (`PUT /v1/c/{comm}/nodes/{nid}`),
  discover every other community member (or just one, with `-peer-node-id`) via
  `GET /v1/c/{comm}/nodes`, then mesh with each of them over one multiplexed `/v1/relay` WebSocket
  (bearer-token authenticated, matching the relay's `claims()` check): one handshake and one
  `MSession` per peer. Frames are routed by destination MAC, not IPv4 destination — see
  "Architecture: TAP, not TUN" above. Each pair decides who initiates by comparing the two sides'
  raw public keys, not a hash of them such as `NodeID()`: a hash's byte order has no relation to
  its input's, so comparing hashes instead can make both sides conclude they're the responder and
  neither ever sends the first INIT (see `mesh_test.go`'s `TestInitiatorDecisionUsesRawPub`). Both
  sides compute this independently, so no coordination or flag is needed, unlike the two-node
  direct-UDP mode's `-initiate`.
- **Session maintenance** (`mesh.go`'s `tick`/`direct.go`'s `tick`, both modes), mirroring the
  project's historical session-renewal logic: a session is renewed (fresh INIT) once it's
  `REKEY_AFTER` (120s) old, retried every `HS_RETRY` (5s) until it lands, well before the hard
  `REJECT_AFTER` cutoff (180s) where it would otherwise just stop working. An established session
  with no other traffic for `KEEPALIVE` (25s) gets an empty DATA packet. Retries respect whether the
  previous INIT was ever answered (`pendingInit`, bounded by `initPendingTimeout` as a fallback for
  a reply that's genuinely lost rather than just slow): a blind "retry every `HS_RETRY` regardless"
  would livelock under any round trip slower than that spacing (e.g. a relay busy with several
  peers' renewals at once), discarding the one in-flight reply that would have succeeded, forever.
  The historical node implementation avoided the same failure mode with its own `init_pending`
  tracking; `T_PUNCH`-style nudging of the other side is not ported here.
- **Re-discovery** (`main.go`'s `discoverNewPeers`, relay mode only): re-polls
  `GET /v1/c/{comm}/nodes` every 30s and meshes with anyone new, so a community member that joins
  after this node started still gets found. Starting with zero peers (nobody else registered yet)
  does not exit; it proceeds and keeps looking.
- **Handshake fragmentation** (`fragment.go`'s `Fragment`/`Reassembler`): INIT (2349B) and RESP
  (2233B) are both bigger than `maxDgram` (1200B) for direct UDP mode, and bigger than the relay's
  own `RELAY_MAX_MSG` (2048B) for relay mode — the historical node implementation always split
  them into `FRAG`-wrapped chunks on the wire in both cases, and a real relay closes the WebSocket
  outright (code 1009, "message too big") on anything over `RELAY_MAX_MSG` sent whole. This node
  fragments on both transports accordingly (`mesh.go`'s `sendHandshakeMsg` for relay mode, even
  though a WebSocket frame has no MTU of its own to split around); sending either message whole
  would work between two Go instances (neither transport enforces a cap on its own) but could not
  interoperate with the historical Python node or a real relay — a wire-interop gap, not just a
  robustness nice-to-have. Proven both ways against that implementation: Go fragments, its
  `Reassembler` reassembles it correctly; its own `fragment()` splits a message, Go's `Reassembler`
  reassembles that correctly too (see `fragment_test.go`'s `TestFragmentInteropWithPython`). DATA
  packets are never fragmented, in the historical implementation or here.
- **NAT classification** (`nat.go`, a STUN *client* mirroring the project's historical NAT-prober
  logic: `classify`/`NatProber`/`predict_delta`/`double_nat`/`can_punch`): three Binding-request
  transactions against a relay's STUN service (to its main port, its alt port, and the main port
  with CHANGE-REQUEST) tell apart `open`/`cone`/`port-restricted`/`symmetric`/`blocked`, exactly
  like the real node. Exposed as a standalone tool, `-natcheck host:port`, mirroring the project's
  existing `natcheck` (Rust) and `nat_check` (CLI) — run it against any relay's `-stun-port`.
  Verified against a real `server-go` relay's real STUN server: classified `open` on localhost
  (correctly — no NAT between a process and itself), mapped port matching the local port. The
  decision logic itself (`PredictDelta`/`DoubleNAT`/`CanPunch`) is unit-tested against worked
  examples from that historical logic, traced through by hand.
- **Opportunistic direct data path for relay-mode peers** (`mesh.go`'s `sendData`/`directRecvLoop`,
  `main.go`'s `classifyOwnNAT`/`UpdateEndpoints`): each node reports a reachable public endpoint
  (if its NAT classification found one — `PublicEndpoint()`, the same rule as before) back to
  the relay, and reads peers' reported endpoints from `GET /v1/c/{comm}/nodes`. The handshake still
  always goes over the relay; once it's done, DATA is sent to a peer's candidate address as a probe
  alongside the relay copy, switching to sending only that way once a real decrypted packet actually
  comes back over it (falling back to relay + re-probing if that goes quiet for `DIRECT_STALE`,
  75s). Verified using the namespace-isolated setup described in "Testing note" above: the candidate
  exchange (`direct-path candidate`/`learned direct-path candidate`), and — the part that actually
  matters — `direct path confirmed` on both sides, a real decrypted DATA packet genuinely delivered
  over the direct UDP path instead of the relay, both directions.
- **Post-quantum-only TLS to the relay** (`tls.go`, used by `relayclient.go` and the WebSocket dial
  in `main.go` whenever `-relay-url` is `https://`): TLS 1.3, X25519MLKEM768 only, matching
  `pq_openssl.cnf` exactly. `-relay-cafile` pins trust to a given CA (the project's own
  private CA for a real deployment, or a throwaway test one) instead of the system roots. Verified
  cross-language: the historical Python TLS client context completes a handshake against this
  node's own relay counterpart's HTTPS listener (see `server-go/README.md`'s `tls.go` row), and this
  node's full login/register/WebSocket-connect flow completes the same way, cert-verified, against
  it.
- **Failover between several relays** (`relayclient.go`, mirroring the historical node's `Control`
  class): `-relay-url` takes a space- or comma-separated list (`node.conf`'s `relays = r1 r2`
  convention) — login tries each in order; once connected, every subsequent API call retries on a
  network error or a 429/5xx by rotating to the next one (bounded to `len(urls)*2+2` attempts, same
  as before), and a bare 401 re-logs-in against the *same* relay first before rotating, matching
  `Control`'s exact `_call` retry shape. Verified with the first relay in the list simply not
  listening: the node logs the connection failure, rotates ("switching to relay..."), and completes
  login/registration/mesh-connect against the second one. A WebSocket drop *after* that point isn't
  hot-swapped in place — the process is meant to run under a supervisor with `Restart=on-failure`
  (as the project's real services already are), which retries the whole sequence, including
  failover, from scratch.
- **Proof of possession, client side** (`pop.go`'s `answerChallenge`, matching the historical
  implementation's `Prover.answer`): registering against a relay with `-require-pop` (every real
  deployment) requires answering a challenge the relay issues — `main.go` fetches one
  (`POST .../nodes/{nid}/challenge`) and answers it (decapsulate the ML-KEM-768 ciphertext with
  this identity's own key, X25519 with the challenge's ephemeral key, derive the AEAD key, decrypt
  to recover `r`, HMAC a proof) before both the initial registration and every later
  `UpdateEndpoints` call — a relay PoP-locks a record on its first verified proof, after which every
  update needs a fresh one too. Verified against a real relay with `-require-pop` enabled, migrated
  from a real community's registry: registration and NAT-classification endpoint updates both
  succeed where they would otherwise 403.
- **Presence refresh** (`main.go`'s `keepPresence`): a historical Python relay only considered a
  node "online" (`meshdb.set_presence`, 90s TTL) for as long as it kept re-registering —
  `register_every` there was 20s. Calling `RegisterNode` once, at startup, would leave a node shown
  as offline by such a relay past 90s even while its WebSocket connection stays perfectly healthy;
  `keepPresence` re-registers (with a fresh PoP proof) every 20s instead to match. This only matters
  against that kind of relay — `server-go`'s own relay computes "online" from live WebSocket
  presence, not a TTL, so a Go-to-Go test cannot catch its absence.

## Windows/macOS: a software TUN-to-L2 shim, not a real TAP driver

Neither OS lets this project create a real L2/TAP adapter without a separately-installed,
pre-signed third-party component: Windows needs OpenVPN's `tap-windows6` driver, macOS needs a
kernel extension (deprecated, SIP-gated) — neither is something a Go program can bundle or build
for itself. The project's own Rust client already solves the exact same problem in production:
`client/core/src/l3.rs` opens an ordinary IP-only TUN device (Wintun on Windows, `utun` on
macOS — both L3-only) and wraps/unwraps Ethernet headers in software around it, including
answering ARP "who-has" requests for its own address locally, so a real TAP-based peer's kernel can
find it exactly as it would find any other host on the segment. Verified against real Windows and
Mac hosts running the unmodified, already-shipping Rust client, pinging through several cut-over
Go relays/nodes at 0% loss.

So the approach here is not a driver at all — it's porting `l3.rs`'s approach into this node, which
needs no change to `mesh.go`/`direct.go` at all: both already consume `tapDevice.Read`/`Write` as
full Ethernet frames, so the translation lives entirely inside the device itself. `tap_tunshim.go`
(`windows || darwin`) wraps `golang.zx2c4.com/wireguard/tun`'s cross-platform `tun.Device` (already
a dependency, used internally by `tap_linux.go`'s neighbor on every other OS) and:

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
  the real Mac client's own `utun2` interface shows (`inet 10.10.0.91 --> 10.10.0.255`).

**Verified so far:** `go build`/`go vet`/`go test ./...` all clean, natively on Windows and
cross-compiled for `linux/amd64` and `darwin/arm64`. `tap_tunshim_test.go` unit-tests the pure
frame logic directly (no real adapter needed): known-peer unicast framing, unresolved-destination
drop, broadcast flooding, ARP reply construction and the anti-spoof rejection of both an ARP
request and an IPv4 packet claiming an unlearned source — all against a fake `tun.Device`, 7/7
passing. **Not verified:** actually running this node for real against the production relays on
Windows or the Mac — doing that would mean standing up a second identity/IP alongside the
already-running, already-verified-stable Rust client on those same machines, a real deployment
decision left to the operator rather than made here.

## Session establishment: confirming a session before relying on keepalives

A session that only ever gets used on `tick`'s normal schedule can livelock against a real
Python/Rust peer: a Python/Rust responder only makes a freshly-created session
(the historical Python implementation's `_on_resp`/`engine.rs`'s `on_resp`) *current* once the initiator sends its first
packet on it — until then the responder's old session (or none) stays in use, and the responder
keeps re-answering the same `INIT` with a new `RESP` instead of ever switching to the new one. If
this node's initiator side never sends that first confirming packet, the responder waits forever,
the initiator sees no traffic flow and eventually judges the session dead, and sends another
`INIT` — forever, even though every `RESP` it gets back is a valid answer.

Fix (`direct.go`, `mesh.go`, `crypto.go`): as soon as this node installs a session it initiated —
direct or relay — it sends one empty `DATA` packet on it right away (`meshNode.confirm`, mirroring
`engine.rs`'s `send_payload(&io, &cfg, &mut p, b"")` at the same point), instead of waiting for the
next 25s keepalive. This relies on an empty plaintext decrypting to an empty *non-nil* slice, not
`nil`: `Decrypt` gives `Open` a non-nil destination buffer so a valid empty (keepalive-shaped)
packet is never indistinguishable from an auth failure to a caller checking for `nil`.
`confirm_test.go` covers both: a responder session is confirmed by the initiator's very next frame,
and a decrypted empty packet is never mistaken for a refused one (including on replay, which must
still be refused).

Verified against real infrastructure with no recurrence over a long soak test (tens of hours,
hundreds of rekey cycles per peer) on every peer that stayed online the whole time. A separate
timing asymmetry existed on the historical Python side (a Python responder renewed at
`rejectAfter` ≈180s, not proactively at `rekeyAfter`=120s like Go/Rust), never fixed there.

## What's not implemented (see the Rust client for most of this)

- Falling back from direct to relay (or trying both): it's one or the other, chosen at startup by
  which flags are given, not negotiated/attempted per peer.
- IPv6: not actually a gap for this project — the registry's community creation only accepts IPv4
  subnets, so a mesh's own traffic is always IPv4.
- No hole punching beyond the opportunistic probe described above (`T_PUNCH`), no port mapping
  (PCP/NAT-PMP/UPnP — not ported at all), no roaming (the peer's address
  changing after the mesh started). Direct mode (the two-instance, non-relay mode) still needs its
  one fixed peer address to work and has no fallback to relay if that breaks.
- Real TAP on macOS or Windows: still nobody's — see "Windows/macOS" above for what this node does
  there instead (a software shim, not a real driver). `tap_other.go` (now scoped to freebsd/openbsd/
  etc.) fails clearly with "not implemented" rather than attempting something fragile.
- The Windows/macOS TUN shim's gateway/routed-network case (`l3.rs`'s `Route`/`gateway_for`): not
  ported — an IP outside the directly-known mesh members is simply dropped, matching `l3.rs`'s own
  behavior for an unresolved destination (no gateway/route support exists anywhere else in this Go
  node either, so this isn't a new gap). Also not ported: the shim's direct mode (`-peer`/`-listen`)
  support — direct mode never learns the peer's IP (there's no registry to learn it from, and no
  flag for it), so the shim can't resolve it and drops all its traffic; only relay mode is usable on
  Windows/macOS today.
- `mac_table` (dynamic MAC learning for a host bridged behind a mesh member) and any ARP-proxy
  logic — not ported; this node is a pure L2 switch between known mesh members only, same as the
  real one for that case, see `mesh.go`'s file header.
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
comparing public keys, not a flag. Add `-peer-node-id <hex>` to connect to only that one member
instead of the whole community. Every 30s it re-checks the community for anyone new
(`discoverNewPeers`) — no restart needed when a member joins later — and keeps each session renewed
indefinitely (see "What's implemented" above). If `-relay-url` is `https://...` (the relay started
with `-tls-cert`/`-tls-key`), add `-relay-cafile <ca.pem>` to trust that CA's certificate; omit it
to trust the system root store instead. `-relay-url` also accepts several, space- or comma-separated
(`-relay-url "https://x.1q.ro https://y.1q.ro"`) — login and every later API call fail over between
them (see "Failover between several relays" above).

## Test

```sh
go test ./...
```

`TestHandshakeInteropWithPython` needs the project's WSL trixie chroot (see `CLAUDE.md` /
`crypto_test.go`'s `runWSL`) — it skips cleanly, rather than failing, where that isn't available.
