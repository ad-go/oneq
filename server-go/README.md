# oneqrelay-go (v0.1.0) — experimental

A Go reimplementation of `server/oneqrelay.py`, built as a sizing/speed prototype (2026-11-09),
**not** a replacement for the Python relay in any deployment. Versioned independently of the
project's main release (currently 0.0.3 for the Rust client and Python server) — bump `Version` in
`version.go` whenever this directory's behavior changes.

See also `node/` in this same directory: a companion Go reimplementation of the mesh *node*
protocol (`server/meshproto.py`), proven to interoperate with the real Python handshake/transport
code and tested with a real TUN interface and a real `ping` between two instances — its own
`node/README.md` has the details. Since 2026-11-09 the two are no longer independent: the node can
register with and mesh through this relay (`node/relayclient.go`/`node/mesh.go`), proven live with
a real multi-node mesh (see `node/README.md`'s "Real TUN, real ping" section).

## Why

A Go port of the relay turned out to be ~7 MB as a static binary with no runtime dependency (now
~17 MB with `store.go`'s SQLite persistence — `modernc.org/sqlite` is a sizeable pure-Go port of the
SQLite engine, but it keeps the single-binary/no-cgo/native-cross-compile property, which a cgo
driver like SQLCipher would not), versus 32 MB for the Python package (which also needs a system
Python3 install) and 66 MB for the same Python code compiled with Nuitka (which also brought no
speed advantage — see the session notes for the actual numbers). `crypto/mlkem` has been in the Go
standard library since Go 1.24, so the node side's hybrid key exchange needs no third-party crypto
dependency either.

## What's implemented, verified wire-compatible with the real Python code

Every piece below was checked against the actual project source (`server/*.py`), not just the
protocol description — either with a live client/server round trip, or by feeding Go-built output
to the real Python function and vice versa. See each file's header comment and its `_test.go`/
`_vectors_test.go` for the exact check.

| Go file | Mirrors | Verified |
|---|---|---|
| `main.go` | `h_relay`/`route` — the datagram relay loop | live two-node round trip |
| `nodes.go` | `meshdb.join_node` — node registry, IP/MAC allocation | byte-identical output for the same key |
| `auth.go` | `meshdb.make_token`/`parse_token`/`hash_password` | token and password hash parsed by the real `meshdb.py` |
| `fed.go` | `fed_link`/`_fed_relay_client`/`verify_fed` | live two-relay-process round trip |
| `totp.go` | `oneqtotp.py` (RFC 6238) | code and `otpauth://` URI byte-identical |
| `ratelimit.go` | `rendezvous_server.Bucket`, `oneqrelay.LoginGuard` | live lock-out after 5 failed logins |
| `stun.go` | `oneqnat.StunServer` (RFC 5389 + 5780 change-port) | live UDP client round trip, both directions vs `oneqnat.py` |
| `admin.go` | `oneqadmin.py`'s token scheme, overview/delete page, and community/user CRUD | token parsed by the real `oneqadmin.py`; CRUD verified live (create/edit/get/delete a community, add/disable/delete a user, login correctly rejected once disabled) |
| `store.go` | `meshdb.Store` (SQLite + WAL): communities, users, nodes, routes, relay grants, and the federation secret | live restart test: user, node and federation secret all survive a process restart; federation secret confirmed absent (encrypted) from the raw `.db` file on disk |
| `routes.go` | `meshdb.set_route`/`del_route`/`routes`, `grant_relay`/`revoke_relay`, `set_exit_node` — the public `/v1/c/{comm}/routes`\|`relays`\|`exit-node` API | live: route add/list/appears in the node list/delete; a node marked `offer`+open NAT granted a relay role, listed, revoked; a node marked and unmarked as an exit node |
| `pop.go` | `oneqpop.py` (proof of possession) — challenge issuance and proof verification | **cross-language round trip, both directions**: a Go-issued challenge answered by the real `oneqpop.answer()`, accepted by Go's `VerifyPoP`; a proof Go helped produce accepted by the real `oneqpop.verify()` — see `pop_test.go`'s `TestPoPInteropWithPython` |
| `fed.go`'s `fedPeerManager` | `oneqadmin.py`'s `h_peer_add`/`h_peer_del` — runtime federation peer management | live: admin API adds a peer, a federation link comes up on both relays; admin API removes it, the link drops and does not reconnect |
| `tls.go` | `pqtls.py`'s `client_context`/`server_context` + `pq_openssl.cnf` (TLS 1.3 only, X25519MLKEM768 only, no fallback) | **cross-language**: the real `pqtls.client_context()` (PQ-only OpenSSL config, no other group to fall back to) completes a handshake against this relay's `-tls-cert`/`-tls-key` HTTPS listener; the Go node's full login/register/WebSocket-connect flow (`node/tls.go`'s matching client config) completes the same way against it, cert-verified against a CA via `-relay-cafile` |
| `secrets.go` | `oneqrelay.py`'s `load_secret`/`load_admin_password`, `oneqtotp.TotpStore`'s JSON format | live: a real base64 secret file accepted; wrong mode (644) and a too-short secret both rejected with the same messages `oneqrelay.py` gives |
| `nodes.go`'s `handleAnnounce`/`POST /v1/c/{comm}/announce[/{nid}/challenge]`, `node/announce.go` | not present in `oneqrelay.py`/`oneqnode.py` — new in this Go prototype (2026-12-30) | live, real process to real process (`node/announce_integration_test.go`: builds and runs the real relay binary, a real `node` process announces against it over HTTP, full PoP round trip included) and against the real localhost admin page in a browser (Pending section, approve/reject, exit/route hints) |
| `control.go`/`node/control.go`, `GET /v1/c/{comm}/n/{nid}/control`, admin `POST .../nodes/{nid}/push-config` | not present in `oneqrelay.py`/`oneqnode.py` — new in this Go prototype (2026-12-30) | live, real process to real process (`node/control_integration_test.go`: real relay binary, a real node dials the control WebSocket with a real PoP proof — a garbage proof rejected with 400, a real one accepted — then the real admin HTTP endpoint pushes `{device_name, exit_node}` and the node's socket is read back to confirm it arrived) plus a manual pass in a browser (the node edit view's new "Push config now" form: not-connected and bad-relay-urls cases) |

`store.go` fixed a real bug along the way: before persistence, the federation secret was random
per process, so **every restart silently broke every federation link and invalidated every live
token** — nothing surfaced that as an error, things just stopped authenticating. It's now generated
once and persisted (AES-256-GCM, a local master key file) — see `store.go`'s header and
`TestFederationSecretPersistsAcrossRestart` / `TestFederationSecretEncryptedAtRest`.

Node registration (`nodes.go`'s `joinNode`) now also enforces ownership (an existing node id can
only be updated by the account that registered it, or a community admin), the public-key-mismatch
check, the PoP lock once a node has proven possession once, community capacity, and the owning
account's node quota — all matching `meshdb.join_node`, verified live by the 3-node mesh test
continuing to register correctly under these new checks (see `node/README.md`).

## What's not implemented

- The admin page's own HTML has no forms yet for community CRUD or relay-delegation APIs above —
  they're reachable (and were verified) over HTTP, just not clickable in `adminHTML` (`admin.go`).
  Node edit (name/owner/IP/MAC, `AdminUpdateNode`), exit-node toggling, routed-network management
  (CIDR via a node) and user accounts (add/edit role-maxnodes-password-disabled/delete, 2026-12-30,
  `renderUsers`) *are* in the page now: each node row has "edit"/"download"/"delete", edit opens a
  dedicated view (not `prompt()`), and owner fields on node edit and pending-approve are dropdowns
  of the community's real accounts rather than free text. Fixed alongside the dropdowns:
  `handleAdminEditNode` never checked the new owner actually exists or had quota left (only format-
  validated it), and `handleAdminUserDel` let an account be deleted while it still owned nodes,
  leaving them with a dangling owner string — both now rejected (400/403 and 409 respectively).
- Pre-login enrollment (2026-12-30, see the table above): a node that has never logged in proves
  possession of its own key (`pop.go`'s `MakeChallenge`/`VerifyPoP`) and announces a device name/
  serial plus self-reported exit/routing capability (`handleAnnounce`), landing as a Pending row
  (`NodeRecord.Pending`, `owner == ""`) the admin page lists under "Pending enrollment" with
  approve (`handleAdminApprovePending`: picks an owner account, allocates IP/MAC the same way a
  normal first join does) and reject (the existing node delete — nothing pending-specific to
  undo). The edit view shows the self-reported hints (exit-capable, suggested routable networks as
  one-click "add" buttons) next to the operator's own exit-node/routes controls — informational
  only, the operator still decides; this never auto-enables anything. `server-go/node` announces by
  default before every login (`announce.go`, best-effort — a relay without this endpoint, or the
  real `oneqrelay.py`, just 404s and is ignored); `-device-name`/`-serial`/`-exit-capable`/
  `-routable-net` (repeatable) let the operator tell it what to report, since the node does not
  probe its own routing table or reachability. Not ported to the Python node/relay or the Rust
  client.
- Live remote configuration (2026-12-30, see the table above): the admin page can push a
  device-name/serial override, a nudge to re-apply exit-node/routes NAT, or a new relay list to one
  currently-connected node. Fire-and-forget only — a node that isn't connected right now just
  doesn't get it, there's no queue or retry. **Not supported at all**: changing a node's community
  (its account is scoped to one community; moving it needs a new account provisioned first, not
  just a new URL). **Not deployed anywhere real** — built and tested against a local throwaway
  relay only, never pushed to x/y/z/m/n/o/dock3/dev. The real Linux NAT enactment
  (`node/nat_linux.go`) is further gated behind a new `-manage-nat` flag, default off, specifically
  so that upgrading a node's binary alone never changes a running host's behavior — see that file's
  header and the version.go changelog entry for why, given m and dev already run their own manual
  `oneq-gateway` NAT script in production.
- Update-checking UI (and the update-check feature itself — GitHub release polling, SHA-256
  download verification — isn't ported to Go at all; see `CLAUDE.md` for where that lives in Python/
  Rust/Flutter).
- NAT reachability probing (`StunServer.probe`) — only the server side that answers node requests;
  nothing calls out to test whether a node is actually reachable from outside.
- Federation here floods every link instead of routing to the one relay a node is actually attached
  to (the Python relay reads that from the shared SQLite registry all relays write to; this
  prototype's SQLite database is per-instance, not shared/replicated between federated relays like
  Python's) — correct and loop-safe here, but **confirmed live (2026-11-09, cutting x/y over to
  this relay for real) to be worse than "just more traffic" when the other end is a real
  `oneqrelay.py`**: its own `route()` has no flood fallback at all — on an unknown destination it
  forwards *only* to the one relay `_relay_at()` says the node is on, learned via `/fed/v1/sync`
  (not implemented here, see below), so a real Python relay can **never** learn a node is attached
  to this one and silently drops every frame meant for it. The symptom disappears once *both* ends
  are this relay (it floods instead of needing that knowledge) — see `node/README.md`'s "x and y's
  relays cut over too" section for the live repro. See `fed.go`'s header for the wire-level detail.
- Registry replication with a **Python** relay: Go relays replicate among themselves (`replicate.go`,
  `POST /fed/v1/sync`, newer `(ts, origin)` wins, deletions leave tombstones), but the wire format is not
  `oneqrelay.py`'s. Presence (who is connected where) and runtime-added peers are not replicated. Before
  the first start with replication, align the registries: rows present on only one relay are copied to all.
- Route validation's "reserved networks cannot be routed" check (`routes.go`'s `isUnroutableIPv4`)
  approximates Python's `ipaddress`-based one (loopback/multicast/link-local/unspecified/Class E);
  it isn't byte-for-byte the same special-purpose-range list.
- Presence/NAT info is simplified to a bare `nat_type` string column on the node row, set by
  whatever the last `PUT .../nodes/{nid}` body said; the real registry keeps it in a separate,
  TTL-expiring presence record alongside endpoints (used for rendezvous) this prototype doesn't
  track at all (the Go node doesn't do NAT traversal yet either — see `node/README.md`).

## Build

```sh
go build -o oneqrelay-go .                                  # current OS
GOOS=linux   GOARCH=amd64 go build -o oneqrelay-go-linux .   # or darwin/amd64, darwin/arm64 — Go
                                                              # cross-compiles natively, no extra toolchain
./oneqrelay-go -version
```

## Run

```sh
./oneqrelay-go -addr :8088 -db oneqrelay.db -master-key-file master.key \
  -community oneq/10.10.0.0/24 -seed-user oneq/admin/test123/admin \
  -admin-password demo123 -admin-totp-secret JBSWY3DPEHPK3PXP \
  -stun-port 3478 -origin x http://127.0.0.1:8089
```

- `-db` / `-master-key-file`: the SQLite database and the AES key that encrypts sensitive values in
  it (both created on first run if missing; keep `master.key` at 0600, same as a node identity file).
- `-community comm/subnet`: ensures that community exists at startup (default `oneq/10.10.0.0/24`).
- `-seed-user comm/user/password/role`: creates a test account at startup if it doesn't already
  exist in the database.
- `-admin-password` / `-admin-totp-secret`: enables `/admin/` (TOTP optional). **Only for a quick
  local test** — these put the real secret on the command line, visible in the process list;
  `-admin-password-file`/`-admin-totp-file` (below) are the production-safe equivalents and take
  precedence when given.
- `-stun-port N`: STUN on UDP N (main), N+1 (alt), N+2 (change); 0 disables it.
- `-origin NAME <peer-url> [<peer-url> ...]`: enables federation, dialing out to each peer's
  `/fed/v1/relay` and also accepting inbound links there.
- `-secret-hex <64 hex chars>`: override the persisted federation secret with an explicit shared
  value (useful to force two independently-initialized instances onto the same secret); omit it to
  use the one in the database, generated once and stable across restarts. **Only for a quick local
  test** (same process-list exposure as `-admin-password`); `-secret-file` is the production-safe
  equivalent and takes precedence.
- `-secret-file` / `-admin-password-file` / `-admin-totp-file` (`secrets.go`): read the federation
  secret, admin password, or admin TOTP secret from a file instead of the command line — the exact
  same file formats `oneqrelay.py` itself reads (`-secret-file`: base64, mode 600, ≥24 bytes
  decoded; `-admin-password-file`: one line, mode 600, ≥12 chars; `-admin-totp-file`: `oneqtotp.py`'s
  `TotpStore` JSON, `{"secret": "..."}` — only the secret field is used, recovery codes and
  persisted replay protection aren't ported, see `totp.go`). An existing deployment's secret files
  work unchanged. Verified live: a real base64 secret file is accepted; wrong file mode (644) and
  a too-short secret are both rejected with the same messages `oneqrelay.py` would give.
- `-require-pop`: every node registration (`PUT /v1/c/{comm}/nodes/{nid}`) must include a valid
  proof of possession (`pop.go`; get a challenge first from `POST .../nodes/{nid}/challenge`).
  Default off, matching `oneqrelay.py`'s own default.
- `-tls-cert`/`-tls-key`: serve HTTPS instead of plain HTTP, post-quantum-only TLS 1.3 matching
  `pqtls.py`/`pq_openssl.cnf` exactly (`tls.go`) — no fallback group, so a peer that doesn't offer
  X25519MLKEM768 gets a handshake failure. Both flags are needed together; omit both for plain HTTP.
- `-log-file`: append log output to a file instead of stderr — needed on Windows once this is
  running as a service (no console to see stderr on).
- `-install-windows-service` (`service_windows.go`, Windows only, needs an elevated/Administrator
  shell): registers this same executable as an auto-start Windows service
  (`golang.org/x/sys/windows/svc/mgr`), with the same flags this call was given minus this one —
  there's no separate `service install`/`service run` subcommand pair like the Rust client's; the
  installed service just runs the ordinary startup path under `svc.Run` instead of directly
  (`runAsServiceOrForeground`, detected via `svc.IsWindowsService`). `service_other.go` stubs both
  out as errors on every other OS. Verified live: installed and started for real on a Windows PC
  with `-secret-file`/`-db` pointed at a migrated copy of a real community's registry and secret
  (same migration this project used for the real z/dock3 cutover) and `-origin windows-go` dialing
  the real `x`/`y`/`z` relays — the service came up, federation links with all three came up
  (log: `federation link with x/y/z`), and a login against the migrated registry worked (a wrong
  password correctly 401'd, proving the migrated password hash parses, not just that the process
  started).
- With `-admin-password`, the admin page can also manage communities/users
  (`POST/PUT/DELETE /admin/api/communities`\|`/c/{comm}`\|`/c/{comm}/users[/{user}]`) and, with
  `-origin`, federation peers at runtime (`POST/DELETE /admin/api/federation/peers`) — see the table
  above; none of this has a form in the HTML page yet, so it's curl/API-only for now.
- Relay delegation is still managed only through the public `/v1/c/{comm}/relays` endpoint (bearer
  token for that community, role `admin`) — not through the admin page, matching `oneqrelay.py`.
  Routes and exit-node marking now also have admin-page equivalents (`/admin/api/c/{comm}/routes/
  {net}`, `/admin/api/c/{comm}/exit-node/{nid}`): same handlers as the public endpoints (`routes.go`),
  just reached through `requireAdmin` (the operator password) with a synthetic `claims` value
  (`asAdminClaims` in `admin.go`) instead of `requireCommAdmin`'s community bearer token — the
  handlers only ever read `claimsFrom(req).User` for the audit "by" field, so that's all they need.
- The node "download" button (2026-12-30) sets a brand-new password on the node's owning account
  (`POST /admin/api/c/{comm}/nodes/{nid}/export`; the admin page never has the real existing one —
  only its scrypt hash is stored) and returns the full client-import settings file — including that
  real password — encrypted under a second, export-only passphrase (`exportcrypto`, AES-256-GCM +
  scrypt, same cost as the account password hash). Decrypt with `decrypt-export` before importing
  into a client:
  ```sh
  go run ./decrypt-export oneq-settings-m.enc.json oneq-settings-m.json
  ```
  (passphrase read from stdin, never a flag). The plain `GET .../nodes/{nid}/settings` endpoint this
  replaced is gone — every export now goes through the encrypted path, since it is the only one that
  can carry a real, working password.

## Test

```sh
go test ./...
```
