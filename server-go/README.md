# oneqrelay-go (v0.1.0) — experimental

A Go reimplementation of `server/oneqrelay.py`, built as a sizing/speed prototype (2026-11-09),
**not** a replacement for the Python relay in any deployment. Versioned independently of the
project's main release (currently 0.0.3 for the Rust client and Python server) — bump `Version` in
`version.go` whenever this directory's behavior changes.

See also `node/` in this same directory: a companion Go reimplementation of the mesh *node*
protocol (`server/meshproto.py`), proven to interoperate with the real Python handshake/transport
code and tested with a real TUN interface and a real `ping` between two instances — its own
`node/README.md` has the details. The two are independent prototypes; the relay here doesn't yet
serve the node, and the node doesn't yet register with this relay.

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
| `admin.go` | `oneqadmin.py`'s token scheme + a minimal overview/delete page | token parsed by the real `oneqadmin.py`; page tested in a real browser |
| `store.go` | `meshdb.Store` (SQLite + WAL): communities, users, nodes, and the federation secret | live restart test: user, node and federation secret all survive a process restart; federation secret confirmed absent (encrypted) from the raw `.db` file on disk |

`store.go` fixed a real bug along the way: before persistence, the federation secret was random
per process, so **every restart silently broke every federation link and invalidated every live
token** — nothing surfaced that as an error, things just stopped authenticating. It's now generated
once and persisted (AES-256-GCM, a local master key file) — see `store.go`'s header and
`TestFederationSecretPersistsAcrossRestart` / `TestFederationSecretEncryptedAtRest`.

## What's not implemented

- Community/user CRUD from the admin page (create/edit/delete communities and accounts, max_nodes
  quotas enforcement) — only node delete; `EnsureCommunity`/`AddUser` exist in `store.go` but aren't
  wired to admin HTTP routes yet.
- Federation peer management from the admin page; update-checking UI.
- Routes, exit-node marking, relay delegation (`relay-grant`/`relay-revoke`).
- NAT reachability probing (`StunServer.probe`) — only the server side that answers node requests.
- Federation here floods every link instead of routing to the one relay a node is actually attached
  to (the Python relay reads that from the shared SQLite registry all relays write to; this
  prototype's SQLite database is per-instance, not shared/replicated between federated relays like
  Python's) — correct and loop-safe, just more traffic between relays than the original. See
  `fed.go`'s header for the detail.
- Proof-of-possession (`oneqpop.py`) — nothing checks that a node registering actually holds the
  private key behind the public key it claims.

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
- `-admin-password` / `-admin-totp-secret`: enables `/admin/` (TOTP optional).
- `-stun-port N`: STUN on UDP N (main), N+1 (alt), N+2 (change); 0 disables it.
- `-origin NAME <peer-url> [<peer-url> ...]`: enables federation, dialing out to each peer's
  `/fed/v1/relay` and also accepting inbound links there.
- `-secret-hex <64 hex chars>`: override the persisted federation secret with an explicit shared
  value (useful to force two independently-initialized instances onto the same secret); omit it to
  use the one in the database, generated once and stable across restarts.

## Test

```sh
go test ./...
```
