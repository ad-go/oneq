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

A Go port of the relay turned out to be ~2 MB compressed / ~7 MB as a static binary with no runtime
dependency, versus 32 MB for the Python package (which also needs a system Python3 install) and
66 MB for the same Python code compiled with Nuitka (which also brought no speed advantage — see the
session notes for the actual numbers). `crypto/mlkem` has been in the Go standard library since
Go 1.24, so the node side's hybrid key exchange needs no third-party crypto dependency either.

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

## What's not implemented

- Community/user CRUD from the admin page (create/edit/delete communities and accounts, max_nodes
  quotas) — only node delete.
- Federation peer management from the admin page; update-checking UI.
- Routes, exit-node marking, relay delegation (`relay-grant`/`relay-revoke`).
- NAT reachability probing (`StunServer.probe`) — only the server side that answers node requests.
- Federation here floods every link instead of routing to the one relay a node is actually attached
  to (the Python relay reads that from the shared SQLite registry all relays write to; this
  prototype has no such shared store between instances) — correct and loop-safe, just more traffic
  between relays than the original. See `fed.go`'s header for the detail.
- Persistence: everything (users, node registrations) is in-memory, reset on restart.

## Build

```sh
go build -o oneqrelay-go .                                  # current OS
GOOS=linux   GOARCH=amd64 go build -o oneqrelay-go-linux .   # or darwin/amd64, darwin/arm64 — Go
                                                              # cross-compiles natively, no extra toolchain
./oneqrelay-go -version
```

## Run

```sh
./oneqrelay-go -addr :8088 -seed-user oneq/admin/test123/admin \
  -admin-password demo123 -admin-totp-secret JBSWY3DPEHPK3PXP \
  -stun-port 3478 -origin x http://127.0.0.1:8089
```

- `-seed-user comm/user/password/role`: creates a test account at startup (in-memory only).
- `-admin-password` / `-admin-totp-secret`: enables `/admin/` (TOTP optional).
- `-stun-port N`: STUN on UDP N (main), N+1 (alt), N+2 (change); 0 disables it.
- `-origin NAME <peer-url> [<peer-url> ...]`: enables federation, dialing out to each peer's
  `/fed/v1/relay` and also accepting inbound links there.
- `-secret-hex <64 hex chars>`: share the same HMAC secret across federated instances (random,
  unfederated, if omitted — two instances with different secrets cannot validate each other's
  tokens or federation signatures).

## Test

```sh
go test ./...
```
