# oneqrelay

The oneq relay: the registry (communities, users, nodes, routes), authentication, WebSocket relaying, federation with replication, STUN and the `/admin` page. A single binary with no
runtime dependencies (SQLite is included). Installation and setup: [docs/manual.md](../docs/manual.md).

## Build and test

    go build -o oneqrelay .
    go test ./...
    GOOS=windows GOARCH=amd64 go build .     # likewise for linux and darwin, amd64 or arm64

The version is in `version.go` and goes up with every change of behaviour.

## Layout

| Files | Role |
|---|---|
| `main.go` | options and HTTP routes |
| `store.go` | the SQLite database |
| `auth.go`, `ratelimit.go` | passwords (scrypt), tokens, lockout after failures |
| `nodes.go`, `reserve.go`, `routes.go` | node registration, reservations, routes, exit node |
| `pop.go` | proof of possession of the node key ([POP.md](../POP.md)) |
| `fed.go`, `replicate.go` | federation links and registry replication |
| `stun.go`, `control.go`, `health.go` | STUN, the node control channel, health |
| `admin.go`, `admin_scope.go`, `approval.go`, `totp.go` | the page's API, community accounts, confirmation from the client, TOTP |
| `enroll.go`, `waiting.go` | one-time setup codes, settings sent to a client that has none |
| `static/` | the `/admin` page (Bootstrap and Phosphor icons included, licences alongside; strict CSP, no external resources) |
| `service_windows.go` | installation as a Windows service |
| `exportcrypto/`, `decrypt-export/` | encrypted settings files |

## Replication

Relays send changes through `POST /fed/v1/sync`, signed with the federation secret. The newer record `(time, origin)` wins; deletions leave traces. Presence (who is
connected where), peers added at runtime and the fields reported by nodes (device name, serial, routable networks) are not replicated.

The `/admin` page manages communities, users, relay administrators (accounts with an empty community), nodes and routes. Federation peers (`POST/DELETE /admin/api/federation/peers`) and relay delegation
(`/v1/c/{comm}/relays`) are managed through the API only.
