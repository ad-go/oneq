package main

// Version of oneqnode-go, independent of both the main project release and server-go's relay
// (version.go at server-go/ root) — bump whenever this directory's behavior changes. 0.2.0
// (2026-11-09): relay-mode mesh with session renewal/keepalive/re-discovery, handshake
// fragmentation, NAT classification + opportunistic direct path, post-quantum TLS — the first
// version installed anywhere real (dock3/z), still experimental. 0.3.0 (2026-12-30): proof of
// possession (client side), periodic presence refresh, TAP/L2 replacing TUN/L3 (matching the real
// mesh), a Windows/macOS TUN-to-L2 shim, the permanent cutover of dock3/m/n, rekey through the
// relay before expiry and off-loop relay-name resolution, and the relay-reachable-peer livelock
// fix (see node/README.md) — installed on dock3/m/n since 2026-12-29, this version's code included.
// 0.4.0 (2026-12-30): pre-login enrollment (announce.go) — before logging in with a community
// account, announces device name/serial and self-reported exit/routing capability to every
// configured relay, proving only possession of this node's own key (pop.go's answerChallenge,
// already used for the authenticated registration PoP); best-effort, never blocks login. New
// flags: -device-name (default: hostname/-name), -serial, -exit-capable, -routable-net (repeatable).
const Version = "0.4.0"
