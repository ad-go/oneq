package main

// Version of oneqnode-go, independent of both the main project release and server-go's relay
// (version.go at server-go/ root) — bump whenever this directory's behavior changes.
//
// Current capabilities: relay-mode mesh with session renewal/keepalive/re-discovery, handshake
// fragmentation, NAT classification plus an opportunistic direct path, and post-quantum TLS. The
// node proves possession of its own key client-side, refreshes its presence periodically, and
// operates over TAP/L2 (matching the real mesh) rather than TUN/L3, with a software TUN-to-L2 shim
// on Windows/macOS where a real TAP device isn't available. Sessions rekey through the relay
// before expiry, relay-name resolution happens off the main loop, and a relay-reachable-peer
// livelock is guarded against (see node/README.md for the mechanism).
//
// Pre-login enrollment (announce.go) announces device name/serial and self-reported exit/routing
// capability to every configured relay before logging in with a community account, proving only
// possession of this node's own key (pop.go's answerChallenge, already used for the authenticated
// registration PoP); this is best-effort and never blocks login. Flags: -device-name (default:
// hostname/-name), -serial, -exit-capable, -routable-net (repeatable).
const Version = "0.4.0"
