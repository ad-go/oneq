package main

// Version of oneqnode-go, independent of both the main project release and server-go's relay
// (version.go at server-go/ root) — bump whenever this directory's behavior changes. 0.2.0
// (2026-11-09): relay-mode mesh with session renewal/keepalive/re-discovery, handshake
// fragmentation, NAT classification + opportunistic direct path, post-quantum TLS — the first
// version installed anywhere real (dock3/z), still experimental.
const Version = "0.2.0"
