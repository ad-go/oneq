package main

// Version of this component (server-go), independent of the project's main 0.0.3 release (the
// Python relay/node and Rust client) — a separate, experimental prototype. Bump it whenever this
// directory's behavior changes. 0.2.0 (2026-11-09): admin community/user CRUD, routes/relay-
// delegation/exit-node, proof of possession, runtime federation peers, post-quantum TLS — the
// first version installed anywhere real (dock3/z), still experimental. 0.3.0 (2026-12-09):
// registry replication between relays. 0.3.1 (2026-12-09): fixed replication triggers failing on
// repeated writes.
const Version = "0.3.1"
