package main

// Version of this component (server-go), independent of the project's main 0.0.3 release (the
// Python relay/node and Rust client) — a separate, experimental prototype. Bump it whenever this
// directory's behavior changes. 0.2.0 (2026-11-09): admin community/user CRUD, routes/relay-
// delegation/exit-node, proof of possession, runtime federation peers, post-quantum TLS — the
// first version installed anywhere real (dock3/z), still experimental. 0.3.0 (2026-12-09):
// registry replication between relays. 0.3.1 (2026-12-09): fixed replication triggers failing on
// repeated writes. 0.4.0 (2026-12-30): admin page node edit (name/owner/IP/MAC) and
// exit-node/routed-network management in a dedicated view, plus an encrypted client-install
// export (exportcrypto, decrypt-export) that sets a fresh account password and bundles it with
// the node's settings, encrypted under a separate export passphrase. 0.5.0 (2026-12-30): pre-login
// enrollment — a node proves possession of its own key (pop.go) and announces its device name/
// serial and self-reported exit/routing capability before ever logging in (nodes.go's
// handleAnnounce), landing as a Pending registry row the admin page now lists separately, with
// approve (picks an owner, allocates IP/MAC the same way a normal first join does) and reject
// (the existing node delete). The edit view surfaces the self-reported hints next to the
// operator's own exit-node/routed-network controls. server-go/node gained the client side
// (announce.go) on by default, plus -device-name/-serial/-exit-capable/-routable-net flags.
// 0.6.0 (2026-12-30): the admin page gained a Users section (add/edit role-maxnodes-password-
// disabled/delete, backed by the already-existing handleAdminUserAdd/Edit/Del) and owner pickers
// on node edit and pending-approve are now dropdowns of the community's real accounts instead of
// free text; handleAdminEditNode and handleAdminUserDel gained validation that was missing before
// (owner must exist and have quota left to change to; an account that still owns nodes can't be
// deleted). The pending-approve row also gained an editable, pre-sanitized name field — the raw
// self-reported device name often has spaces nameRe rejects, which silently blocked approval.
// 0.7.0 (2026-12-30): a live, best-effort push channel from the admin page to one connected node
// (control.go/node/control.go) — PoP-authenticated on top of the usual bearer token (reuses the
// same challenge/proof the announce feature already has), fire-and-forget (nothing is queued for a
// disconnected node). Carries a device-name/serial override, a nudge to re-apply exit-node/routes
// NAT right now, and a relay_urls change. The relay_urls path never hot-swaps the running
// relayClient (several goroutines already share it with no locking of their own — a pre-existing
// gap, not one this adds); it test-logs-in with the new list first, and only on success persists
// an override file and exits non-zero so the service manager restarts the process onto the new
// config — matching relayclient.go's own documented choice to leave a WebSocket drop to a restart
// rather than an in-place mux hot-swap. Community reassignment is NOT supported this way: a
// node's account is scoped to one community, so moving it needs a new account, not just a new URL.
// Real Linux NAT/forwarding enactment (node/nat_linux.go: one MASQUERADE rule for the mesh subnet
// plus FORWARD accepts, idempotent and tagged "oneq-managed") is implemented but gated behind a
// new -manage-nat flag, default OFF — upgrading the node binary alone changes nothing; an operator
// has to opt a host in deliberately, so it doesn't appear as a second ruleset next to the existing
// manual oneq-gateway script already running on m and dev without that being a real decision.
const Version = "0.7.0"
