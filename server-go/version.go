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
const Version = "0.6.0"
