package main

// Version of this component (server-go), independent of the project's main 0.0.3 release (the
// Python relay/node and Rust client) — a separate, experimental prototype. Bump it whenever this
// directory's behavior changes.
//
// Current capabilities: admin community/user CRUD, routes/relay-delegation/exit-node management,
// proof of possession, runtime federation peers, post-quantum TLS, and registry replication
// between relays. The admin page has a dedicated node-edit view (name/owner/IP/MAC plus exit-node/
// routed-network management) and an encrypted client-install export (exportcrypto, decrypt-export)
// that sets a fresh account password and bundles it with the node's settings, encrypted under a
// separate export passphrase.
//
// "add node" (reserve.go) reserves a name, account and address and downloads the settings file for
// the new device.
//
// With -admin-totp-file, /admin asks for a TOTP code unless reached directly on a private address.
//
// Pre-login enrollment lets a node prove possession of its own key (pop.go) and announce its
// device name/serial and self-reported exit/routing capability before ever logging in (nodes.go's
// handleAnnounce), landing as a Pending registry row that the admin page lists separately, with
// approve (picks an owner, allocates IP/MAC the same way a normal first join does) and reject (the
// existing node delete); the node-edit view surfaces the self-reported hints next to the
// operator's own exit-node/routed-network controls. server-go/node has the client side
// (announce.go) on by default, plus -device-name/-serial/-exit-capable/-routable-net flags.
//
// The admin page also has a Users section (add/edit role-maxnodes-password-disabled/delete,
// backed by handleAdminUserAdd/Edit/Del), with owner pickers on node edit and pending-approve as
// dropdowns of the community's real accounts instead of free text; handleAdminEditNode and
// handleAdminUserDel validate that an owner exists and has quota left to change to, and that an
// account that still owns nodes can't be deleted. The pending-approve row has an editable,
// pre-sanitized name field, since a raw self-reported device name often has spaces that nameRe
// rejects.
//
// A live, best-effort push channel from the admin page to one connected node (control.go/
// node/control.go) is PoP-authenticated on top of the usual bearer token (reusing the same
// challenge/proof the announce feature already has) and fire-and-forget (nothing is queued for a
// disconnected node). It carries a device-name/serial override, a nudge to re-apply exit-node/
// routes NAT right now, and a relay_urls change. The relay_urls path never hot-swaps the running
// relayClient (several goroutines already share it with no locking of their own — a pre-existing
// gap, not one this adds); it test-logs-in with the new list first, and only on success persists
// an override file and exits non-zero so the service manager restarts the process onto the new
// config — matching relayclient.go's own documented choice to leave a WebSocket drop to a restart
// rather than an in-place mux hot-swap. Community reassignment is NOT supported this way: a node's
// account is scoped to one community, so moving it needs a new account, not just a new URL.
//
// Real Linux NAT/forwarding enactment (node/nat_linux.go: one MASQUERADE rule for the mesh subnet
// plus FORWARD accepts, idempotent and tagged "oneq-managed") is implemented but gated behind a
// -manage-nat flag, default OFF: upgrading the node binary alone changes nothing, since an
// operator has to opt a host in deliberately so it doesn't appear as a second ruleset next to the
// existing manual oneq-gateway script already running on m and dev without that being a real
// decision.
// 0.10.0: -admin-approvers, /admin logins confirmed from the operator's oneq clients (approval.go).
// 0.10.1: -trusted-proxy, so the approval shows and limits the real client address behind a reverse proxy.
// 0.11.0: the admin page is built from static/ (Bootstrap) and manages communities.
// 0.13.0: /admin asks a user name and password, then the code; the TOTP secret is offered as a QR code until
// the first accepted code.
// 0.12.0: collapsible communities, user management; approver accounts cannot be disabled or deleted.
// 0.13.1: the enrollment is recorded beside the database (the TOTP directory is read-only under systemd).
// 0.14.0: community accounts log in to /admin (own community only, own TOTP).
// 0.15.0: the program is called oneqrelay; /admin has a Downloads page.
const Version = "0.15.0"
