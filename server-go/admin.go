// Admin page: a single operator password (+ optional TOTP), wire-compatible token format with
// server/oneqadmin.py's make_admin_token/check_admin_token ("a1." + payload + signature, same HMAC
// scheme as the community tokens but its own namespace/payload shape — see admin_test.go for the
// cross-language check). Scope: login, overview, node delete, community/user CRUD (see
// handleAdminCommAdd etc. below), and a Users section (add/edit/delete, with owner pickers on node
// edit/approve as dropdowns instead of free text, see renderUsers) — not community add/edit/delete
// or federation peer management from the page itself (those stay API-only, no HTML form built —
// see server-go/README.md). Validation mirrors oneqadmin.py's
// h_comm_add/h_comm_edit/h_comm_del/h_user_add/h_user_edit/h_user_del and meshdb.py's
// create_community/update_community/delete_community/add_user/update_user/set_password/
// set_disabled/delete_user.
package main

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"regexp"
	"strings"
	"time"

	"oneqrelaygo/exportcrypto"
)

// nameRe mirrors meshdb.NAME_RE: community and user names.
var nameRe = regexp.MustCompile(`^[A-Za-z0-9_.@-]{1,64}$`)

const adminTokenTTL = time.Hour

func makeAdminToken(secret []byte, now time.Time) string {
	payload, _ := json.Marshal(struct {
		A int   `json:"a"`
		E int64 `json:"e"`
	}{A: 1, E: now.Add(adminTokenTTL).Unix()})
	mac := hmac.New(sha256.New, secret)
	mac.Write(append([]byte("admintoken"), payload...))
	return "a1." + b64u(payload) + "." + b64u(mac.Sum(nil))
}

func checkAdminToken(secret []byte, token string, now time.Time) bool {
	parts := strings.Split(token, ".")
	if len(parts) != 3 || parts[0] != "a1" {
		return false
	}
	payload, err1 := unb64u(parts[1])
	sig, err2 := unb64u(parts[2])
	if err1 != nil || err2 != nil {
		return false
	}
	mac := hmac.New(sha256.New, secret)
	mac.Write(append([]byte("admintoken"), payload...))
	if subtle.ConstantTimeCompare(sig, mac.Sum(nil)) != 1 {
		return false
	}
	var d struct {
		A int   `json:"a"`
		E int64 `json:"e"`
	}
	if json.Unmarshal(payload, &d) != nil {
		return false
	}
	return d.A == 1 && d.E > now.Unix()
}

type adminConfig struct {
	password   string
	totpSecret string // empty = no second factor required
	secret     []byte
}

// directAccess reports a login made straight to a private address of this host (mesh or LAN), not
// through the public https:// names, which is the one case with no TOTP code. Anything else asks for
// it: a host name, a public address, or a TLS proxy in front.
func directAccess(req *http.Request) bool {
	host := req.Host
	if h, _, err := net.SplitHostPort(host); err == nil {
		host = h
	}
	ip := net.ParseIP(strings.Trim(host, "[]"))
	return ip != nil && (ip.IsPrivate() || ip.IsLoopback()) && req.TLS == nil && req.Header.Get("X-Forwarded-Proto") != "https"
}

func handleAdminLogin(cfg *adminConfig, guard *loginGuard) http.HandlerFunc {
	return func(w http.ResponseWriter, req *http.Request) {
		var body struct{ Password, Totp string }
		if err := json.NewDecoder(req.Body).Decode(&body); err != nil {
			http.Error(w, "bad json", http.StatusBadRequest)
			return
		}
		ip := clientIP(req)
		key := "admin-ip:" + ip
		if wait := guard.blocked(key); wait > 0 {
			http.Error(w, "too many failures, retry later", http.StatusTooManyRequests)
			return
		}
		if subtle.ConstantTimeCompare([]byte(body.Password), []byte(cfg.password)) != 1 {
			guard.failure(key)
			http.Error(w, "invalid credentials", http.StatusUnauthorized)
			return
		}
		if cfg.totpSecret != "" && !directAccess(req) {
			if totpMatch(cfg.totpSecret, body.Totp, time.Now(), -1) < 0 {
				guard.failure(key)
				http.Error(w, "invalid or missing TOTP code", http.StatusUnauthorized)
				return
			}
		}
		guard.success(key)
		tok := makeAdminToken(cfg.secret, time.Now())
		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(map[string]any{"token": tok, "expires_in": int(adminTokenTTL.Seconds())})
	}
}

func requireAdmin(cfg *adminConfig, next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, req *http.Request) {
		auth := req.Header.Get("Authorization")
		if !strings.HasPrefix(auth, "Bearer ") || !checkAdminToken(cfg.secret, strings.TrimSpace(auth[7:]), time.Now()) {
			http.Error(w, "invalid or expired token", http.StatusUnauthorized)
			return
		}
		next(w, req)
	}
}

// asAdminClaims lets the admin page reuse the community-admin handlers in routes.go (handlePutRoute,
// handleDelRoute, handlePutExitNode, handleDelExitNode) under requireAdmin's operator-password auth
// instead of requireCommAdmin's community-account bearer token: those handlers read claimsFrom(req)
// for the "by" field and nothing else, so a synthetic admin claims value is all they need.
func asAdminClaims(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, req *http.Request) {
		c := &claims{Comm: req.PathValue("comm"), User: "admin-page", Role: "admin"}
		next(w, req.WithContext(context.WithValue(req.Context(), claimsCtxKey{}, c)))
	}
}

func handleAdminOverview(store *Store, reg *registry) http.HandlerFunc {
	return func(w http.ResponseWriter, req *http.Request) {
		commList, err := store.ListCommunities()
		if err != nil {
			http.Error(w, "storage error", http.StatusInternalServerError)
			return
		}
		comms := []map[string]any{}
		for _, c := range commList {
			nodeMap, err := store.ListNodes(c.Name)
			if err != nil {
				http.Error(w, "storage error", http.StatusInternalServerError)
				return
			}
			nodes := []map[string]any{}
			for id, r := range nodeMap {
				nodes = append(nodes, map[string]any{
					"id": id, "ip": r.IP, "mac": r.MAC, "name": r.Name,
					"online": reg.get(c.Name+"/"+id) != nil,
				})
			}
			comms = append(comms, map[string]any{"name": c.Name, "subnet": c.Subnet, "nodes": nodes})
		}
		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(map[string]any{"communities": comms})
	}
}

func handleAdminDeleteNode(store *Store) http.HandlerFunc {
	return func(w http.ResponseWriter, req *http.Request) {
		comm, nid := req.PathValue("comm"), req.PathValue("nid")
		if err := store.DeleteNode(comm, nid); err != nil {
			http.Error(w, "storage error", http.StatusInternalServerError)
			return
		}
		w.WriteHeader(http.StatusNoContent)
	}
}

// macRe accepts the colon-separated lower/upper hex MAC format createAndConfigureTAP expects.
var macRe = regexp.MustCompile(`^(?i:[0-9a-f]{2}(:[0-9a-f]{2}){5})$`)

// handleAdminEditNode lets the operator edit a node's name, owner, IP and MAC in one save (the
// fields UpsertNode's own ON CONFLICT clause deliberately never touches — see AdminUpdateNode).
// exit-node and routed-network edits go through the existing exit-node/routes endpoints instead
// (wired under /admin/api/... too, via asAdminClaims), not through this one.
func handleAdminEditNode(store *Store) http.HandlerFunc {
	return func(w http.ResponseWriter, req *http.Request) {
		comm, nid := req.PathValue("comm"), req.PathValue("nid")
		var body struct{ Name, Owner, IP, MAC string }
		if err := json.NewDecoder(req.Body).Decode(&body); err != nil {
			http.Error(w, "bad request", http.StatusBadRequest)
			return
		}
		if body.Name != "" && !nameRe.MatchString(body.Name) {
			http.Error(w, "invalid name", http.StatusBadRequest)
			return
		}
		if !nameRe.MatchString(body.Owner) {
			http.Error(w, "invalid owner", http.StatusBadRequest)
			return
		}
		if !macRe.MatchString(body.MAC) {
			http.Error(w, "invalid MAC (use aa:bb:cc:dd:ee:ff)", http.StatusBadRequest)
			return
		}
		c, err := store.GetCommunity(comm)
		if err != nil {
			http.Error(w, "storage error", http.StatusInternalServerError)
			return
		}
		if c == nil {
			http.Error(w, "unknown community", http.StatusNotFound)
			return
		}
		ip := net.ParseIP(body.IP).To4()
		_, subnet, _ := net.ParseCIDR(c.Subnet)
		if ip == nil || !subnet.Contains(ip) {
			http.Error(w, "IP must be inside the community's subnet "+c.Subnet, http.StatusBadRequest)
			return
		}
		cur, err := store.GetNode(comm, nid)
		if err != nil {
			http.Error(w, "storage error", http.StatusInternalServerError)
			return
		}
		if cur == nil {
			http.Error(w, "unknown node", http.StatusNotFound)
			return
		}
		if body.Owner != cur.Owner {
			owner, err := store.GetUser(comm, body.Owner)
			if err != nil {
				http.Error(w, "storage error", http.StatusInternalServerError)
				return
			}
			if owner == nil {
				http.Error(w, "unknown owner account — pick an existing user", http.StatusBadRequest)
				return
			}
			owned, err := store.CountNodesByOwner(comm, body.Owner)
			if err != nil {
				http.Error(w, "storage error", http.StatusInternalServerError)
				return
			}
			if owned >= owner.MaxNodes {
				http.Error(w, "node quota exceeded for that account", http.StatusForbidden)
				return
			}
		}
		takenIPs, takenMACs, err := store.UsedIPsAndMACs(comm)
		if err != nil {
			http.Error(w, "storage error", http.StatusInternalServerError)
			return
		}
		if body.IP != cur.IP && takenIPs[body.IP] {
			http.Error(w, "that IP is already assigned to another node", http.StatusConflict)
			return
		}
		if body.MAC != cur.MAC && takenMACs[body.MAC] {
			http.Error(w, "that MAC is already assigned to another node", http.StatusConflict)
			return
		}
		if err := store.AdminUpdateNode(comm, nid, body.Name, body.IP, body.MAC, body.Owner); err != nil {
			http.Error(w, "storage error", http.StatusInternalServerError)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(map[string]any{"id": nid, "name": body.Name, "ip": body.IP, "mac": body.MAC, "owner": body.Owner})
	}
}

// handleAdminApprovePending turns a Pending row (nodes.go's handleAnnounce — no owner, no address,
// created from self-reported identity/capability alone, proved only by key possession) into a full
// member: the operator picks an existing account to own it and optionally overrides the device's
// own self-reported name, and this allocates IP/MAC the same deterministic way joinNode does for an
// ordinary first registration (allocIP/deriveMAC, nodes.go) — joinNode itself doesn't apply here
// since for it cur != nil (the pending row already exists) always means "update", never "allocate".
// Rejecting is just the existing DELETE .../nodes/{nid} (handleAdminDeleteNode) — a pending row is a
// row like any other, nothing pending-specific to undo.
func handleAdminApprovePending(store *Store) http.HandlerFunc {
	return func(w http.ResponseWriter, req *http.Request) {
		comm, nid := req.PathValue("comm"), req.PathValue("nid")
		var body struct{ Owner, Name string }
		if err := json.NewDecoder(req.Body).Decode(&body); err != nil {
			http.Error(w, "bad request", http.StatusBadRequest)
			return
		}
		if !nameRe.MatchString(body.Owner) {
			http.Error(w, "invalid owner", http.StatusBadRequest)
			return
		}
		if body.Name != "" && !nameRe.MatchString(body.Name) {
			http.Error(w, "invalid name", http.StatusBadRequest)
			return
		}
		nidBytes, err := hex.DecodeString(nid)
		if err != nil || len(nidBytes) != 16 {
			http.Error(w, "bad node id", http.StatusBadRequest)
			return
		}
		c, err := store.GetCommunity(comm)
		if err != nil {
			http.Error(w, "storage error", http.StatusInternalServerError)
			return
		}
		if c == nil {
			http.Error(w, "unknown community", http.StatusNotFound)
			return
		}
		cur, err := store.GetNode(comm, nid)
		if err != nil {
			http.Error(w, "storage error", http.StatusInternalServerError)
			return
		}
		if cur == nil {
			http.Error(w, "unknown node", http.StatusNotFound)
			return
		}
		if !cur.Pending {
			http.Error(w, "node already has an owner", http.StatusConflict)
			return
		}
		u, err := store.GetUser(comm, body.Owner)
		if err != nil {
			http.Error(w, "storage error", http.StatusInternalServerError)
			return
		}
		if u == nil {
			http.Error(w, "unknown owner account", http.StatusBadRequest)
			return
		}
		n, err := store.CountNodes(comm)
		if err != nil {
			http.Error(w, "storage error", http.StatusInternalServerError)
			return
		}
		if n >= c.MaxNodes {
			http.Error(w, "community is full", http.StatusInsufficientStorage)
			return
		}
		owned, err := store.CountNodesByOwner(comm, body.Owner)
		if err != nil {
			http.Error(w, "storage error", http.StatusInternalServerError)
			return
		}
		if owned >= u.MaxNodes {
			http.Error(w, "node quota exceeded for that account", http.StatusForbidden)
			return
		}
		ips, macs, err := store.UsedIPsAndMACs(comm)
		if err != nil {
			http.Error(w, "storage error", http.StatusInternalServerError)
			return
		}
		ip, err := allocIP(c.Subnet, nidBytes, ips)
		if err != nil {
			writeRegErr(w, err)
			return
		}
		var mac string
		for salt := byte(0); ; salt++ {
			mac = deriveMAC(nidBytes, salt)
			if !macs[mac] {
				break
			}
		}
		name := body.Name
		if name == "" {
			name = cur.DeviceName
		}
		if err := store.AdminUpdateNode(comm, nid, name, ip, mac, body.Owner); err != nil {
			http.Error(w, "storage error", http.StatusInternalServerError)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(map[string]any{"id": nid, "name": name, "ip": ip, "mac": mac, "owner": body.Owner})
	}
}

// buildNodeSettings is the shared shape for both the plain (admin-only, no secret) and encrypted
// (client-install, real password) exports — see settings/oneq-settings-*.json in the repo for the
// format desktop/mobile clients already import.
func buildNodeSettings(r *NodeRecord, comm, nid string, fpm *fedPeerManager, host, password string) (map[string]any, string) {
	relays := []string{"https://" + host}
	if fpm != nil {
		for _, p := range fpm.List() {
			relays = append(relays, p.URL)
		}
	}
	name := r.Name
	if name == "" {
		name = nid[:8]
	}
	settings := map[string]any{
		"relays":        relays,
		"community":     comm,
		"user":          r.Owner,
		"name":          r.Name,
		"ca_pem":        "",
		"force_relay":   false,
		"auto_start":    true,
		"start_hidden":  false,
		"accept_routes": true,
	}
	if password != "" {
		settings["password"] = password
	}
	return map[string]any{"format": "oneq-settings", "version": 1, "settings": settings}, name
}

// handleAdminExportNode sets a fresh password on the node's owning account (the admin page never
// has the real one — only its scrypt hash is stored, see auth.go) and returns the full, ready-to-
// import settings file, encrypted under a second, export-only passphrase (exportcrypto.Encrypt) so
// the real account password never leaves the relay in the clear. Decrypt with decrypt-export.
func handleAdminExportNode(store *Store, fpm *fedPeerManager) http.HandlerFunc {
	return func(w http.ResponseWriter, req *http.Request) {
		comm, nid := req.PathValue("comm"), req.PathValue("nid")
		var body struct {
			AccountPassword  string `json:"account_password"`
			ExportPassphrase string `json:"export_passphrase"`
		}
		if err := json.NewDecoder(req.Body).Decode(&body); err != nil {
			http.Error(w, "bad request", http.StatusBadRequest)
			return
		}
		if len(body.AccountPassword) < 8 {
			http.Error(w, "account password must have at least 8 characters", http.StatusBadRequest)
			return
		}
		if len(body.ExportPassphrase) < exportcrypto.MinPassLen {
			http.Error(w, fmt.Sprintf("export passphrase must have at least %d characters", exportcrypto.MinPassLen), http.StatusBadRequest)
			return
		}
		r, err := store.GetNode(comm, nid)
		if err != nil {
			http.Error(w, "storage error", http.StatusInternalServerError)
			return
		}
		if r == nil {
			http.Error(w, "unknown node", http.StatusNotFound)
			return
		}
		hash, err := hashPassword(body.AccountPassword, 1<<15)
		if err != nil {
			http.Error(w, "hashing error", http.StatusInternalServerError)
			return
		}
		if err := store.SetPassword(comm, r.Owner, hash); err != nil {
			http.Error(w, "storage error", http.StatusInternalServerError)
			return
		}
		out, name := buildNodeSettings(r, comm, nid, fpm, req.Host, body.AccountPassword)
		plaintext, err := json.Marshal(out)
		if err != nil {
			http.Error(w, "encode error", http.StatusInternalServerError)
			return
		}
		envelope, err := exportcrypto.Encrypt(body.ExportPassphrase, plaintext)
		if err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("Content-Disposition", `attachment; filename="oneq-settings-`+name+`.enc.json"`)
		w.Write(envelope)
	}
}

// --- communities: POST /admin/api/communities, PUT/DELETE /admin/api/c/{comm} ---

func handleAdminCommAdd(store *Store) http.HandlerFunc {
	return func(w http.ResponseWriter, req *http.Request) {
		var body struct {
			Name, Subnet string
			MTU          *int
			MaxNodes     *int `json:"max_nodes"`
		}
		if err := json.NewDecoder(req.Body).Decode(&body); err != nil {
			http.Error(w, "bad body", http.StatusBadRequest)
			return
		}
		if !nameRe.MatchString(body.Name) {
			http.Error(w, "name and subnet are required", http.StatusBadRequest)
			return
		}
		_, ipnet, err := net.ParseCIDR(body.Subnet)
		if err != nil || ipnet.IP.To4() == nil {
			http.Error(w, "bad subnet", http.StatusBadRequest)
			return
		}
		ones, _ := ipnet.Mask.Size()
		if ones < 16 || ones > 29 {
			http.Error(w, "subnet must be IPv4 between /16 and /29", http.StatusBadRequest)
			return
		}
		mtu, maxNodes := 1380, 200
		if body.MTU != nil {
			mtu = *body.MTU
		}
		if body.MaxNodes != nil {
			maxNodes = *body.MaxNodes
		}
		if mtu < 1000 || mtu > 1500 {
			http.Error(w, "mtu and max_nodes must be numbers (max_nodes 1-100000)", http.StatusBadRequest)
			return
		}
		if maxNodes < 1 || maxNodes > 100000 {
			http.Error(w, "mtu and max_nodes must be numbers (max_nodes 1-100000)", http.StatusBadRequest)
			return
		}
		if err := store.CreateCommunity(body.Name, ipnet.String(), mtu, maxNodes); err != nil {
			http.Error(w, "community already exists", http.StatusConflict)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(map[string]any{"ok": true})
	}
}

func handleAdminCommEdit(store *Store) http.HandlerFunc {
	return func(w http.ResponseWriter, req *http.Request) {
		comm := req.PathValue("comm")
		var body struct {
			MTU      *int `json:"mtu"`
			MaxNodes *int `json:"max_nodes"`
		}
		if err := json.NewDecoder(req.Body).Decode(&body); err != nil {
			http.Error(w, "bad body", http.StatusBadRequest)
			return
		}
		if c, err := store.GetCommunity(comm); err != nil || c == nil {
			http.Error(w, "unknown community", http.StatusNotFound)
			return
		}
		if body.MTU != nil && (*body.MTU < 1000 || *body.MTU > 1500) {
			http.Error(w, "bad mtu (1000-1500)", http.StatusBadRequest)
			return
		}
		if body.MaxNodes != nil && (*body.MaxNodes < 1 || *body.MaxNodes > 100000) {
			http.Error(w, "bad max_nodes (1-100000)", http.StatusBadRequest)
			return
		}
		if err := store.UpdateCommunity(comm, body.MTU, body.MaxNodes); err != nil {
			http.Error(w, "storage error", http.StatusInternalServerError)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(map[string]any{"ok": true})
	}
}

func handleAdminCommDel(store *Store) http.HandlerFunc {
	return func(w http.ResponseWriter, req *http.Request) {
		comm := req.PathValue("comm")
		if req.URL.Query().Get("confirm") != comm {
			http.Error(w, "confirm=<community name> is required", http.StatusBadRequest)
			return
		}
		if c, err := store.GetCommunity(comm); err != nil || c == nil {
			http.Error(w, "unknown community", http.StatusNotFound)
			return
		}
		if err := store.DeleteCommunity(comm); err != nil {
			http.Error(w, "storage error", http.StatusInternalServerError)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(map[string]any{"ok": true})
	}
}

// --- users of a community: POST .../users, PUT/DELETE .../users/{user} ---

func handleAdminUserAdd(store *Store) http.HandlerFunc {
	return func(w http.ResponseWriter, req *http.Request) {
		comm := req.PathValue("comm")
		var body struct {
			User, Password, Role string
			MaxNodes              *int `json:"max_nodes"`
		}
		if err := json.NewDecoder(req.Body).Decode(&body); err != nil {
			http.Error(w, "bad body", http.StatusBadRequest)
			return
		}
		if body.User == "" || body.Password == "" {
			http.Error(w, "user and password are required", http.StatusBadRequest)
			return
		}
		if existing, err := store.GetUser(comm, body.User); err == nil && existing != nil {
			http.Error(w, "user already exists (use the edit button to change it)", http.StatusConflict)
			return
		}
		role := body.Role
		if role == "" {
			role = "user"
		}
		maxNodes := 5
		if body.MaxNodes != nil {
			maxNodes = *body.MaxNodes
		}
		if maxNodes < 0 || maxNodes > 10000 {
			http.Error(w, "bad max_nodes (0-10000)", http.StatusBadRequest)
			return
		}
		if !nameRe.MatchString(body.User) || (role != "user" && role != "admin") || len(body.Password) < 8 {
			http.Error(w, "bad user name, role or password (min 8 chars)", http.StatusBadRequest)
			return
		}
		hash, err := hashPassword(body.Password, 1<<15)
		if err != nil {
			http.Error(w, "storage error", http.StatusInternalServerError)
			return
		}
		if err := store.CreateUser(comm, body.User, hash, role, maxNodes); err != nil {
			http.Error(w, "unknown community", http.StatusNotFound)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(map[string]any{"ok": true})
	}
}

func handleAdminUserEdit(store *Store) http.HandlerFunc {
	return func(w http.ResponseWriter, req *http.Request) {
		comm, user := req.PathValue("comm"), req.PathValue("user")
		var body struct {
			Password *string
			Disabled *bool
			Role     *string
			MaxNodes *int `json:"max_nodes"`
		}
		if err := json.NewDecoder(req.Body).Decode(&body); err != nil {
			http.Error(w, "bad body", http.StatusBadRequest)
			return
		}
		if existing, err := store.GetUser(comm, user); err != nil || existing == nil {
			http.Error(w, "unknown user", http.StatusNotFound)
			return
		}
		if body.Role != nil && *body.Role != "user" && *body.Role != "admin" {
			http.Error(w, "bad role", http.StatusBadRequest)
			return
		}
		if body.MaxNodes != nil && (*body.MaxNodes < 0 || *body.MaxNodes > 10000) {
			http.Error(w, "bad max_nodes (0-10000)", http.StatusBadRequest)
			return
		}
		if body.Role != nil || body.MaxNodes != nil {
			if err := store.UpdateUser(comm, user, body.Role, body.MaxNodes); err != nil {
				http.Error(w, "storage error", http.StatusInternalServerError)
				return
			}
		}
		if body.Password != nil {
			if len(*body.Password) < 8 {
				http.Error(w, "password too short (min 8)", http.StatusBadRequest)
				return
			}
			hash, err := hashPassword(*body.Password, 1<<15)
			if err != nil {
				http.Error(w, "storage error", http.StatusInternalServerError)
				return
			}
			if err := store.SetPassword(comm, user, hash); err != nil {
				http.Error(w, "storage error", http.StatusInternalServerError)
				return
			}
		}
		if body.Disabled != nil {
			if err := store.SetDisabled(comm, user, *body.Disabled); err != nil {
				http.Error(w, "storage error", http.StatusInternalServerError)
				return
			}
		}
		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(map[string]any{"ok": true})
	}
}

func handleAdminUserDel(store *Store) http.HandlerFunc {
	return func(w http.ResponseWriter, req *http.Request) {
		comm, user := req.PathValue("comm"), req.PathValue("user")
		if existing, err := store.GetUser(comm, user); err != nil || existing == nil {
			http.Error(w, "unknown user", http.StatusNotFound)
			return
		}
		if n, err := store.CountNodesByOwner(comm, user); err != nil {
			http.Error(w, "storage error", http.StatusInternalServerError)
			return
		} else if n > 0 {
			http.Error(w, fmt.Sprintf("this account still owns %d node(s) — reassign them to another account first", n), http.StatusConflict)
			return
		}
		if err := store.DeleteUser(comm, user); err != nil {
			http.Error(w, "storage error", http.StatusInternalServerError)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(map[string]any{"ok": true})
	}
}

// --- federation peers: POST/DELETE /admin/api/federation/peers (oneqadmin.py's h_peer_add/h_peer_del) ---

func handleAdminPeerAdd(fpm *fedPeerManager) http.HandlerFunc {
	return func(w http.ResponseWriter, req *http.Request) {
		var body struct{ URL string }
		if err := json.NewDecoder(req.Body).Decode(&body); err != nil || body.URL == "" {
			http.Error(w, "url is required", http.StatusBadRequest)
			return
		}
		fpm.AddPeer(body.URL, false)
		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(federationStatus(fpm))
	}
}

func handleAdminPeerDel(fpm *fedPeerManager) http.HandlerFunc {
	return func(w http.ResponseWriter, req *http.Request) {
		fpm.RemovePeer(req.URL.Query().Get("url"))
		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(federationStatus(fpm))
	}
}

func federationStatus(fpm *fedPeerManager) map[string]any {
	peers := []map[string]any{}
	for _, p := range fpm.List() {
		source := "admin page"
		if p.FromConfig {
			source = "config"
		}
		peers = append(peers, map[string]any{"url": p.URL, "source": source})
	}
	return map[string]any{"peers": peers}
}

// handleAdminComm mirrors oneqadmin.py's h_comm: one community's users and nodes, for the admin page.
func handleAdminComm(store *Store, reg *registry) http.HandlerFunc {
	return func(w http.ResponseWriter, req *http.Request) {
		comm := req.PathValue("comm")
		c, err := store.GetCommunity(comm)
		if err != nil || c == nil {
			http.Error(w, "unknown community", http.StatusNotFound)
			return
		}
		users, err := store.ListUsers(comm)
		if err != nil {
			http.Error(w, "storage error", http.StatusInternalServerError)
			return
		}
		usersOut := make([]map[string]any, 0, len(users))
		for _, u := range users {
			usersOut = append(usersOut, map[string]any{
				"user": u.User, "role": u.Role, "disabled": u.Disabled, "max_nodes": u.MaxNodes, "nodes": u.NumNodes,
			})
		}
		nodes, err := store.ListNodes(comm)
		if err != nil {
			http.Error(w, "storage error", http.StatusInternalServerError)
			return
		}
		nodesOut := make([]map[string]any, 0, len(nodes))
		for id, r := range nodes {
			nodesOut = append(nodesOut, map[string]any{
				"id": id, "name": r.Name, "ip": r.IP, "mac": r.MAC, "owner": r.Owner,
				"online": reg.get(comm+"/"+id) != nil, "offer": r.Offer, "exit_node": r.ExitNode,
				"pending": r.Pending, "device_name": r.DeviceName, "serial": r.Serial,
				"exit_capable": r.ExitCapable, "routable_nets": nonNilStrings(r.RoutableNets),
			})
		}
		routes, err := store.ListRoutes(comm)
		if err != nil {
			http.Error(w, "storage error", http.StatusInternalServerError)
			return
		}
		reservations, err := store.ListReservations(comm)
		if err != nil {
			http.Error(w, "storage error", http.StatusInternalServerError)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(map[string]any{
			"reservations": reservations,
			"name": comm, "subnet": c.Subnet, "mtu": c.MTU, "max_nodes": c.MaxNodes,
			"users": usersOut, "nodes": nodesOut, "routes": routesJSON(routes),
		})
	}
}

const adminHTML = `<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>oneq relay admin (Go prototype)</title>
<style>
  body { font: 14px system-ui, sans-serif; margin: 2rem; max-width: 760px; color: #1a1a2e; }
  h1 { font-size: 1.1rem; }
  input { padding: .4rem; margin-right: .4rem; }
  button { padding: .4rem .8rem; cursor: pointer; }
  table { border-collapse: collapse; width: 100%; margin-top: 1rem; }
  td, th { border-bottom: 1px solid #ddd; padding: .4rem; text-align: left; font-size: .9rem; }
  .online { color: #27ae60; } .offline { color: #999; }
  #err { color: #c0392b; margin-top: .5rem; }
  #overview, #nodeEdit, #nodeExport, #nodeAdd { display: none; }
  .view { border: 1px solid #ddd; border-radius: 6px; padding: 1rem; margin-top: 1rem; }
  .view label { display: block; margin-top: .6rem; font-size: .85rem; color: #555; }
  .view input[type=text], .view input[type=password] { width: 100%; box-sizing: border-box; margin-top: .2rem; }
  .route-row { display: flex; gap: .4rem; align-items: center; margin-top: .3rem; }
  .route-row span { flex: 1; font-size: .85rem; }
  .err { color: #c0392b; margin-top: .5rem; }
  .hint { font-size: .8rem; color: #555; background: #f7f7fb; border-radius: 4px; padding: .5rem; margin-top: .4rem; }
  .hint button { font-size: .75rem; padding: .2rem .5rem; margin: .2rem .3rem 0 0; }
  tr.pending td { background: #fff8e6; }
  .pending-fields input { width: 7rem; margin-right: .3rem; }
</style>
</head>
<body>
<h1>oneq relay admin — Go prototype</h1>
<div id="login">
  <div id="approvalBox" style="display:none">
    <button id="approvalBtn" onclick="loginApproval()">Log in with a oneq client</button>
    <div id="approvalState" class="hint" style="display:none"></div>
  </div>
  <div id="passwordBox" style="display:none">
    <input id="pw" type="password" placeholder="admin password">
    <input id="totp" type="text" inputmode="numeric" autocomplete="one-time-code" maxlength="6" placeholder="TOTP code (https)">
    <button onclick="login()">Log in</button>
  </div>
  <div id="err"></div>
</div>
<div id="overview">
  <button onclick="refresh()">Refresh</button>
  <button onclick="logout()">Log out</button>
  <div id="comms"></div>
</div>

<div id="nodeEdit" class="view">
  <h2>Edit node</h2>
  <div id="editId" style="font-size:.8rem;color:#777"></div>
  <label>name<input id="editName" type="text"></label>
  <label>owner (account)<select id="editOwner"></select></label>
  <label>IP<input id="editIP" type="text"></label>
  <label>MAC<input id="editMAC" type="text"></label>
  <label><input id="editExit" type="checkbox" style="width:auto;margin-top:0" onchange="toggleExit()"> exit node (default-route gateway)</label>
  <div id="editExitHint" class="hint" style="display:none"></div>
  <div style="margin-top:.8rem">
    <strong>routed networks via this node</strong>
    <div id="editRoutes"></div>
    <div class="route-row">
      <input id="newRouteCIDR" type="text" placeholder="e.g. 192.168.16.0/24" style="flex:2">
      <input id="newRoutePrio" type="text" placeholder="prio (100)" style="flex:1">
      <button onclick="addRoute()">add route</button>
    </div>
    <div id="editRoutesHint" class="hint" style="display:none"></div>
  </div>
  <div style="margin-top:1rem">
    <button onclick="saveEdit()">Save</button>
    <button onclick="closeViews()">Close</button>
  </div>
  <div id="editErr" class="err"></div>

  <div style="margin-top:1.5rem;border-top:1px solid #ddd;padding-top:.8rem">
    <strong>Push config now</strong>
    <p class="hint" style="display:block">Sent live to this node's current process if it's connected right now &mdash; not
      saved here, and not retried if it isn't connected. Leave a field blank to not touch it.</p>
    <label>device name override<input id="pushDeviceName" type="text"></label>
    <label>serial override<input id="pushSerial" type="text"></label>
    <label><input id="pushExitNode" type="checkbox" style="width:auto;margin-top:0"> apply exit-node NAT now (needs -manage-nat on that host)</label>
    <label>relay URLs, one per line &mdash; <span style="color:#a33">changing this can strand the node</span>, leave empty to not change
      <textarea id="pushRelayURLs" rows="2" style="width:100%"></textarea></label>
    <div style="margin-top:.5rem">
      <button onclick="pushConfigNow()">push now</button>
    </div>
    <div id="pushConfigResult" class="hint" style="display:none"></div>
  </div>
</div>

<div id="nodeAdd" class="view">
  <h2>Add node</h2>
  <p class="hint" style="display:block">Reserves a name and an address and downloads the settings file for the new
    device, encrypted with the account's password. Import it in the oneq app and type that password. The device takes
    the reserved address when it first connects under this name. The account's password is not changed.</p>
  <label>name<input id="addName" type="text"></label>
  <label>owner (account)<select id="addOwner"></select></label>
  <label>IP (empty = first free)<input id="addIP" type="text"></label>
  <label>the account's password<input id="addPw" type="password" autocomplete="off"></label>
  <div style="margin-top:1rem">
    <button onclick="doAdd()">Add and download</button>
    <button onclick="refresh()">Close</button>
  </div>
  <div id="addErr" class="err"></div>
</div>

<div id="nodeExport" class="view">
  <h2>Export node for client install</h2>
  <div id="exportId" style="font-size:.8rem;color:#777"></div>
  <p style="font-size:.85rem;color:#555">Sets a brand new account password for this node and bundles it with its relay/community
    settings into a file the client can import. The file itself is encrypted with the second passphrase below —
    decrypt it first with the decrypt-export tool before importing.</p>
  <label>new account password (min 8 chars)<input id="exportAccountPw" type="password"></label>
  <label>export passphrase (min 8 chars, only to open the file)<input id="exportPassphrase" type="password"></label>
  <div style="margin-top:1rem">
    <button onclick="doExport()">Download encrypted</button>
    <button onclick="closeViews()">Close</button>
  </div>
  <div id="exportErr" class="err"></div>
</div>

<script>
let token = null;
let commCache = {}; // comm name -> last /admin/api/c/{comm} response, for the edit/export views
async function login() {
  document.getElementById('err').textContent = '';
  const pw = document.getElementById('pw').value;
  const r = await fetch('/admin/api/login', {method: 'POST', headers: {'Content-Type': 'application/json'},
    body: JSON.stringify({password: pw, totp: document.getElementById('totp').value.trim()})});
  if (!r.ok) { document.getElementById('err').textContent = await r.text(); return; }
  const d = await r.json();
  loggedIn(d.token);
}
function loggedIn(t) {
  token = t;
  document.getElementById('login').style.display = 'none';
  document.getElementById('overview').style.display = 'block';
  refresh();
}
async function loginApproval() {
  const err = document.getElementById('err'), state = document.getElementById('approvalState'), btn = document.getElementById('approvalBtn');
  err.textContent = '';
  const r = await fetch('/admin/api/approval', {method: 'POST'});
  if (!r.ok) { err.textContent = await r.text(); return; }
  const q = await r.json();
  btn.disabled = true;
  state.style.display = 'block';
  state.textContent = 'Waiting: confirm the login in oneq on one of your devices.';
  const end = Date.now() + q.expires_in * 1000;
  let result = 'expired';
  while (Date.now() < end) {
    await new Promise(done => setTimeout(done, 1500));
    const s = await fetch('/admin/api/approval/status', {method: 'POST', headers: {'Content-Type': 'application/json'},
      body: JSON.stringify({id: q.id, secret: q.secret})});
    if (!s.ok) continue;
    const d = await s.json();
    if (d.state === 'approved') { loggedIn(d.token); return; }
    if (d.state !== 'pending') { result = d.state; break; }
  }
  btn.disabled = false;
  state.style.display = 'none';
  err.textContent = result === 'denied' ? 'The login was refused on a device.' : 'No device answered in time.';
}
fetch('/admin/api/methods').then(r => r.json()).then(m => {
  document.getElementById('approvalBox').style.display = m.approval ? 'block' : 'none';
  document.getElementById('passwordBox').style.display = m.password ? 'block' : 'none';
});
function logout() { token = null; location.reload(); }
function authHeaders(json) {
  const h = {Authorization: 'Bearer ' + token};
  if (json) h['Content-Type'] = 'application/json';
  return h;
}
async function refresh() {
  closeViews();
  const r = await fetch('/admin/api/overview', {headers: authHeaders()});
  if (!r.ok) { logout(); return; }
  const d = await r.json();
  const el = document.getElementById('comms');
  el.innerHTML = '';
  for (const c0 of d.communities) {
    const cr = await fetch('/admin/api/c/' + c0.name, {headers: authHeaders()});
    const c = cr.ok ? await cr.json() : c0;
    commCache[c.name] = c;
    const h = document.createElement('h2');
    h.textContent = c.name + ' (' + c.subnet + ')';
    el.appendChild(h);
    const t = document.createElement('table');
    t.innerHTML = '<tr><th>node</th><th>ip</th><th>mac</th><th>name</th><th>owner</th><th>status</th><th></th></tr>';
    for (const n of (c.nodes || []).filter(n => !n.pending)) {
      const tr = document.createElement('tr');
      tr.innerHTML = '<td>' + n.id.slice(0, 8) + '</td><td>' + n.ip + '</td><td>' + n.mac + '</td><td>' +
        (n.name || '') + '</td><td>' + (n.owner || '') + (n.exit_node ? ' (exit)' : '') + '</td><td class="' +
        (n.online ? 'online">online' : 'offline">offline') + '</td><td></td>';
      const actions = tr.lastElementChild;
      const edit = document.createElement('button');
      edit.textContent = 'edit';
      edit.onclick = () => openEdit(c.name, n.id);
      actions.appendChild(edit);
      const dl = document.createElement('button');
      dl.textContent = 'download';
      dl.onclick = () => openExport(c.name, n.id);
      actions.appendChild(dl);
      const del = document.createElement('button');
      del.textContent = 'delete';
      del.onclick = () => delNode(c.name, n.id);
      actions.appendChild(del);
      t.appendChild(tr);
    }
    for (const res of (c.reservations || [])) {
      const tr = document.createElement('tr');
      tr.innerHTML = '<td>&mdash;</td><td>' + res.ip + '</td><td></td><td>' + res.name + '</td><td>' + res.owner +
        '</td><td class="offline">waiting</td><td></td>';
      const del = document.createElement('button');
      del.textContent = 'delete';
      del.onclick = async () => {
        await fetch('/admin/api/c/' + c.name + '/reservations/' + encodeURIComponent(res.name), {method: 'DELETE', headers: authHeaders()});
        refresh();
      };
      tr.lastElementChild.appendChild(del);
      t.appendChild(tr);
    }
    el.appendChild(t);
    const add = document.createElement('button');
    add.textContent = 'add node';
    add.onclick = () => openAdd(c.name);
    el.appendChild(add);
    renderUsers(c, el);
    renderPending(c, el);
  }
}
// renderUsers lists the community's accounts (handleAdminComm's "users", already backed by
// handleAdminUserAdd/Edit/Del — those existed server-side since before this page had any UI for
// them) with inline edit (role/max-nodes/disabled/password) and an add-user form. Built with
// createElement/textContent throughout, not innerHTML string interpolation like the nodes table
// above: usernames are admin-chosen, but kept this way so this section stays safe by construction.
function renderUsers(c, el) {
  const h = document.createElement('h3');
  h.textContent = 'Users (' + c.name + ')';
  el.appendChild(h);
  const t = document.createElement('table');
  const head = document.createElement('tr');
  for (const label of ['user', 'role', 'max nodes', 'nodes', 'disabled', '']) {
    const th = document.createElement('th');
    th.textContent = label;
    head.appendChild(th);
  }
  t.appendChild(head);
  for (const u of (c.users || [])) t.appendChild(userRow(c, u));
  el.appendChild(t);
  el.appendChild(addUserForm(c));
}
function userRow(c, u) {
  const tr = document.createElement('tr');
  const cells = [u.user, u.role, String(u.max_nodes), String(u.nodes), u.disabled ? 'yes' : ''];
  for (const v of cells) {
    const td = document.createElement('td');
    td.textContent = v;
    tr.appendChild(td);
  }
  const actions = document.createElement('td');
  tr.appendChild(actions);
  const edit = document.createElement('button');
  edit.textContent = 'edit';
  edit.onclick = () => startUserEdit(c.name, u, tr);
  actions.appendChild(edit);
  const del = document.createElement('button');
  del.textContent = 'delete';
  del.onclick = () => deleteUser(c.name, u.user, tr);
  actions.appendChild(del);
  return tr;
}
function startUserEdit(comm, u, tr) {
  tr.innerHTML = '';
  const tdUser = document.createElement('td');
  tdUser.textContent = u.user;
  const tdRole = document.createElement('td');
  const roleSel = document.createElement('select');
  roleSel.appendChild(new Option('user', 'user'));
  roleSel.appendChild(new Option('admin', 'admin'));
  roleSel.value = u.role;
  tdRole.appendChild(roleSel);
  const tdMax = document.createElement('td');
  const maxInput = document.createElement('input');
  maxInput.type = 'text';
  maxInput.style.width = '4rem';
  maxInput.value = String(u.max_nodes);
  tdMax.appendChild(maxInput);
  const tdNodes = document.createElement('td');
  tdNodes.textContent = String(u.nodes);
  const tdDis = document.createElement('td');
  const disCheck = document.createElement('input');
  disCheck.type = 'checkbox';
  disCheck.style.width = 'auto';
  disCheck.checked = u.disabled;
  tdDis.appendChild(disCheck);
  const actions = document.createElement('td');
  const pwInput = document.createElement('input');
  pwInput.type = 'password';
  pwInput.placeholder = 'new password (optional)';
  pwInput.style.width = '9rem';
  const save = document.createElement('button');
  save.textContent = 'save';
  const cancel = document.createElement('button');
  cancel.textContent = 'cancel';
  cancel.onclick = () => refresh();
  const err = document.createElement('div');
  err.className = 'err';
  save.onclick = () => saveUserEdit(comm, u.user, roleSel.value, maxInput.value, disCheck.checked, pwInput.value, err);
  actions.append(pwInput, save, cancel, err);
  tr.append(tdUser, tdRole, tdMax, tdNodes, tdDis, actions);
}
async function saveUserEdit(comm, user, role, maxNodesStr, disabled, password, errEl) {
  errEl.textContent = '';
  const body = {role, disabled};
  const maxNodes = parseInt(maxNodesStr, 10);
  if (!isNaN(maxNodes)) body.max_nodes = maxNodes;
  if (password) body.password = password;
  const r = await fetch('/admin/api/c/' + comm + '/users/' + encodeURIComponent(user),
    {method: 'PUT', headers: authHeaders(true), body: JSON.stringify(body)});
  if (!r.ok) { errEl.textContent = await r.text(); return; }
  await refresh();
}
async function deleteUser(comm, user, tr) {
  const r = await fetch('/admin/api/c/' + comm + '/users/' + encodeURIComponent(user), {method: 'DELETE', headers: authHeaders()});
  if (!r.ok) {
    const err = document.createElement('div');
    err.className = 'err';
    err.textContent = await r.text();
    tr.appendChild(document.createElement('td')).appendChild(err);
    return;
  }
  await refresh();
}
function addUserForm(c) {
  const div = document.createElement('div');
  div.style.marginTop = '.6rem';
  const user = document.createElement('input');
  user.type = 'text';
  user.placeholder = 'username';
  const pw = document.createElement('input');
  pw.type = 'password';
  pw.placeholder = 'password (min 8 chars)';
  const role = document.createElement('select');
  role.appendChild(new Option('user', 'user'));
  role.appendChild(new Option('admin', 'admin'));
  const max = document.createElement('input');
  max.type = 'text';
  max.placeholder = 'max nodes (5)';
  max.style.width = '6rem';
  const add = document.createElement('button');
  add.textContent = 'add user';
  const err = document.createElement('div');
  err.className = 'err';
  add.onclick = async () => {
    err.textContent = '';
    const body = {user: user.value.trim(), password: pw.value, role: role.value};
    const maxVal = parseInt(max.value, 10);
    if (!isNaN(maxVal)) body.max_nodes = maxVal;
    const r = await fetch('/admin/api/c/' + c.name + '/users',
      {method: 'POST', headers: authHeaders(true), body: JSON.stringify(body)});
    if (!r.ok) { err.textContent = await r.text(); return; }
    user.value = ''; pw.value = ''; max.value = '';
    await refresh();
  };
  div.append(user, pw, role, max, add, err);
  return div;
}
// renderPending shows nodes.go's handleAnnounce rows: never logged in, proved only by key
// possession, waiting for an operator to pick an account for them (handleAdminApprovePending) or
// reject them (plain node delete — a pending row isn't special to that endpoint).
function renderPending(c, el) {
  const pending = (c.nodes || []).filter(n => n.pending);
  if (pending.length === 0) return;
  const h = document.createElement('h3');
  h.textContent = 'Pending enrollment (' + c.name + ')';
  el.appendChild(h);
  const t = document.createElement('table');
  t.innerHTML = '<tr><th>node</th><th>device name</th><th>serial</th><th>exit?</th><th>routable nets</th><th>owner / name to assign</th><th></th></tr>';
  for (const n of pending) {
    // Built with createElement/textContent, not innerHTML: device_name/serial/routable_nets are
    // self-reported by the node itself before any login (nodes.go's handleAnnounce, proved only by
    // key possession) — an attacker who can reach the relay controls these strings, so they must
    // never be concatenated into HTML.
    const tr = document.createElement('tr');
    tr.className = 'pending';
    const tdId = document.createElement('td');
    tdId.textContent = n.id.slice(0, 8);
    const tdDev = document.createElement('td');
    tdDev.textContent = n.device_name || '';
    const tdSerial = document.createElement('td');
    tdSerial.textContent = n.serial || '';
    const tdExit = document.createElement('td');
    tdExit.textContent = n.exit_capable ? 'yes' : 'no';
    const tdNets = document.createElement('td');
    tdNets.textContent = (n.routable_nets || []).join(', ');
    const fields = document.createElement('td');
    fields.className = 'pending-fields';
    const actions = document.createElement('td');
    tr.append(tdId, tdDev, tdSerial, tdExit, tdNets, fields, actions);
    const owner = document.createElement('select');
    owner.appendChild(new Option('pick owner…', ''));
    for (const u of (c.users || [])) owner.appendChild(new Option(u.user, u.user));
    fields.appendChild(owner);
    const name = document.createElement('input');
    name.type = 'text';
    name.placeholder = 'node name';
    // the self-reported device name often has spaces/punctuation a node name may not (nameRe);
    // suggest a sanitized version but let the operator fix it before it blocks approval
    name.value = (n.device_name || '').replace(/[^A-Za-z0-9_.@-]+/g, '-').replace(/^-+|-+$/g, '').slice(0, 64);
    fields.appendChild(name);
    const errSpan = document.createElement('div');
    errSpan.className = 'err';
    fields.appendChild(errSpan);
    const approve = document.createElement('button');
    approve.textContent = 'approve';
    approve.onclick = () => approvePending(c.name, n.id, owner.value, name.value, errSpan);
    actions.appendChild(approve);
    const reject = document.createElement('button');
    reject.textContent = 'reject';
    reject.onclick = () => delNode(c.name, n.id);
    actions.appendChild(reject);
    t.appendChild(tr);
  }
  el.appendChild(t);
}
async function approvePending(comm, id, owner, name, errEl) {
  errEl.textContent = '';
  if (!owner) { errEl.textContent = 'pick an account to own this node'; return; }
  const r = await fetch('/admin/api/c/' + comm + '/nodes/' + id + '/approve',
    {method: 'POST', headers: authHeaders(true), body: JSON.stringify({owner, name})});
  if (!r.ok) { errEl.textContent = await r.text(); return; }
  await refresh();
}
let addingTo = null;
function openAdd(comm) {
  addingTo = comm;
  closeViews();
  document.getElementById('overview').style.display = 'none';
  document.getElementById('nodeAdd').style.display = 'block';
  for (const id of ['addName', 'addIP', 'addPw']) document.getElementById(id).value = '';
  document.getElementById('addErr').textContent = '';
  const sel = document.getElementById('addOwner');
  sel.innerHTML = '';
  for (const u of (commCache[comm].users || [])) sel.appendChild(new Option(u.user, u.user));
}
async function doAdd() {
  const errEl = document.getElementById('addErr');
  errEl.textContent = '';
  const name = document.getElementById('addName').value.trim();
  const r = await fetch('/admin/api/c/' + addingTo + '/nodes', {method: 'POST', headers: authHeaders(true), body: JSON.stringify({
    name: name,
    owner: document.getElementById('addOwner').value,
    ip: document.getElementById('addIP').value.trim(),
    account_password: document.getElementById('addPw').value,
  })});
  if (!r.ok) { errEl.textContent = await r.text(); return; }
  const url = URL.createObjectURL(await r.blob());
  const a = document.createElement('a');
  a.href = url;
  a.download = 'oneq-settings-' + name + '.enc.json';
  a.click();
  URL.revokeObjectURL(url);
  await refresh();
}
function closeViews() {
  document.getElementById('nodeAdd').style.display = 'none';
  document.getElementById('nodeEdit').style.display = 'none';
  document.getElementById('nodeExport').style.display = 'none';
  document.getElementById('overview').style.display = 'block';
}
async function delNode(comm, id) {
  await fetch('/admin/api/c/' + comm + '/nodes/' + id, {method: 'DELETE', headers: authHeaders()});
  refresh();
}

let editing = null; // {comm, id}
function findNode(comm, id) {
  const c = commCache[comm];
  return c && (c.nodes || []).find(n => n.id === id);
}
function openEdit(comm, id) {
  const n = findNode(comm, id);
  if (!n) return;
  editing = {comm, id};
  document.getElementById('overview').style.display = 'none';
  document.getElementById('nodeExport').style.display = 'none';
  document.getElementById('nodeEdit').style.display = 'block';
  document.getElementById('editErr').textContent = '';
  document.getElementById('editId').textContent = id;
  document.getElementById('editName').value = n.name || '';
  const ownerSel = document.getElementById('editOwner');
  ownerSel.innerHTML = '';
  for (const u of (commCache[comm].users || [])) ownerSel.appendChild(new Option(u.user, u.user));
  ownerSel.value = n.owner || '';
  document.getElementById('editIP').value = n.ip || '';
  document.getElementById('editMAC').value = n.mac || '';
  document.getElementById('editExit').checked = !!n.exit_node;
  renderExitHint(n);
  renderRoutes(comm, id);
  renderRoutesHint(comm, n);
  document.getElementById('pushDeviceName').value = '';
  document.getElementById('pushSerial').value = '';
  document.getElementById('pushExitNode').checked = false;
  document.getElementById('pushRelayURLs').value = '';
  const pr = document.getElementById('pushConfigResult');
  pr.textContent = '';
  pr.style.display = 'none';
}
// renderExitHint/renderRoutesHint surface nodes.go's handleAnnounce self-report (device_name,
// exit_capable, routable_nets — never logged in, proved only by key possession) next to the
// operator's own exit-node/routes controls: informational and suggestion only, not an enforced
// policy — the operator still has the final say, same as everywhere else on this page.
function renderExitHint(n) {
  const el = document.getElementById('editExitHint');
  if (!n.device_name && !n.serial && n.exit_capable === undefined) { el.style.display = 'none'; return; }
  let text = 'self-reported: ' + (n.exit_capable ? 'this device says it CAN be an exit node' : 'this device has not reported exit capability');
  if (n.device_name) text += ' — device name "' + n.device_name + '"';
  if (n.serial) text += ', serial ' + n.serial;
  el.textContent = text;
  el.style.display = 'block';
}
function renderRoutesHint(comm, n) {
  const el = document.getElementById('editRoutesHint');
  const already = new Set((commCache[comm].routes || []).filter(rt => rt.via === n.id).map(rt => rt.cidr));
  const suggestions = (n.routable_nets || []).filter(cidr => !already.has(cidr));
  if (suggestions.length === 0) { el.style.display = 'none'; return; }
  el.innerHTML = '';
  const label = document.createElement('div');
  label.textContent = 'this device self-reports it could also route:';
  el.appendChild(label);
  for (const cidr of suggestions) {
    const b = document.createElement('button');
    b.textContent = 'add ' + cidr;
    b.onclick = () => { document.getElementById('newRouteCIDR').value = cidr; addRoute(); };
    el.appendChild(b);
  }
  el.style.display = 'block';
}
function renderRoutes(comm, id) {
  const c = commCache[comm];
  const list = document.getElementById('editRoutes');
  list.innerHTML = '';
  for (const rt of (c.routes || []).filter(rt => rt.via === id)) {
    const row = document.createElement('div');
    row.className = 'route-row';
    const span = document.createElement('span');
    span.textContent = rt.cidr + ' (prio ' + rt.prio + ')';
    row.appendChild(span);
    const rm = document.createElement('button');
    rm.textContent = 'remove';
    rm.onclick = () => delRoute(comm, id, rt.cidr);
    row.appendChild(rm);
    list.appendChild(row);
  }
}
async function saveEdit() {
  const errEl = document.getElementById('editErr');
  errEl.textContent = '';
  const body = {
    name: document.getElementById('editName').value,
    owner: document.getElementById('editOwner').value,
    ip: document.getElementById('editIP').value,
    mac: document.getElementById('editMAC').value,
  };
  const r = await fetch('/admin/api/c/' + editing.comm + '/nodes/' + editing.id,
    {method: 'PUT', headers: authHeaders(true), body: JSON.stringify(body)});
  if (!r.ok) { errEl.textContent = await r.text(); return; }
  await refresh();
}
async function pushConfigNow() {
  const resEl = document.getElementById('pushConfigResult');
  resEl.style.display = 'block';
  resEl.textContent = 'sending...';
  const body = {};
  const dn = document.getElementById('pushDeviceName').value.trim();
  const sn = document.getElementById('pushSerial').value.trim();
  if (dn !== '') body.device_name = dn;
  if (sn !== '') body.serial = sn;
  if (document.getElementById('pushExitNode').checked) body.exit_node = true;
  const urlsRaw = document.getElementById('pushRelayURLs').value.trim();
  if (urlsRaw !== '') body.relay_urls = urlsRaw.split('\n').map(s => s.trim()).filter(s => s !== '');
  if (Object.keys(body).length === 0) { resEl.textContent = 'nothing to push — fill in at least one field'; return; }
  const r = await fetch('/admin/api/c/' + editing.comm + '/nodes/' + editing.id + '/push-config',
    {method: 'POST', headers: authHeaders(true), body: JSON.stringify(body)});
  if (!r.ok) { resEl.textContent = 'error: ' + await r.text(); return; }
  const d = await r.json();
  resEl.textContent = d.sent ? 'sent — delivered to the node\'s live connection' : 'not sent: this node has no live control connection right now';
}
async function toggleExit() {
  const enabled = document.getElementById('editExit').checked;
  const url = '/admin/api/c/' + editing.comm + '/exit-node/' + editing.id;
  const r = await fetch(url, {method: enabled ? 'PUT' : 'DELETE', headers: authHeaders()});
  if (!r.ok) { document.getElementById('editErr').textContent = await r.text(); document.getElementById('editExit').checked = !enabled; return; }
  const c = commCache[editing.comm];
  const n = findNode(editing.comm, editing.id);
  if (n) n.exit_node = enabled;
}
async function addRoute() {
  const errEl = document.getElementById('editErr');
  errEl.textContent = '';
  const cidr = document.getElementById('newRouteCIDR').value.trim();
  const prioStr = document.getElementById('newRoutePrio').value.trim();
  if (!cidr.includes('/')) { errEl.textContent = 'use a.b.c.d/prefix, e.g. 192.168.16.0/24'; return; }
  const key = cidr.replace('/', '_');
  const body = {via: editing.id};
  if (prioStr !== '') body.prio = parseInt(prioStr, 10);
  const r = await fetch('/admin/api/c/' + editing.comm + '/routes/' + key,
    {method: 'PUT', headers: authHeaders(true), body: JSON.stringify(body)});
  if (!r.ok) { errEl.textContent = await r.text(); return; }
  document.getElementById('newRouteCIDR').value = '';
  document.getElementById('newRoutePrio').value = '';
  await reloadComm(editing.comm);
  renderRoutes(editing.comm, editing.id);
  const n = findNode(editing.comm, editing.id);
  if (n) renderRoutesHint(editing.comm, n);
}
async function delRoute(comm, id, cidr) {
  const key = cidr.replace('/', '_');
  await fetch('/admin/api/c/' + comm + '/routes/' + key + '?via=' + id, {method: 'DELETE', headers: authHeaders()});
  await reloadComm(comm);
  renderRoutes(comm, id);
  const n = findNode(comm, id);
  if (n) renderRoutesHint(comm, n);
}
async function reloadComm(comm) {
  const r = await fetch('/admin/api/c/' + comm, {headers: authHeaders()});
  if (r.ok) commCache[comm] = await r.json();
}

function openExport(comm, id) {
  editing = {comm, id};
  document.getElementById('overview').style.display = 'none';
  document.getElementById('nodeEdit').style.display = 'none';
  document.getElementById('nodeExport').style.display = 'block';
  document.getElementById('exportErr').textContent = '';
  document.getElementById('exportAccountPw').value = '';
  document.getElementById('exportPassphrase').value = '';
  document.getElementById('exportId').textContent = id;
}
async function doExport() {
  const errEl = document.getElementById('exportErr');
  errEl.textContent = '';
  const body = {
    account_password: document.getElementById('exportAccountPw').value,
    export_passphrase: document.getElementById('exportPassphrase').value,
  };
  const r = await fetch('/admin/api/c/' + editing.comm + '/nodes/' + editing.id + '/export',
    {method: 'POST', headers: authHeaders(true), body: JSON.stringify(body)});
  if (!r.ok) { errEl.textContent = await r.text(); return; }
  const blob = await r.blob();
  const url = URL.createObjectURL(blob);
  const a = document.createElement('a');
  a.href = url;
  a.download = 'oneq-settings-' + editing.id.slice(0, 8) + '.enc.json';
  a.click();
  URL.revokeObjectURL(url);
}
</script>
</body>
</html>
`

func handleAdminPage() http.HandlerFunc {
	return func(w http.ResponseWriter, req *http.Request) {
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		w.Write([]byte(adminHTML))
	}
}
