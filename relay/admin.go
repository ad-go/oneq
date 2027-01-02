// Admin page: a single operator password (+ optional TOTP), wire-compatible token format with
// server/oneqadmin.py's make_admin_token/check_admin_token ("a1." + payload + signature, same HMAC
// scheme as the community tokens but its own namespace/payload shape — see admin_test.go for the
// cross-language check). Scope: login, overview, node delete, community/user CRUD (see
// handleAdminCommAdd etc. below), and a Users section (add/edit/delete, with owner pickers on node
// edit/approve as dropdowns), community add/edit/delete — not federation peer management, which
// stays API-only (see relay/README.md). The page itself is in static/. Validation mirrors oneqadmin.py's
// h_comm_add/h_comm_edit/h_comm_del/h_user_add/h_user_edit/h_user_del and meshdb.py's
// create_community/update_community/delete_community/add_user/update_user/set_password/
// set_disabled/delete_user.
package main

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"crypto/subtle"
	"os"
	"path/filepath"
	"log"
	"encoding/base64"
	"embed"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"regexp"
	"slices"
	"strings"
	"time"

	"oneqrelay/exportcrypto"

	"rsc.io/qr"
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
	user       string
	password   string
	totpSecret string // empty = no second factor required
	secret     []byte
	// where the first accepted code is recorded; empty = the secret is never shown (given by -admin-totp-secret)
	enrollFile string
	store      *Store // community accounts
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

// enrollMarker names the file in dir that records the enrollment. If dir cannot be written the answer is
// empty, which keeps the secret hidden: an offer that can never be recorded would never end.
func enrollMarker(dir string) string {
	probe, err := os.CreateTemp(dir, ".enroll-probe-*")
	if err != nil {
		log.Printf("admin TOTP: %s is not writable, the QR code is not offered: %v", dir, err)
		return ""
	}
	probe.Close()
	os.Remove(probe.Name())
	return filepath.Join(dir, "admin-totp.enrolled")
}

// enrolled reports that a code made from this secret was accepted before, so the secret is not shown again.
// The file holds a hash of the secret: a new secret is offered anew.
func (cfg *adminConfig) enrolled() bool {
	if cfg.enrollFile == "" {
		return true
	}
	raw, err := os.ReadFile(cfg.enrollFile)
	return err == nil && strings.TrimSpace(string(raw)) == secretFingerprint(cfg.totpSecret)
}

func secretFingerprint(secret string) string {
	sum := sha256.Sum256([]byte("oneq-totp-enrolled:" + secret))
	return hex.EncodeToString(sum[:])
}

// enrollment is what the second login step shows until the first accepted code: the secret as a QR code
// and as text. Only someone who already gave the right name and password gets it.
func enrollment(secret, account, host string) (map[string]any, error) {
	code, err := qr.Encode(totpOtpauthURI(secret, account+"@"+host, "oneq relay"), qr.M)
	if err != nil {
		return nil, err
	}
	code.Scale = 5
	return map[string]any{"qr": "data:image/png;base64," + base64.StdEncoding.EncodeToString(code.PNG()), "secret": secret}, nil
}

// handleAdminLogin is asked twice when a code is needed: with name and password, answered by
// {"totp_required": true} (plus the enrollment, the first time), then again with the code. Nothing is kept
// between the two. With a community in the body it is a community account (admin_scope.go).
func handleAdminLogin(cfg *adminConfig, guard *loginGuard) http.HandlerFunc {
	return func(w http.ResponseWriter, req *http.Request) {
		var body struct{ Community, Username, Password, Totp string }
		if err := json.NewDecoder(req.Body).Decode(&body); err != nil {
			http.Error(w, "bad json", http.StatusBadRequest)
			return
		}
		// a community account, or an administrator account with no community
		if body.Community != "" || (body.Username != cfg.user && cfg.store != nil) {
			communityLogin(cfg, guard, w, req, body.Community, body.Username, body.Password, body.Totp)
			return
		}
		ip := clientIP(req)
		key := "admin-ip:" + ip
		if wait := guard.blocked(key); wait > 0 {
			http.Error(w, "too many failures, retry later", http.StatusTooManyRequests)
			return
		}
		userOK := subtle.ConstantTimeCompare([]byte(body.Username), []byte(cfg.user))
		passOK := subtle.ConstantTimeCompare([]byte(body.Password), []byte(cfg.password))
		if cfg.password == "" || userOK&passOK != 1 {
			guard.failure(key)
			http.Error(w, "invalid credentials", http.StatusUnauthorized)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("Cache-Control", "no-store")
		if cfg.totpSecret != "" && !directAccess(req) {
			if body.Totp == "" {
				out := map[string]any{}
				if !cfg.enrolled() {
					var err error
					if out, err = enrollment(cfg.totpSecret, cfg.user, req.Host); err != nil {
						http.Error(w, "cannot make the QR code", http.StatusInternalServerError)
						return
					}
				}
				out["totp_required"] = true
				json.NewEncoder(w).Encode(out)
				return
			}
			if totpMatch(cfg.totpSecret, body.Totp, time.Now(), -1) < 0 {
				guard.failure(key)
				http.Error(w, "invalid TOTP code", http.StatusUnauthorized)
				return
			}
			if !cfg.enrolled() {
				if err := os.WriteFile(cfg.enrollFile, []byte(secretFingerprint(cfg.totpSecret)+"\n"), 0o600); err != nil {
					log.Printf("admin TOTP: cannot record the enrollment, the QR code stays on offer: %v", err)
				}
			}
		}
		guard.success(key)
		tok := makeAdminToken(cfg.secret, time.Now())
		json.NewEncoder(w).Encode(map[string]any{"token": tok, "expires_in": int(adminTokenTTL.Seconds())})
	}
}

func requireAdmin(cfg *adminConfig, next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, req *http.Request) {
		auth := req.Header.Get("Authorization")
		if !strings.HasPrefix(auth, "Bearer ") || !isRelayAdmin(cfg, strings.TrimSpace(auth[7:])) {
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
			if scope := scopeFrom(req); scope.Comm != "" && scope.Comm != c.Name {
				continue
			}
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
// import settings file, encrypted with that same password (exportcrypto.Encrypt), which is what a
// client asks for when it imports it; the password never leaves the relay in the clear.
func handleAdminExportNode(store *Store, fpm *fedPeerManager) http.HandlerFunc {
	return func(w http.ResponseWriter, req *http.Request) {
		comm, nid := req.PathValue("comm"), req.PathValue("nid")
		var body struct {
			AccountPassword string `json:"account_password"`
		}
		if err := json.NewDecoder(req.Body).Decode(&body); err != nil {
			http.Error(w, "bad request", http.StatusBadRequest)
			return
		}
		if len(body.AccountPassword) < 8 {
			http.Error(w, "account password must have at least 8 characters", http.StatusBadRequest)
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
		envelope, err := exportcrypto.Encrypt(body.AccountPassword, plaintext)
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
		if !nameRe.MatchString(body.Name) || body.Name == "." || body.Name == ".." {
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

// protected: communities this relay cannot do without — the -community one is created again at every
// start, and deleting an approver's community would lock the operator out.
func handleAdminCommDel(store *Store, protected ...string) http.HandlerFunc {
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
		if slices.Contains(protected, comm) {
			http.Error(w, "this relay is configured with this community: it cannot be deleted", http.StatusConflict)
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
// The same handlers serve /admin/api/admins, where the community is empty.

func handleAdminRelayAdmins(store *Store) http.HandlerFunc {
	return func(w http.ResponseWriter, req *http.Request) {
		list, err := store.ListUsers("")
		if err != nil {
			http.Error(w, "storage error", http.StatusInternalServerError)
			return
		}
		enrolled, err := store.enrolledUsers("")
		if err != nil {
			http.Error(w, "storage error", http.StatusInternalServerError)
			return
		}
		users := []map[string]any{}
		for _, u := range list {
			users = append(users, map[string]any{"user": u.User, "role": u.Role, "disabled": u.Disabled, "totp": enrolled[u.User]})
		}
		writeJSON(w, map[string]any{"users": users})
	}
}

// reserved: names an account without a community may not take (the configured administrator).
func handleAdminUserAdd(store *Store, reserved ...string) http.HandlerFunc {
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
		if comm == "" { // a relay administrator: no community, so no nodes
			if role != "admin" || slices.Contains(reserved, body.User) {
				http.Error(w, "without a community only another administrator (role admin) can be made", http.StatusBadRequest)
				return
			}
			maxNodes = 0
		} else if body.MaxNodes != nil {
			maxNodes = *body.MaxNodes
		}
		if maxNodes < 0 || maxNodes > 10000 {
			http.Error(w, "bad max_nodes (0-10000)", http.StatusBadRequest)
			return
		}
		if !nameRe.MatchString(body.User) || body.User == "." || body.User == ".." || (role != "user" && role != "admin") || len(body.Password) < 8 {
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

// protected ("community/user", see handleAdminCommDel): the accounts that approve logins to this page can be
// neither disabled nor deleted from it.
func handleAdminUserEdit(store *Store, protected ...string) http.HandlerFunc {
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
		if body.Role != nil && (*body.Role != "user" && *body.Role != "admin" || comm == "" && *body.Role != "admin") {
			http.Error(w, "bad role", http.StatusBadRequest)
			return
		}
		if body.MaxNodes != nil && (*body.MaxNodes < 0 || *body.MaxNodes > 10000) {
			http.Error(w, "bad max_nodes (0-10000)", http.StatusBadRequest)
			return
		}
		if body.Disabled != nil && *body.Disabled && slices.Contains(protected, comm+"/"+user) {
			http.Error(w, "this account approves admin logins: it cannot be disabled", http.StatusConflict)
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

func handleAdminUserDel(store *Store, protected ...string) http.HandlerFunc {
	return func(w http.ResponseWriter, req *http.Request) {
		comm, user := req.PathValue("comm"), req.PathValue("user")
		if existing, err := store.GetUser(comm, user); err != nil || existing == nil {
			http.Error(w, "unknown user", http.StatusNotFound)
			return
		}
		if slices.Contains(protected, comm+"/"+user) {
			http.Error(w, "this account approves admin logins: it cannot be deleted", http.StatusConflict)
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
func handleAdminComm(store *Store, reg *registry, protected ...string) http.HandlerFunc {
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
		enrolled, err := store.enrolledUsers(comm)
		if err != nil {
			http.Error(w, "storage error", http.StatusInternalServerError)
			return
		}
		usersOut := make([]map[string]any, 0, len(users))
		for _, u := range users {
			usersOut = append(usersOut, map[string]any{
				"user": u.User, "role": u.Role, "disabled": u.Disabled, "max_nodes": u.MaxNodes, "nodes": u.NumNodes,
				"protected": slices.Contains(protected, comm+"/"+u.User), "totp": enrolled[u.User],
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
			"protected": slices.Contains(protected, comm),
			"name": comm, "subnet": c.Subnet, "mtu": c.MTU, "max_nodes": c.MaxNodes,
			"users": usersOut, "nodes": nodesOut, "routes": routesJSON(routes),
		})
	}
}

// The page is plain files built into the binary (static/): Bootstrap and Bootstrap Icons (MIT, licences next to
// them) plus our own CSS and script. Nothing is loaded from another host, and the Content-Security-Policy
// forbids it, as it forbids inline script.
//
//go:embed static
var adminFiles embed.FS

const adminCSP = "default-src 'none'; script-src 'self'; style-src 'self'; font-src 'self'; img-src 'self' data:; " +
	"connect-src 'self'; base-uri 'none'; form-action 'self'; frame-ancestors 'none'"

func handleAdminPage() http.HandlerFunc {
	page, err := adminFiles.ReadFile("static/index.html")
	if err != nil {
		panic(err)
	}
	return func(w http.ResponseWriter, req *http.Request) {
		h := w.Header()
		h.Set("Content-Type", "text/html; charset=utf-8")
		h.Set("Content-Security-Policy", adminCSP)
		h.Set("X-Content-Type-Options", "nosniff")
		h.Set("Referrer-Policy", "no-referrer")
		h.Set("Cache-Control", "no-store")
		w.Write(page)
	}
}

// handleDevicePage serves /enroll#code, where a setup code's QR leads (the code never reaches the server).
func handleDevicePage() http.HandlerFunc {
	page, err := adminFiles.ReadFile("static/device.html")
	if err != nil {
		panic(err)
	}
	return func(w http.ResponseWriter, req *http.Request) {
		h := w.Header()
		h.Set("Content-Type", "text/html; charset=utf-8")
		h.Set("Content-Security-Policy", adminCSP)
		h.Set("X-Content-Type-Options", "nosniff")
		h.Set("Referrer-Policy", "no-referrer")
		h.Set("Cache-Control", "no-store")
		w.Write(page)
	}
}

func handleAdminStatic() http.Handler {
	files := http.FileServerFS(adminFiles)
	return http.StripPrefix("/admin/", http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		if strings.HasSuffix(req.URL.Path, "/") { // no directory listings
			http.NotFound(w, req)
			return
		}
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.Header().Set("Cache-Control", "no-cache")
		files.ServeHTTP(w, req)
	}))
}
