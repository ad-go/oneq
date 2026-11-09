// Admin page: a single operator password (+ optional TOTP), wire-compatible token format with
// server/oneqadmin.py's make_admin_token/check_admin_token ("a1." + payload + signature, same HMAC
// scheme as the community tokens but its own namespace/payload shape — see admin_test.go for the
// cross-language check). Scope (2026-11-09: now includes community/user CRUD, see
// handleAdminCommAdd etc. below): login, overview, node delete, and community/account management —
// not federation peer management from the page or update checking (the admin page's HTML form for
// the CRUD below also isn't built — see server-go/README.md). Validation mirrors
// oneqadmin.py's h_comm_add/h_comm_edit/h_comm_del/h_user_add/h_user_edit/h_user_del and
// meshdb.py's create_community/update_community/delete_community/add_user/update_user/
// set_password/set_disabled/delete_user.
package main

import (
	"crypto/hmac"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/json"
	"net"
	"net/http"
	"regexp"
	"strings"
	"time"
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
		if cfg.totpSecret != "" {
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
			})
		}
		routes, err := store.ListRoutes(comm)
		if err != nil {
			http.Error(w, "storage error", http.StatusInternalServerError)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(map[string]any{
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
  #overview { display: none; }
</style>
</head>
<body>
<h1>oneq relay admin — Go prototype</h1>
<div id="login">
  <input id="pw" type="password" placeholder="admin password">
  <input id="totp" placeholder="TOTP code (if enabled)" style="width:8em">
  <button onclick="login()">Log in</button>
  <div id="err"></div>
</div>
<div id="overview">
  <button onclick="refresh()">Refresh</button>
  <button onclick="logout()">Log out</button>
  <div id="comms"></div>
</div>
<script>
let token = null;
async function login() {
  document.getElementById('err').textContent = '';
  const pw = document.getElementById('pw').value;
  const totp = document.getElementById('totp').value;
  const r = await fetch('/admin/api/login', {method: 'POST', headers: {'Content-Type': 'application/json'},
    body: JSON.stringify({password: pw, totp: totp})});
  if (!r.ok) { document.getElementById('err').textContent = await r.text(); return; }
  const d = await r.json();
  token = d.token;
  document.getElementById('login').style.display = 'none';
  document.getElementById('overview').style.display = 'block';
  refresh();
}
function logout() { token = null; location.reload(); }
async function refresh() {
  const r = await fetch('/admin/api/overview', {headers: {Authorization: 'Bearer ' + token}});
  if (!r.ok) { logout(); return; }
  const d = await r.json();
  const el = document.getElementById('comms');
  el.innerHTML = '';
  for (const c of d.communities) {
    const h = document.createElement('h2');
    h.textContent = c.name + ' (' + c.subnet + ')';
    el.appendChild(h);
    const t = document.createElement('table');
    t.innerHTML = '<tr><th>node</th><th>ip</th><th>mac</th><th>name</th><th>status</th><th></th></tr>';
    for (const n of c.nodes) {
      const tr = document.createElement('tr');
      tr.innerHTML = '<td>' + n.id.slice(0, 8) + '</td><td>' + n.ip + '</td><td>' + n.mac + '</td><td>' +
        (n.name || '') + '</td><td class="' + (n.online ? 'online">online' : 'offline">offline') + '</td><td></td>';
      const del = document.createElement('button');
      del.textContent = 'delete';
      del.onclick = () => delNode(c.name, n.id);
      tr.lastElementChild.appendChild(del);
      t.appendChild(tr);
    }
    el.appendChild(t);
  }
}
async function delNode(comm, id) {
  await fetch('/admin/api/c/' + comm + '/nodes/' + id, {method: 'DELETE', headers: {Authorization: 'Bearer ' + token}});
  refresh();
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
