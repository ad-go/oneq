// Admin page: a single operator password (+ optional TOTP), wire-compatible token format with
// server/oneqadmin.py's make_admin_token/check_admin_token ("a1." + payload + signature, same HMAC
// scheme as the community tokens but its own namespace/payload shape — see admin_test.go for the
// cross-language check). Scope: login + an overview of connected nodes with delete, not the full
// admin surface (community/user CRUD, federation peer management, update checking) — see the route
// list in oneqadmin.py's docstring for everything still missing.
package main

import (
	"crypto/hmac"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/json"
	"net/http"
	"strings"
	"time"
)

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
