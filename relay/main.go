// Prototype: the core of oneqrelay reimplemented in Go — the relay datagram loop (see
// server/oneqrelay.py h_relay/route), the node registry (join_node's IP/MAC allocation, verified
// byte-identical to meshdb.py), login/bearer-token auth (wire-compatible with meshdb.py's
// make_token/parse_token/hash_password), TOTP (wire-compatible with oneqtotp.py), rate limiting
// (ports rendezvous_server.Bucket and oneqrelay.LoginGuard), federation between relay instances
// including runtime peer add/remove from the admin page (oneqrelay.py's fed_link/verify_fed,
// fed.go's fedPeerManager), STUN (oneqnat.py's StunServer, RFC 5389+5780), routes/relay-delegation/
// exit-node (routes.go), proof of possession (pop.go), and an admin page with community/user CRUD
// (admin.go) alongside the public /v1/... API's own routes/relay/exit-node endpoints (community-
// token authenticated, requireCommAdmin — see auth.go). See each file's header for exactly what it
// covers and what's still a known gap (NAT reachability probing, update checking, the admin page's
// own HTML forms for routes/relay/exit-node, federation routing instead of flooding).
package main

import (
	"encoding/hex"
	"flag"
	"fmt"
	"log"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"

	"github.com/gorilla/websocket"
)

var upgrader = websocket.Upgrader{
	ReadBufferSize:  4096,
	WriteBufferSize: 4096,
	CheckOrigin:     func(r *http.Request) bool { return true },
}

type registry struct {
	mu    sync.RWMutex
	conns map[string]*safeConn // "comm/nodeid-hex" -> connection
}

func newRegistry() *registry { return &registry{conns: make(map[string]*safeConn)} }

func (r *registry) set(key string, c *safeConn) {
	r.mu.Lock()
	r.conns[key] = c
	r.mu.Unlock()
}

func (r *registry) del(key string, c *safeConn) {
	r.mu.Lock()
	if r.conns[key] == c {
		delete(r.conns, key)
	}
	r.mu.Unlock()
}

func (r *registry) get(key string) *safeConn {
	r.mu.RLock()
	defer r.mu.RUnlock()
	return r.conns[key]
}

func (r *registry) listComm(comm string) []string {
	r.mu.RLock()
	defer r.mu.RUnlock()
	prefix := comm + "/"
	out := []string{}
	for k := range r.conns {
		if len(k) > len(prefix) && k[:len(prefix)] == prefix {
			out = append(out, k[len(prefix):])
		}
	}
	return out
}

// mirrors oneqrelay.py h_relay: GET /v1/relay?comm=X&node=HEX32 (32 hex chars = 16-byte node id)
func handleRelay(reg *registry, fl *fedLinks, auth *authStore) http.HandlerFunc {
	return func(w http.ResponseWriter, req *http.Request) {
		comm := req.URL.Query().Get("comm")
		node := req.URL.Query().Get("node")
		raw, err := hex.DecodeString(node)
		if err != nil || len(raw) != 16 || comm == "" {
			http.Error(w, "bad comm/node", http.StatusBadRequest)
			return
		}
		// mirrors oneqrelay.py h_relay's claims(request, comm): a valid bearer token for this community.
		bearer := req.Header.Get("Authorization")
		if !strings.HasPrefix(bearer, "Bearer ") {
			http.Error(w, "invalid or expired token", http.StatusUnauthorized)
			return
		}
		c := auth.authenticate(strings.TrimSpace(bearer[7:]))
		if c == nil {
			http.Error(w, "invalid or expired token", http.StatusUnauthorized)
			return
		}
		if c.Comm != comm {
			http.Error(w, "token is for another community", http.StatusForbidden)
			return
		}
		ws, err := upgrader.Upgrade(w, req, nil)
		if err != nil {
			log.Printf("upgrade: %v", err)
			return
		}
		conn := &safeConn{ws: ws}
		defer ws.Close()

		key := comm + "/" + node
		if old := reg.get(key); old != nil {
			old.WriteMessage(websocket.CloseMessage, websocket.FormatCloseMessage(4000, "replaced"))
			old.Close()
		}
		reg.set(key, conn)
		defer reg.del(key, conn)
		log.Printf("node %s joined community %s", node[:8], comm)

		src := raw
		pps := newBucket(relayPPS, relayPPS)
		bps := newBucket(relayBPS, relayBPS)
		for {
			mt, data, err := ws.ReadMessage()
			if err != nil {
				break
			}
			if mt != websocket.BinaryMessage || len(data) <= 16 {
				continue
			}
			if !pps.take(1) || !bps.take(float64(len(data))) {
				continue // over the per-connection packet/byte rate: drop, same as RELAY_PPS/RELAY_BPS
			}
			dst := data[:16]
			dstKey := comm + "/" + hex.EncodeToString(dst)
			payload := data[16:]
			if dstConn := reg.get(dstKey); dstConn != nil {
				frame := make([]byte, 0, 16+len(payload))
				frame = append(frame, src...)
				frame = append(frame, payload...)
				_ = dstConn.WriteMessage(websocket.BinaryMessage, frame)
			} else if fl != nil {
				frame := fedFrame(comm, dst, src, payload)
				for _, link := range fl.all() {
					_ = link.WriteMessage(websocket.BinaryMessage, frame)
				}
			}
		}
		log.Printf("node %s left community %s", node[:8], comm)
	}
}


func main() {
	addr := flag.String("addr", ":8088", "listen address")
	origin := flag.String("origin", "", "this relay's federation name, e.g. x (required to accept/dial federation links)")
	secretHex := flag.String("secret-hex", "", "64 hex chars shared with federation peers (overrides the persisted one in the database — use the same value on every federated instance). Never pass a real secret this way: it is visible in the process list; use -secret-file instead for anything but a quick local test.")
	secretFile := flag.String("secret-file", "", "file containing the federation secret, base64 (oneqrelay.py's load_secret format — mode 600, at least 24 bytes decoded); takes precedence over -secret-hex")
	dbPath := flag.String("db", "oneqrelay.db", "SQLite database file (created if missing)")
	masterKeyFile := flag.String("master-key-file", "master.key", "AES-256 key (base64, 0600) that encrypts sensitive values at rest, e.g. the federation secret; generated on first run")
	community := flag.String("community", "oneq/10.10.0.0/24", "comm/subnet to ensure exists at startup, e.g. oneq/10.10.0.0/24")
	seedUser := flag.String("seed-user", "", "comm/user/password/role to create at startup for testing, e.g. oneq/admin/test123/admin")
	stunPort := flag.Int("stun-port", 0, "UDP port for the STUN service (0 = disabled); uses stunPort, stunPort+1 (alt), stunPort+2 (change)")
	flag.StringVar(&adminUser, "admin-user", "admin", "user name asked at the /admin login, with the password")
	flag.StringVar(&downloadURL, "download-url", "https://apt.1q.ro/download/", "where /admin -> Downloads points for the installers (empty: no Downloads button)")
	adminPassword := flag.String("admin-password", "", "enables the admin page at /admin/ (empty = disabled). Never pass a real password this way; use -admin-password-file instead for anything but a quick local test.")
	adminPasswordFile := flag.String("admin-password-file", "", "file containing the admin page password, one line (oneqrelay.py's load_admin_password format: mode 600, at least 12 chars); takes precedence over -admin-password")
	adminTotp := flag.String("admin-totp-secret", "", "base32 TOTP secret required at admin login, in addition to the password (optional). Never pass a real secret this way; use -admin-totp-file instead.")
	adminTotpFile := flag.String("admin-totp-file", "", "oneqtotp.py's TotpStore JSON file ({\"secret\":...}); only the secret field is used here (recovery codes and persisted replay protection aren't ported, see totp.go). Takes precedence over -admin-totp-secret.")
	adminApprovers := flag.String("admin-approvers", "", "community/user accounts, comma separated, whose connected oneq clients may confirm a login to /admin (no password, no code). Anyone holding one of these account passwords can enroll a device that approves.")
	trustedProxy := flag.String("trusted-proxy", "", "addresses or CIDR networks of reverse proxies, comma separated, whose X-Forwarded-For names the client of an admin approval request (loopback is always trusted)")
	requirePoP := flag.Bool("require-pop", false, "every node registration must prove possession of its private key (pop.go)")
	tlsCert := flag.String("tls-cert", "", "PEM certificate file: serves HTTPS (post-quantum-only, see tls.go) instead of plain HTTP when this and -tls-key are both given")
	tlsKey := flag.String("tls-key", "", "PEM private key file matching -tls-cert")
	logFile := flag.String("log-file", "", "append log output to this file instead of stderr — a Windows service has no console to see stderr on")
	installWinService := flag.Bool("install-windows-service", false, "Windows only, needs an elevated/Administrator shell: install this relay as an auto-start Windows service, with the same flags given here minus this one, then exit")
	showVersion := flag.Bool("version", false, "print the version and exit")
	flag.Parse()
	if *showVersion {
		fmt.Println("oneqrelay " + Version)
		return
	}
	if *logFile != "" {
		f, err := os.OpenFile(*logFile, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0644)
		if err != nil {
			log.Fatalf("-log-file: %v", err)
		}
		log.SetOutput(f)
	}
	if *installWinService {
		if err := installWindowsServiceAndExit(); err != nil {
			log.Fatalf("-install-windows-service: %v", err)
		}
		return
	}
	runAsServiceOrForeground(func() { runRelay(addr, origin, secretHex, secretFile, dbPath, masterKeyFile, community,
		seedUser, stunPort, adminPassword, adminPasswordFile, adminTotp, adminTotpFile, adminApprovers, trustedProxy, requirePoP, tlsCert, tlsKey) })
}

// adminUser is the name asked at the /admin login (-admin-user).
var adminUser string

// downloadURL is the directory of the installers (-download-url), made by packaging/make-downloads.sh.
var downloadURL string

func runRelay(addr, origin, secretHex, secretFile, dbPath, masterKeyFile, community, seedUser *string, stunPort *int,
	adminPassword, adminPasswordFile, adminTotp, adminTotpFile, adminApprovers, trustedProxy *string, requirePoP *bool, tlsCert, tlsKey *string) {
	fedPeers := flag.Args() // positional args: base URLs of peer relays to dial out to, e.g. http://127.0.0.1:8089
	log.Printf("oneqrelay %s starting", Version)

	store, err := OpenStore(*dbPath, *masterKeyFile)
	if err != nil {
		log.Fatalf("storage: %v", err)
	}
	defer store.Close()

	commParts := strings.SplitN(*community, "/", 2)
	if len(commParts) != 2 {
		log.Fatal("-community must be comm/subnet, e.g. oneq/10.10.0.0/24")
	}
	if err := store.EnsureCommunity(commParts[0], commParts[1], 1220, 253); err != nil {
		log.Fatalf("community: %v", err)
	}

	var secret []byte
	switch {
	case *secretFile != "":
		secret, err = loadSecretFile(*secretFile) // base64, matching oneqrelay.py's load_secret
		if err != nil {
			log.Fatalf("-secret-file: %v", err)
		}
	case *secretHex != "":
		secret, err = hex.DecodeString(*secretHex)
		if err != nil || len(secret) != 32 {
			log.Fatal("-secret-hex must be 64 hex chars (32 bytes)")
		}
	default:
		secret, err = store.FederationSecret() // persisted (encrypted) in the database — stable across restarts
		if err != nil {
			log.Fatalf("federation secret: %v", err)
		}
	}
	auth := newAuthStore(secret, store)
	if *seedUser != "" {
		p := strings.SplitN(*seedUser, "/", 4)
		if len(p) != 4 {
			log.Fatal("-seed-user must be comm/user/password/role")
		}
		if err := auth.addUser(p[0], p[1], p[2], p[3]); err != nil {
			log.Fatalf("seed user: %v", err)
		}
		log.Printf("seeded user %s/%s (role %s)", p[0], p[1], p[3])
	}

	popSecret := popServerKey(secret) // same shared secret as tokens/federation/admin — see pop.go's header

	var stunCfg *stunInfo
	if *stunPort != 0 {
		stunCfg = &stunInfo{Port: *stunPort, AltPort: *stunPort + 1, ChangePort: *stunPort + 2}
	}

	fl := newFedLinks()
	reg := newRegistry()
	guard := newLoginGuard()
	rl := newHTTPRateLimiter()
	hub := newControlHub()
	mux := http.NewServeMux()
	mux.HandleFunc("POST /v1/login", rateLimited(rl, handleLogin(auth, guard)))
	mux.HandleFunc("GET /v1/health", handleHealth(*origin, len(fedPeers), fl, stunCfg))
	mux.HandleFunc("/v1/relay", handleRelay(reg, fl, auth))
	mux.HandleFunc("PUT /v1/c/{comm}/nodes/{nid}", rateLimited(rl, requireAuth(auth, handlePutNode(store, popSecret, *requirePoP, stunCfg))))
	mux.HandleFunc("GET /v1/c/{comm}/nodes", rateLimited(rl, requireAuth(auth, handleListNodes(store, reg, *origin))))
	mux.HandleFunc("DELETE /v1/c/{comm}/nodes/{nid}", rateLimited(rl, requireAuth(auth, handleDeleteNode(store))))
	mux.HandleFunc("POST /v1/c/{comm}/nodes/{nid}/challenge", rateLimited(rl, requireAuth(auth, handleChallenge(popSecret))))
	// control.go: live push channel to one connected node, PoP-authenticated on top of requireAuth
	// (see control.go's header) — not rate-limited, same reasoning as /v1/relay below (a long-lived
	// WebSocket upgrade, not a request rate limiting is meant to bound).
	mux.HandleFunc("GET /v1/c/{comm}/n/{nid}/control", requireAuth(auth, handleNodeControl(hub, popSecret)))
	// Pre-login enrollment (nodes.go's handleAnnounce header): a node that has never logged in
	// proves possession of its own key and nothing else, so unlike every other /v1 route below,
	// these two are deliberately not behind requireAuth/requireCommAdmin — only rate-limited.
	mux.HandleFunc("POST /v1/c/{comm}/announce/{nid}/challenge", rateLimited(rl, handleChallenge(popSecret)))
	mux.HandleFunc("POST /v1/c/{comm}/announce", rateLimited(rl, handleAnnounce(store, popSecret)))
	mux.HandleFunc("GET /v1/c/{comm}", rateLimited(rl, requireAuth(auth, handleComm(store))))

	mux.HandleFunc("GET /v1/c/{comm}/routes", rateLimited(rl, requireAuth(auth, handleListRoutes(store))))
	mux.HandleFunc("PUT /v1/c/{comm}/routes/{net}", rateLimited(rl, requireCommAdmin(auth, handlePutRoute(store))))
	mux.HandleFunc("DELETE /v1/c/{comm}/routes/{net}", rateLimited(rl, requireCommAdmin(auth, handleDelRoute(store))))
	mux.HandleFunc("GET /v1/c/{comm}/relays", rateLimited(rl, requireAuth(auth, handleListRelays(store, reg))))
	mux.HandleFunc("PUT /v1/c/{comm}/relays/{nid}", rateLimited(rl, requireCommAdmin(auth, handlePutRelay(store))))
	mux.HandleFunc("DELETE /v1/c/{comm}/relays/{nid}", rateLimited(rl, requireCommAdmin(auth, handleDelRelay(store))))
	mux.HandleFunc("PUT /v1/c/{comm}/exit-node/{nid}", rateLimited(rl, requireCommAdmin(auth, handlePutExitNode(store))))
	mux.HandleFunc("DELETE /v1/c/{comm}/exit-node/{nid}", rateLimited(rl, requireCommAdmin(auth, handleDelExitNode(store))))

	if *stunPort != 0 {
		stun, err := startStunServer("0.0.0.0", *stunPort, *stunPort+1, *stunPort+2)
		if err != nil {
			log.Fatalf("stun: %v", err)
		}
		defer stun.close()
		log.Printf("STUN listening on UDP %d (alt %d, change %d)", *stunPort, *stunPort+1, *stunPort+2)
	}

	var fpm *fedPeerManager
	if *origin != "" {
		mux.HandleFunc("/fed/v1/relay", handleFedAccept(*origin, secret, fl, reg))
		fpm = newFedPeerManager(*origin, secret, fl, reg)
		repl, err := NewReplicator(store, *origin)
		if err != nil {
			log.Fatalf("replication: %v", err)
		}
		fpm.repl = repl
		mux.HandleFunc("POST "+replPath, repl.Handler(secret))
		for _, peer := range fedPeers {
			fpm.AddPeer(peer, true)
		}
	}

	adminPasswordResolved := *adminPassword
	if *adminPasswordFile != "" {
		adminPasswordResolved, err = loadAdminPasswordFile(*adminPasswordFile)
		if err != nil {
			log.Fatalf("-admin-password-file: %v", err)
		}
	}
	adminTotpResolved := *adminTotp
	if *adminTotpFile != "" {
		if adminPasswordResolved != "" {
			if err := ensureAdminTOTPFile(*adminTotpFile); err != nil {
				log.Fatalf("-admin-totp-file: %v", err)
			}
		}
		adminTotpResolved, err = loadAdminTOTPFile(*adminTotpFile)
		if err != nil {
			log.Fatalf("-admin-totp-file: %v", err)
		}
	}
	approv := newApprovals(*adminApprovers, popSecret)
	if approv != nil {
		approv.proxies = parseProxies(*trustedProxy)
	}
	if adminPasswordResolved != "" || approv != nil {
		acfg := &adminConfig{user: adminUser, password: adminPasswordResolved, totpSecret: adminTotpResolved, secret: secret, store: store}
		if *adminTotpFile != "" {
			// beside the database: the one directory a sandboxed service is sure to be able to write
			acfg.enrollFile = enrollMarker(filepath.Dir(*dbPath))
		}
		mux.HandleFunc("GET /admin/", handleAdminPage())
		mux.Handle("GET /admin/static/", handleAdminStatic())
		mux.HandleFunc("GET /admin", func(w http.ResponseWriter, r *http.Request) { http.Redirect(w, r, "/admin/", http.StatusFound) })
		mux.HandleFunc("GET /admin/api/methods", func(w http.ResponseWriter, r *http.Request) {
			// community accounts always log in with a password
			writeJSON(w, map[string]any{"password": true, "approval": approv != nil, "downloads": downloadURL})
		})
		mux.HandleFunc("POST /admin/api/login", rateLimited(rl, handleAdminLogin(acfg, guard)))
		if approv != nil {
			mux.HandleFunc("POST /admin/api/approval", rateLimited(rl, approv.handleRequest(guard)))
			mux.HandleFunc("POST /admin/api/approval/status", approv.handleStatus(secret))
			mux.HandleFunc("GET /v1/c/{comm}/nodes/{nid}/approvals", requireAuth(auth, approv.handleList(store)))
			mux.HandleFunc("POST /v1/c/{comm}/nodes/{nid}/approvals/{id}", requireAuth(auth, approv.handleDecide(store, guard)))
			log.Printf("admin logins can be approved by %d account(s)", len(approv.approvers))
		}
		protected := []string{commParts[0]}
		if approv != nil {
			for account := range approv.approvers {
				comm, _, _ := strings.Cut(account, "/")
				protected = append(protected, comm, account)
			}
		}
		// community accounts reach their own community through these (admin_scope.go)
		scoped := func(h http.HandlerFunc) http.HandlerFunc { return requireScoped(acfg, protected, h) }
		mux.HandleFunc("GET /admin/api/overview", scoped(handleAdminOverview(store, reg)))
		mux.HandleFunc("GET /admin/api/c/{comm}", scoped(handleAdminComm(store, reg, protected...)))
		mux.HandleFunc("POST /admin/api/communities", requireAdmin(acfg, handleAdminCommAdd(store)))
		mux.HandleFunc("PUT /admin/api/c/{comm}", requireAdmin(acfg, handleAdminCommEdit(store)))
		mux.HandleFunc("DELETE /admin/api/c/{comm}", requireAdmin(acfg, handleAdminCommDel(store, protected...)))
		mux.HandleFunc("POST /admin/api/c/{comm}/users", scoped(handleAdminUserAdd(store)))
		mux.HandleFunc("POST /admin/api/c/{comm}/users/bulk", scoped(handleAdminUserBulk(store)))
		mux.HandleFunc("POST /admin/api/c/{comm}/users/{user}/enroll", scoped(handleAdminEnroll(store)))
		mux.HandleFunc("GET /enroll", handleDevicePage())
		mux.HandleFunc("POST /v1/enroll", rateLimited(rl, handleEnroll(store, fpm)))
		mux.HandleFunc("GET /enroll/dl/{file}", rateLimited(rl, handleEnrollDownload(store)))
		mux.HandleFunc("PUT /admin/api/c/{comm}/users/{user}", scoped(handleAdminUserEdit(store, protected...)))
		mux.HandleFunc("DELETE /admin/api/c/{comm}/users/{user}", scoped(handleAdminUserDel(store, protected...)))
		mux.HandleFunc("DELETE /admin/api/c/{comm}/users/{user}/totp", scoped(handleAdminTOTPReset(store)))
		mux.HandleFunc("POST /admin/api/c/{comm}/nodes", scoped(handleAdminAddNode(store, fpm)))
		mux.HandleFunc("DELETE /admin/api/c/{comm}/reservations/{name}", scoped(handleAdminDeleteReservation(store)))
		mux.HandleFunc("DELETE /admin/api/c/{comm}/nodes/{nid}", scoped(handleAdminDeleteNode(store)))
		mux.HandleFunc("PUT /admin/api/c/{comm}/nodes/{nid}", scoped(handleAdminEditNode(store)))
		mux.HandleFunc("POST /admin/api/c/{comm}/nodes/{nid}/export", scoped(handleAdminExportNode(store, fpm)))
		mux.HandleFunc("POST /admin/api/c/{comm}/nodes/{nid}/approve", scoped(handleAdminApprovePending(store)))
		mux.HandleFunc("POST /admin/api/c/{comm}/nodes/{nid}/push-config", scoped(handleAdminPushConfig(store, hub)))
		mux.HandleFunc("PUT /admin/api/c/{comm}/routes/{net}", scoped(asAdminClaims(handlePutRoute(store))))
		mux.HandleFunc("DELETE /admin/api/c/{comm}/routes/{net}", scoped(asAdminClaims(handleDelRoute(store))))
		mux.HandleFunc("PUT /admin/api/c/{comm}/exit-node/{nid}", scoped(asAdminClaims(handlePutExitNode(store))))
		mux.HandleFunc("DELETE /admin/api/c/{comm}/exit-node/{nid}", scoped(asAdminClaims(handleDelExitNode(store))))
		mux.HandleFunc("GET /admin/api/admins", requireAdmin(acfg, handleAdminRelayAdmins(store)))
		mux.HandleFunc("POST /admin/api/admins", requireAdmin(acfg, handleAdminUserAdd(store, adminUser)))
		mux.HandleFunc("PUT /admin/api/admins/{user}", requireAdmin(acfg, handleAdminUserEdit(store)))
		mux.HandleFunc("DELETE /admin/api/admins/{user}", requireAdmin(acfg, handleAdminUserDel(store)))
		mux.HandleFunc("DELETE /admin/api/admins/{user}/totp", requireAdmin(acfg, handleAdminTOTPReset(store)))
		if fpm != nil {
			mux.HandleFunc("POST /admin/api/federation/peers", requireAdmin(acfg, handleAdminPeerAdd(fpm)))
			mux.HandleFunc("DELETE /admin/api/federation/peers", requireAdmin(acfg, handleAdminPeerDel(fpm)))
		}
		log.Printf("admin page enabled at /admin/ (TOTP %v)", adminTotpResolved != "")
	}

	log.Printf("oneqrelay prototype listening on %s origin=%q fed-peers=%v (relay + node registry + auth + federation, see file header for scope)",
		*addr, *origin, fedPeers)
	if *tlsCert != "" && *tlsKey != "" {
		srv := &http.Server{Addr: *addr, Handler: mux, TLSConfig: pqTLSConfig()}
		log.Printf("serving HTTPS (TLS 1.3, X25519MLKEM768 only, no fallback — see tls.go)")
		log.Fatal(srv.ListenAndServeTLS(*tlsCert, *tlsKey))
	}
	log.Fatal(http.ListenAndServe(*addr, mux))
}
