// control.go: a live, best-effort channel from the admin page to one connected node, for settings
// that only make sense pushed to a specific running process rather than stored and picked up next
// restart — the node's own identity override, whether it manages its own exit-node/gateway NAT
// right now, and (the one with real blast radius) which relays/community it should use.
//
// Authentication is PoP (pop.go), the same proof node.go's freshPoP already produces for the
// existing authenticated challenge endpoint (POST /v1/c/{comm}/nodes/{nid}/challenge) — not the
// community bearer token alone, because that only proves "a member of this community", and one
// account can own several nodes (the real "oneq" community's "admin" owns m, n, o, dock3, dev all
// at once). The WS handshake also carries the bearer token (requireAuth, checked first, same as
// every other authenticated endpoint) so a stolen PoP proof alone — HMAC'd by the relay's own
// secret, never secret itself — still cannot open a channel without also having a valid community
// login. The combination is the same two factors handlePutNode already requires, just for a
// WebSocket instead of a POST.
//
// Delivery is fire-and-forget, matching the rest of this prototype (see nodes.go's handleAnnounce
// doc comment): a push to a node that is not currently connected is simply not delivered — the
// admin page is told so, and the operator can try again once it reconnects. There is no persisted
// "pending config" retried on the node's behalf; unlike exit_node/routes (which ARE persisted in
// the registry and so apply from scratch on this node's own next GET /v1/c/{comm}/nodes poll
// anyway, control.go only matters for the two things that are not already in the registry:
// pushing an immediate relay_urls/community change, and nudging the node to re-read its own
// exit_node/routes state right now instead of waiting for its own poll interval.
package main

import (
	"encoding/base64"
	"encoding/json"
	"log"
	"net/http"
	"strings"
	"sync"
	"time"

	"github.com/gorilla/websocket"
)

// controlMsg is the only message shape sent over the channel, relay -> node. Every field is a
// pointer (or a nil-able slice) so a push can touch just the parts the operator actually filled
// in; the node applies only what is non-nil, leaving everything else as-is.
type controlMsg struct {
	DeviceName *string  `json:"device_name,omitempty"`
	Serial     *string  `json:"serial,omitempty"`
	ExitNode   *bool    `json:"exit_node,omitempty"`
	Routes     []string `json:"routes,omitempty"` // CIDRs this node is currently the gateway for, from the routes table — a hint to re-apply NAT now, not new data the node doesn't already have access to
	RelayURLs  []string `json:"relay_urls,omitempty"`
}

// controlHub tracks the one live control connection per node (comm+"/"+nid), so a push can find
// it. A node that reconnects replaces its old entry; register()/unregister() are the only writers.
type controlHub struct {
	mu    sync.Mutex
	conns map[string]*websocket.Conn
}

func newControlHub() *controlHub { return &controlHub{conns: make(map[string]*websocket.Conn)} }

func (h *controlHub) register(key string, c *websocket.Conn) {
	h.mu.Lock()
	defer h.mu.Unlock()
	if old := h.conns[key]; old != nil {
		old.Close() // a node that reconnects (new process, new key cycle) replaces, not duplicates
	}
	h.conns[key] = c
}

func (h *controlHub) unregister(key string, c *websocket.Conn) {
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.conns[key] == c { // don't drop a newer connection that already replaced this one
		delete(h.conns, key)
	}
}

// push delivers msg to the node's live connection if it has one; sent is false, with no error,
// when the node simply isn't connected right now — that's the ordinary case, not a failure.
func (h *controlHub) push(key string, msg *controlMsg) (sent bool, err error) {
	h.mu.Lock()
	c := h.conns[key]
	h.mu.Unlock()
	if c == nil {
		return false, nil
	}
	return true, c.WriteJSON(msg)
}

var controlUpgrader = websocket.Upgrader{ReadBufferSize: 4096, WriteBufferSize: 4096}

// handleNodeControl upgrades to the control WebSocket: GET /v1/c/{comm}/n/{nid}/control?pop=...,
// behind requireAuth (checks the bearer token's community, same as every other authenticated node
// endpoint) with the PoP query param checked here on top of it. The node only reads from this
// socket in the sense of a server push; it never sends anything meaningful back (fire-and-forget,
// see the file header), so the only thing read here is the close/error that ends the loop.
func handleNodeControl(hub *controlHub, popSecret []byte) http.HandlerFunc {
	return func(w http.ResponseWriter, req *http.Request) {
		comm, nid := req.PathValue("comm"), req.PathValue("nid")
		popB64 := req.URL.Query().Get("pop")
		popJSON, err := base64.StdEncoding.DecodeString(popB64)
		if err != nil {
			http.Error(w, "bad pop", http.StatusBadRequest)
			return
		}
		var pop popProofMsg
		if err := json.Unmarshal(popJSON, &pop); err != nil {
			http.Error(w, "bad pop", http.StatusBadRequest)
			return
		}
		if !VerifyPoP(popSecret, nid, &pop, time.Now()) {
			http.Error(w, "invalid or expired proof of possession", http.StatusForbidden)
			return
		}
		conn, err := controlUpgrader.Upgrade(w, req, nil)
		if err != nil {
			return // Upgrade already wrote its own error response
		}
		key := comm + "/" + nid
		hub.register(key, conn)
		log.Printf("control channel: %s connected", key[:min(len(key), 16)])
		defer func() {
			hub.unregister(key, conn)
			conn.Close()
		}()
		for {
			if _, _, err := conn.ReadMessage(); err != nil {
				return
			}
		}
	}
}

// handleAdminPushConfig is the admin page's "push config now" action: POST
// /admin/api/c/{comm}/nodes/{nid}/push-config with whatever subset of controlMsg's fields the
// operator filled in. relay_urls carries the real risk (a node cut off from every relay it's told
// to use needs physical access to recover), so it gets its own check beyond "is this a URL": at
// least one entry, every entry http(s), no blanks — the node does its own test-login before
// switching (see node/control.go), but a push this handler accepts as well-formed wastes an
// otherwise-reachable node's one shot if it's garbage. Community reassignment is deliberately not
// supported here: a node's account is scoped to one community, so moving it would mean
// provisioning a whole new account first, not just telling the node to point elsewhere.
func handleAdminPushConfig(store *Store, hub *controlHub) http.HandlerFunc {
	return func(w http.ResponseWriter, req *http.Request) {
		comm, nid := req.PathValue("comm"), req.PathValue("nid")
		var body controlMsg
		if err := json.NewDecoder(req.Body).Decode(&body); err != nil {
			http.Error(w, "bad request", http.StatusBadRequest)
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
		for _, u := range body.RelayURLs {
			if u == "" || (!strings.HasPrefix(u, "http://") && !strings.HasPrefix(u, "https://")) {
				http.Error(w, "relay_urls must be non-empty http(s) URLs", http.StatusBadRequest)
				return
			}
		}
		sent, err := hub.push(comm+"/"+nid, &body)
		if err != nil {
			http.Error(w, "push failed: "+err.Error(), http.StatusBadGateway)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(map[string]bool{"sent": sent})
	}
}

