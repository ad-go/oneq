// Federation between relay instances: mirrors oneqrelay.py's fed_link / _fed_relay_client /
// verify_fed (same HMAC auth headers, same "hello" text handshake, same binary frame shape
// [1-byte comm length][comm][dst 16][src 16][data]). One real simplification, clearly called out:
// the Python relay looks up which single peer relay a remote node is attached to (reg.relay_at(),
// backed by the shared SQLite registry all relays write to) and forwards only there; this prototype
// has no shared registry between instances, so it floods every federation link instead and lets each
// peer decide (deliver if the destination is locally connected, drop otherwise) — correct and still
// loop-safe (a received federation frame is only ever delivered locally, never re-forwarded), just
// more traffic between relays than the targeted original.
package main

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"log"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/gorilla/websocket"
)

// federation link keepalive: mirrors oneqrelay.py's aiohttp heartbeat=20.0 on both the server
// (h_fed_relay) and client (_fed_relay_client) side. The Go port had no ping/pong at all, so an
// idle link (no traffic queued between two relays for a while) just sat there until something on
// the path — the dock1/dock2 nginx-proxy in front of x/y, or a home-router NAT table on the
// Windows relay's side — timed the idle TCP connection out; seen live as "federation dial ..."
// reconnects recurring every 35-70min on the Windows relay, for every peer, since install.
const (
	fedPingInterval = 20 * time.Second
	fedPongWait     = 45 * time.Second
)

// safeConn serializes writes to one federation link: it's written from this link's own keepalive
// ticker and hello, and, concurrently, from every local h_relay session that needs to flood a frame
// onto it (main.go's handleRelay, via fedLinks.all()) — gorilla/websocket allows only one concurrent
// writer per connection.
type safeConn struct {
	ws *websocket.Conn
	mu sync.Mutex
}

func (c *safeConn) WriteMessage(mt int, data []byte) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.ws.WriteMessage(mt, data)
}

func (c *safeConn) WriteJSON(v any) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.ws.WriteJSON(v)
}

func (c *safeConn) Close() error { return c.ws.Close() }

type fedLinks struct {
	mu    sync.RWMutex
	links map[string]*safeConn // peer origin -> link
}

func newFedLinks() *fedLinks { return &fedLinks{links: map[string]*safeConn{}} }

func (f *fedLinks) set(origin string, c *safeConn) {
	f.mu.Lock()
	f.links[origin] = c
	f.mu.Unlock()
}
func (f *fedLinks) del(origin string, c *safeConn) {
	f.mu.Lock()
	if f.links[origin] == c {
		delete(f.links, origin)
	}
	f.mu.Unlock()
}
func (f *fedLinks) all() []*safeConn {
	f.mu.RLock()
	defer f.mu.RUnlock()
	out := make([]*safeConn, 0, len(f.links))
	for _, c := range f.links {
		out = append(out, c)
	}
	return out
}
func (f *fedLinks) names() []string {
	f.mu.RLock()
	defer f.mu.RUnlock()
	out := make([]string, 0, len(f.links))
	for origin := range f.links {
		out = append(out, origin)
	}
	return out
}

// fedSignature mirrors meshdb.fed_signature: hmac_sha256(secret, "fed"+"origin|ts|method|path|bodyhash"), hex digest.
func fedSignature(secret []byte, origin string, ts int64, method, path, bodyHashHex string) string {
	msg := fmt.Sprintf("%s|%d|%s|%s|%s", origin, ts, method, path, bodyHashHex)
	mac := hmac.New(sha256.New, secret)
	mac.Write(append([]byte("fed"), msg...))
	return hex.EncodeToString(mac.Sum(nil))
}

func verifyFed(secret []byte, req *http.Request) (string, bool) {
	origin := req.Header.Get("X-Fed-Origin")
	tsStr := req.Header.Get("X-Fed-Ts")
	sig := req.Header.Get("X-Fed-Sig")
	ts, err := strconv.ParseInt(tsStr, 10, 64)
	if err != nil || origin == "" || sig == "" {
		return "", false
	}
	if d := time.Now().Unix() - ts; d > 60 || d < -60 {
		return "", false
	}
	emptyBodyHash := hex.EncodeToString(sha256.New().Sum(nil))
	want := fedSignature(secret, origin, ts, req.Method, req.URL.Path, emptyBodyHash)
	if !hmac.Equal([]byte(sig), []byte(want)) {
		return "", false
	}
	return origin, true
}

// fedFrame builds the binary frame fed_link forwards: [len(comm)][comm][dst 16][src 16][data].
func fedFrame(comm string, dst, src, data []byte) []byte {
	cb := []byte(comm)
	out := make([]byte, 0, 1+len(cb)+16+16+len(data))
	out = append(out, byte(len(cb)))
	out = append(out, cb...)
	out = append(out, dst...)
	out = append(out, src...)
	out = append(out, data...)
	return out
}

// handleFedAccept: GET /fed/v1/relay, inbound federation link from a peer relay.
func handleFedAccept(origin string, secret []byte, fl *fedLinks, reg *registry) http.HandlerFunc {
	return func(w http.ResponseWriter, req *http.Request) {
		peerOrigin, ok := verifyFed(secret, req)
		if !ok {
			http.Error(w, "bad federation signature", http.StatusUnauthorized)
			return
		}
		conn, err := upgrader.Upgrade(w, req, nil)
		if err != nil {
			return
		}
		runFedLink(&safeConn{ws: conn}, origin, peerOrigin, fl, reg)
	}
}

// dialFed: outbound connection to a peer's /fed/v1/relay (mirrors _fed_relay_client, one attempt;
// fedPeerManager retries with backoff). ctx being canceled closes the connection, ending the link
// (used by RemovePeer to actually stop a link instead of just not reconnecting next time).
func dialFed(ctx context.Context, peerURL, origin string, secret []byte, fl *fedLinks, reg *registry) error {
	ts := time.Now().Unix()
	emptyBodyHash := hex.EncodeToString(sha256.New().Sum(nil))
	sig := fedSignature(secret, origin, ts, "GET", "/fed/v1/relay", emptyBodyHash)
	header := http.Header{}
	header.Set("X-Fed-Origin", origin)
	header.Set("X-Fed-Ts", strconv.FormatInt(ts, 10))
	header.Set("X-Fed-Sig", sig)

	wsURL := strings.Replace(strings.Replace(peerURL, "https://", "wss://", 1), "http://", "ws://", 1)
	conn, _, err := websocket.DefaultDialer.Dial(wsURL+"/fed/v1/relay", header)
	if err != nil {
		return err
	}
	stop := make(chan struct{})
	defer close(stop)
	go func() {
		select {
		case <-ctx.Done():
			conn.Close()
		case <-stop:
		}
	}()
	runFedLink(&safeConn{ws: conn}, origin, "", fl, reg)
	return nil
}

// fedPeerManager tracks outbound federation links the admin page can add/remove at runtime
// (oneqadmin.py's h_peer_add/h_peer_del), on top of the ones given on the command line at startup
// (-origin's positional args, added here too so both kinds share one add/remove/backoff path).
type fedPeerManager struct {
	origin string
	secret []byte
	fl     *fedLinks
	reg    *registry
	repl   *Replicator // nil: no registry replication

	mu     sync.Mutex
	peers  map[string]context.CancelFunc
	config map[string]bool // which peers came from the command line, for the admin overview
}

func newFedPeerManager(origin string, secret []byte, fl *fedLinks, reg *registry) *fedPeerManager {
	return &fedPeerManager{origin: origin, secret: secret, fl: fl, reg: reg,
		peers: map[string]context.CancelFunc{}, config: map[string]bool{}}
}

// AddPeer starts (or, if already added, leaves alone) a reconnect-with-backoff loop to peerURL.
func (m *fedPeerManager) AddPeer(peerURL string, fromConfig bool) {
	m.mu.Lock()
	if fromConfig {
		m.config[peerURL] = true
	}
	if _, exists := m.peers[peerURL]; exists {
		m.mu.Unlock()
		return
	}
	ctx, cancel := context.WithCancel(context.Background())
	m.peers[peerURL] = cancel
	m.mu.Unlock()

	if m.repl != nil {
		go m.repl.Run(ctx, peerURL, m.secret)
	}

	go func() {
		backoff := time.Second
		for {
			select {
			case <-ctx.Done():
				return
			default:
			}
			if err := dialFed(ctx, peerURL, m.origin, m.secret, m.fl, m.reg); err != nil {
				log.Printf("federation dial %s: %v", peerURL, err)
			}
			select {
			case <-ctx.Done():
				return
			case <-time.After(backoff):
			}
			if backoff < 15*time.Second {
				backoff *= 2
			}
		}
	}()
}

// RemovePeer stops a peer's link (active connection included) and its reconnect loop.
func (m *fedPeerManager) RemovePeer(peerURL string) bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	cancel, ok := m.peers[peerURL]
	if !ok {
		return false
	}
	cancel()
	delete(m.peers, peerURL)
	delete(m.config, peerURL)
	return true
}

type fedPeerStatus struct {
	URL        string
	FromConfig bool
}

func (m *fedPeerManager) List() []fedPeerStatus {
	m.mu.Lock()
	defer m.mu.Unlock()
	out := make([]fedPeerStatus, 0, len(m.peers))
	for url := range m.peers {
		out = append(out, fedPeerStatus{URL: url, FromConfig: m.config[url]})
	}
	return out
}

// runFedLink is both directions of the link, same as fed_link: send our hello, then read either the
// peer's hello (register the link under its origin) or binary relay frames (deliver locally if we can).
func runFedLink(conn *safeConn, myOrigin, knownPeerOrigin string, fl *fedLinks, reg *registry) {
	defer conn.Close()
	conn.WriteJSON(map[string]string{"hello": myOrigin})
	peerOrigin := knownPeerOrigin
	if peerOrigin != "" {
		fl.set(peerOrigin, conn)
		log.Printf("federation link with %s (inbound)", peerOrigin)
		defer fl.del(peerOrigin, conn)
	}

	// Keepalive (see fedPingInterval's comment): a dead/stalled link makes ReadMessage below error
	// out once fedPongWait elapses with no pong, instead of only ever noticing on a hard TCP reset.
	conn.ws.SetReadDeadline(time.Now().Add(fedPongWait))
	conn.ws.SetPongHandler(func(string) error {
		conn.ws.SetReadDeadline(time.Now().Add(fedPongWait))
		return nil
	})
	pingStop := make(chan struct{})
	defer close(pingStop)
	go func() {
		t := time.NewTicker(fedPingInterval)
		defer t.Stop()
		for {
			select {
			case <-pingStop:
				return
			case <-t.C:
				if conn.WriteMessage(websocket.PingMessage, nil) != nil {
					return
				}
			}
		}
	}()

	for {
		mt, data, err := conn.ws.ReadMessage()
		if err != nil {
			return
		}
		switch mt {
		case websocket.TextMessage:
			var hello struct{ Hello string }
			if json.Unmarshal(data, &hello) == nil && hello.Hello != "" && peerOrigin == "" {
				peerOrigin = hello.Hello
				fl.set(peerOrigin, conn)
				log.Printf("federation link with %s", peerOrigin)
				defer fl.del(peerOrigin, conn)
			}
		case websocket.BinaryMessage:
			if peerOrigin == "" || len(data) <= 33 {
				continue
			}
			n := int(data[0])
			if len(data) < 1+n+32 {
				continue
			}
			comm := string(data[1 : 1+n])
			dst := data[1+n : 17+n]
			src := data[17+n : 33+n]
			payload := data[33+n:]
			if local := reg.get(comm + "/" + hex.EncodeToString(dst)); local != nil {
				frame := append(append([]byte{}, src...), payload...)
				_ = local.WriteMessage(websocket.BinaryMessage, frame)
			}
		}
	}
}
