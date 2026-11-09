// mesh.go: relay mode's multi-peer support (2026-11-09) — a meshNode discovers every other member
// of the community via the relay's node list, decides per pair who initiates (the numerically
// smaller node id — both sides compute this independently, so no coordination/flag is needed as it
// was for the two-node direct-UDP mode's -initiate), and runs the handshake for each peer over the
// relay's multiplexed WebSocket (relayMux, transport.go). TUN packets are routed to a peer by the
// destination IPv4 address the relay allocated it, kept in byIP.
//
// Session maintenance (added later the same day) mirrors oneqtunel.py's Peer._tick: a session
// older than REKEY_AFTER (120s, well before the hard REJECT_AFTER cutoff at 180s in crypto.go) is
// proactively renewed by the initiator side, retried every HS_RETRY (5s) until it lands; an
// established session gets an empty keepalive DATA packet if nothing else has been sent in
// KEEPALIVE (25s). Without this, every session in the earlier same-day mesh tests would have simply
// stopped working 3 minutes in — short enough that it was never hit by those tests, but a real gap.
package main

import (
	"bytes"
	"log"
	"net"
	"sync"
	"sync/atomic"
	"time"

	"golang.zx2c4.com/wireguard/tun"
)

const (
	rekeyAfter     = 120 * time.Second // oneqtunel.REKEY_AFTER: renew a session before it goes unusable
	hsRetry        = 5 * time.Second   // oneqtunel.HS_RETRY: minimum spacing between INIT (re)sends
	keepaliveEvery = 25 * time.Second  // oneqtunel.KEEPALIVE: idle time before sending an empty DATA packet
	tickInterval   = 2 * time.Second
)

type peerConn struct {
	id        []byte // 16 bytes
	idHex     string
	pub       []byte
	ip        net.IP
	initiator bool

	sess   atomic.Pointer[MSession] // nil until the handshake with this peer completes (or after it expires)
	lastTx atomic.Int64             // UnixNano of the last packet (DATA or keepalive) sent to this peer

	hsMu        sync.Mutex // guards the three fields below; only touched by the initiator side
	pendingInit *InitState
	lastInit    time.Time
}

type meshNode struct {
	me  *Identity
	mux *relayMux
	dev tun.Device

	mu   sync.RWMutex
	byID map[string]*peerConn
	byIP map[string]*peerConn
}

func newMeshNode(me *Identity, mux *relayMux, dev tun.Device) *meshNode {
	return &meshNode{me: me, mux: mux, dev: dev, byID: map[string]*peerConn{}, byIP: map[string]*peerConn{}}
}

// bytesLess orders two equal-length byte slices, used only to let both sides of a pair agree,
// without talking, on who sends the first handshake message.
func bytesLess(a, b []byte) bool { return bytes.Compare(a, b) < 0 }

// addPeer registers a community member discovered via the relay and, if we're the initiator for
// this pair, sends the first INIT; maintainLoop takes over retrying and, later, renewing it.
func (mn *meshNode) addPeer(id, pub []byte, ip net.IP) *peerConn {
	idHex := hexID(id)
	p := &peerConn{id: id, idHex: idHex, pub: pub, ip: ip, initiator: bytesLess(mn.me.NodeID(), id)}
	mn.mu.Lock()
	mn.byID[idHex] = p
	if ip != nil {
		mn.byIP[ip.String()] = p
	}
	mn.mu.Unlock()
	if p.initiator {
		mn.sendInit(p)
	}
	return p
}

// sendInit mirrors oneqtunel.Peer._send_init: build and send a fresh INIT, recording it as the
// one pending RESP (and when it was sent, for maintainLoop's retry/renewal spacing).
func (mn *meshNode) sendInit(p *peerConn) {
	msg, st, err := InitCreate(mn.me, p.pub, 1, 0)
	if err != nil {
		log.Printf("peer %s: InitCreate: %v", p.idHex[:8], err)
		return
	}
	p.hsMu.Lock()
	p.pendingInit = st
	p.lastInit = time.Now()
	p.hsMu.Unlock()
	if err := mn.mux.SendTo(p.id, msg); err != nil {
		log.Printf("peer %s: send INIT: %v", p.idHex[:8], err)
	}
}

// maintainLoop mirrors oneqtunel.Peer._tick/_maint, run once for every peer on a timer: expire a
// session that's no longer Usable(), (re)send an INIT when the initiator side's session is missing
// or old enough to renew, and keep an established session alive with an empty DATA packet when
// nothing else has used it recently.
func (mn *meshNode) maintainLoop() {
	ticker := time.NewTicker(tickInterval)
	defer ticker.Stop()
	for range ticker.C {
		mn.mu.RLock()
		peers := make([]*peerConn, 0, len(mn.byID))
		for _, p := range mn.byID {
			peers = append(peers, p)
		}
		mn.mu.RUnlock()
		now := time.Now()
		for _, p := range peers {
			mn.tick(p, now)
		}
	}
}

func (mn *meshNode) tick(p *peerConn, now time.Time) {
	sess := p.sess.Load()
	if sess != nil && !sess.Usable() {
		p.sess.Store(nil)
		log.Printf("peer %s: session expired", p.idHex[:8])
		sess = nil
	}
	if p.initiator && (sess == nil || sess.Age() >= rekeyAfter) {
		p.hsMu.Lock()
		due := now.Sub(p.lastInit) >= hsRetry
		p.hsMu.Unlock()
		if due {
			mn.sendInit(p)
		}
	}
	if sess != nil && now.Sub(time.Unix(0, p.lastTx.Load())) >= keepaliveEvery {
		if pkt, err := sess.Encrypt(nil, mData); err == nil {
			if err := mn.mux.SendTo(p.id, pkt); err == nil {
				p.lastTx.Store(now.UnixNano())
			}
		}
	}
}

// dispatchLoop is the single reader of the relay's WebSocket (required by gorilla/websocket); it
// routes each frame to the peer it claims to be from and feeds the handshake/decrypt, then returns
// decrypted TUN payloads to the caller's pump via dev.Write directly (there's only ever one TUN).
func (mn *meshNode) dispatchLoop() {
	for {
		srcID, payload, err := mn.mux.RecvFrom()
		if err != nil {
			log.Fatalf("relay recv: %v", err)
		}
		mn.mu.RLock()
		p := mn.byID[hexID(srcID)]
		mn.mu.RUnlock()
		if p == nil || len(payload) == 0 {
			continue // frame from a node we haven't discovered as a peer (or didn't ask to talk to)
		}
		mn.handleFrame(p, payload)
	}
}

func (mn *meshNode) handleFrame(p *peerConn, data []byte) {
	switch data[0] {
	case mInit:
		_, ck, h, E, ek, senderIdx, err := InitConsume(mn.me, p.pub, data)
		if err != nil {
			return // not a valid INIT (wrong length/type/auth); ignore and wait for a good one
		}
		msg, sendKey, recvKey, err := RespCreate(mn.me, p.pub, ck, h, E, ek, 1, senderIdx)
		if err != nil {
			log.Printf("peer %s: RespCreate: %v", p.idHex[:8], err)
			return
		}
		if err := mn.mux.SendTo(p.id, msg); err != nil {
			log.Printf("peer %s: send RESP: %v", p.idHex[:8], err)
			return
		}
		// unconditional: this also handles the peer renewing its session with us, not just the
		// first handshake — a fresh INIT always wins, matching oneqtunel's resp_create path.
		p.sess.Store(NewMSession(sendKey, recvKey, false, 1, senderIdx))
		log.Printf("session established with %s (responder)", p.idHex[:8])
	case mResp:
		p.hsMu.Lock()
		st := p.pendingInit
		p.hsMu.Unlock()
		if st == nil {
			return // not expecting a RESP right now (we're not the initiator, or none is pending)
		}
		sendKey, recvKey, peerIdx, err := RespConsume(mn.me, st, data)
		if err != nil {
			return // bad RESP (possibly a stale retransmit); keep waiting for a good one
		}
		p.hsMu.Lock()
		p.pendingInit = nil // consumed: a duplicate/late RESP for this attempt is now ignored above
		p.hsMu.Unlock()
		p.sess.Store(NewMSession(sendKey, recvKey, true, 1, peerIdx))
		log.Printf("session established with %s (initiator)", p.idHex[:8])
	case mData:
		sess := p.sess.Load()
		if sess == nil {
			return
		}
		pt := sess.Decrypt(data)
		if pt == nil {
			return
		}
		if len(pt) == 0 {
			return // a peer's keepalive; nothing to deliver to the TUN
		}
		if _, err := mn.dev.Write([][]byte{pt}, 0); err != nil {
			log.Printf("TUN write: %v", err)
		}
	}
}

// pumpTunOut reads outbound packets from the TUN device and routes each to the peer whose
// relay-allocated address matches the packet's IPv4 destination (the community's own subnet is
// always IPv4 — meshdb.create_community rejects anything else — so there's no IPv6 case to handle
// here, unlike a general-purpose VPN).
func (mn *meshNode) pumpTunOut() {
	bufs := [][]byte{make([]byte, 2048)}
	sizes := make([]int, 1)
	for {
		n, err := mn.dev.Read(bufs, sizes, 0)
		if err != nil {
			log.Fatalf("TUN read: %v", err)
		}
		if n == 0 {
			continue
		}
		pkt := bufs[0][:sizes[0]]
		dst := ipv4Dst(pkt)
		if dst == "" {
			continue
		}
		mn.mu.RLock()
		p := mn.byIP[dst]
		mn.mu.RUnlock()
		if p == nil {
			continue // destination isn't a known mesh member
		}
		sess := p.sess.Load()
		if sess == nil {
			continue // handshake with this peer hasn't completed yet; drop rather than queue
		}
		ct, err := sess.Encrypt(pkt, mData)
		if err != nil {
			continue // session expired (Usable() false); maintainLoop will renew it shortly
		}
		if err := mn.mux.SendTo(p.id, ct); err != nil {
			log.Printf("peer %s: send DATA: %v", p.idHex[:8], err)
			continue
		}
		p.lastTx.Store(time.Now().UnixNano())
	}
}

func ipv4Dst(pkt []byte) string {
	if len(pkt) < 20 || pkt[0]>>4 != 4 {
		return ""
	}
	return net.IP(pkt[16:20]).String()
}
