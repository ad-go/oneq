// mesh.go: relay mode's multi-peer support (2026-11-09, same day as the first node-relay
// integration, which only talked to one -peer-node-id). A meshNode discovers every other member of
// the community via the relay's node list, decides per pair who initiates (the numerically smaller
// node id — both sides compute this independently, so no coordination/flag is needed as it was for
// the two-node direct-UDP mode's -initiate), and runs the handshake for each peer over the relay's
// multiplexed WebSocket (relayMux, transport.go). TUN packets are routed to a peer by the
// destination IPv4 address the relay allocated it, kept in byIP.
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

type peerConn struct {
	id        []byte // 16 bytes
	idHex     string
	pub       []byte
	ip        net.IP
	initiator bool

	sess atomic.Pointer[MSession] // nil until the handshake with this peer completes

	hsMu        sync.Mutex // guards the two fields below; only touched by the initiator side
	pendingInit *InitState
	initMsg     []byte
}

type meshNode struct {
	me   *Identity
	mux  *relayMux
	dev  tun.Device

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
// this pair, starts (and keeps retrying) the handshake with it.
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
		go mn.runInitiator(p)
	}
	return p
}

func (mn *meshNode) runInitiator(p *peerConn) {
	msg, st, err := InitCreate(mn.me, p.pub, 1, 0)
	if err != nil {
		log.Printf("peer %s: InitCreate: %v", p.idHex[:8], err)
		return
	}
	p.hsMu.Lock()
	p.pendingInit, p.initMsg = st, msg
	p.hsMu.Unlock()
	for p.sess.Load() == nil {
		if err := mn.mux.SendTo(p.id, msg); err != nil {
			log.Printf("peer %s: send INIT: %v", p.idHex[:8], err)
			return
		}
		time.Sleep(2 * time.Second)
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
		p.sess.Store(NewMSession(sendKey, recvKey, false, 1, senderIdx))
		log.Printf("session established with %s (responder)", p.idHex[:8])
	case mResp:
		p.hsMu.Lock()
		st := p.pendingInit
		p.hsMu.Unlock()
		if st == nil || p.sess.Load() != nil {
			return // not expecting a RESP (we're not the initiator, or already established)
		}
		sendKey, recvKey, peerIdx, err := RespConsume(mn.me, st, data)
		if err != nil {
			return // bad RESP (possibly a stale retransmit); keep waiting for a good one
		}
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
		if _, err := mn.dev.Write([][]byte{pt}, 0); err != nil {
			log.Printf("TUN write: %v", err)
		}
	}
}

// pumpTunOut reads outbound packets from the TUN device and routes each to the peer whose
// relay-allocated address matches the packet's IPv4 destination (IPv6 is not handled: see
// README.md's gap list).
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
			continue // session expired (Usable() false); a real node would re-handshake here
		}
		if err := mn.mux.SendTo(p.id, ct); err != nil {
			log.Printf("peer %s: send DATA: %v", p.idHex[:8], err)
		}
	}
}

func ipv4Dst(pkt []byte) string {
	if len(pkt) < 20 || pkt[0]>>4 != 4 {
		return ""
	}
	return net.IP(pkt[16:20]).String()
}
