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
//
// Opportunistic direct path (added even later the same day): if a peer reported a usable endpoint
// (its own NAT classification — nat.go — said "open"/"cone"/"port-restricted", so the address is
// reusable by someone else), DATA is sent both via the relay and as a probe straight to that
// address over directConn; once a DATA packet actually arrives back from the peer over that direct
// path, sendData switches to sending only that way, falling back to relay+re-probe if it goes
// quiet for DIRECT_STALE (oneqtunel.py's constant). The handshake itself always happens over the
// relay — only the data plane moves, which keeps this far simpler than oneqtunel.py's full
// candidate-gathering/hole-punching Peer class while still cutting relay load once two peers can
// actually reach each other.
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
	directStale    = 75 * time.Second  // oneqtunel.DIRECT_STALE: fall back to the relay if the direct path goes quiet
	tickInterval   = 2 * time.Second
)

type peerConn struct {
	id        []byte // 16 bytes
	idHex     string
	pub       []byte
	ip        net.IP
	initiator bool

	directAddr      atomic.Pointer[net.UDPAddr] // nil if the peer reported no usable endpoint (or direct is off)
	directConfirmed atomic.Bool                 // a DATA packet has actually arrived from the peer over directAddr
	lastDirectRx    atomic.Int64                // UnixNano of the last such packet

	sess   atomic.Pointer[MSession] // nil until the handshake with this peer completes (or after it expires)
	lastTx atomic.Int64             // UnixNano of the last packet (DATA or keepalive) sent to this peer

	hsMu        sync.Mutex // guards the three fields below; only touched by the initiator side
	pendingInit *InitState
	lastInit    time.Time
}

type meshNode struct {
	me         *Identity
	mux        *relayMux
	dev        tun.Device
	directConn *net.UDPConn // nil: no NAT classification was available, direct path disabled entirely
	reasm      *Reassembler // handshake fragments arriving over the relay — see sendHandshakeMsg

	mu           sync.RWMutex
	byID         map[string]*peerConn
	byIP         map[string]*peerConn
	byDirectAddr map[string]*peerConn
}

func newMeshNode(me *Identity, mux *relayMux, dev tun.Device, directConn *net.UDPConn) *meshNode {
	return &meshNode{
		me: me, mux: mux, dev: dev, directConn: directConn, reasm: NewReassembler(),
		byID: map[string]*peerConn{}, byIP: map[string]*peerConn{}, byDirectAddr: map[string]*peerConn{},
	}
}

// sendHandshakeMsg mirrors oneqtunel.py's Peer._send_hs for the relay path: INIT (2349B) and RESP
// (2233B) both exceed oneqrelay.py's own RELAY_MAX_MSG (2048B) — the real relay closes the
// WebSocket with code 1009 ("message too big") on anything bigger, found live installing on dock3
// 2026-11-09 — so the real node always fragments them (fragment.go), over the relay exactly like
// over UDP. This was wrongly assumed unnecessary here ("no MTU to split around" over a WS frame)
// until that real close code proved otherwise.
func (mn *meshNode) sendHandshakeMsg(peerID, msg []byte) error {
	chunks, err := Fragment(msg)
	if err != nil {
		return err
	}
	for _, c := range chunks {
		if err := mn.mux.SendTo(peerID, c); err != nil {
			return err
		}
	}
	return nil
}

// bytesLess orders two equal-length byte slices, used only to let both sides of a pair agree,
// without talking, on who sends the first handshake message.
func bytesLess(a, b []byte) bool { return bytes.Compare(a, b) < 0 }

// addPeer registers a community member discovered via the relay and, if we're the initiator for
// this pair, sends the first INIT; maintainLoop takes over retrying and, later, renewing it.
// endpoint is the peer's self-reported "ip:port" candidate for the direct path, or "" for none.
func (mn *meshNode) addPeer(id, pub []byte, ip net.IP, endpoint string) *peerConn {
	idHex := hexID(id)
	p := &peerConn{id: id, idHex: idHex, pub: pub, ip: ip, initiator: bytesLess(mn.me.Pub, pub)}
	var addr *net.UDPAddr
	if mn.directConn != nil && endpoint != "" {
		addr, _ = net.ResolveUDPAddr("udp4", endpoint)
		if addr != nil {
			p.directAddr.Store(addr)
		}
	}
	mn.mu.Lock()
	mn.byID[idHex] = p
	if ip != nil {
		mn.byIP[ip.String()] = p
	}
	if addr != nil {
		mn.byDirectAddr[addr.String()] = p
		log.Printf("peer %s: direct-path candidate %s", idHex[:8], addr)
	}
	mn.mu.Unlock()
	if p.initiator {
		mn.sendInit(p)
	}
	return p
}

// updatePeerEndpoint sets a known peer's direct-path candidate if it doesn't have one yet (or the
// relay is now reporting a different one) — covers a peer whose own NAT classification was still
// in flight when we first discovered it (addPeer ran with endpoint == ""), which discoverNewPeers'
// "already known, skip" check would otherwise never revisit.
func (mn *meshNode) updatePeerEndpoint(idHex, endpoint string) {
	if mn.directConn == nil || endpoint == "" {
		return
	}
	addr, err := net.ResolveUDPAddr("udp4", endpoint)
	if err != nil {
		return
	}
	mn.mu.Lock()
	defer mn.mu.Unlock()
	p, ok := mn.byID[idHex]
	if !ok {
		return
	}
	old := p.directAddr.Load()
	if old != nil && old.String() == addr.String() {
		return
	}
	if old != nil {
		delete(mn.byDirectAddr, old.String())
	}
	p.directAddr.Store(addr)
	mn.byDirectAddr[addr.String()] = p
	log.Printf("peer %s: learned direct-path candidate %s", idHex[:8], addr)
}

// sendInit mirrors oneqtunel.Peer._send_init: build and send a fresh INIT, recording it as the
// one pending RESP (and when it was sent, for maintainLoop's retry/renewal spacing). The handshake
// always goes over the relay, even once a direct path exists — see the file header.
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
	if err := mn.sendHandshakeMsg(p.id, msg); err != nil {
		log.Printf("peer %s: send INIT: %v", p.idHex[:8], err)
	}
}

// sendData mirrors the gist of oneqtunel.Peer._send_raw's path choice, simplified: prefer a
// confirmed, fresh direct path; otherwise send over the relay and, if the peer has a candidate
// address at all, also fire a copy straight at it as a probe (cheap — it's just UDP — and it's
// how a peer that has never heard from us directly gets its first chance to).
func (mn *meshNode) sendData(p *peerConn, ct []byte) error {
	addr := p.directAddr.Load()
	if mn.directConn == nil || addr == nil {
		return mn.mux.SendTo(p.id, ct)
	}
	if p.directConfirmed.Load() {
		if time.Since(time.Unix(0, p.lastDirectRx.Load())) <= directStale {
			_, err := mn.directConn.WriteToUDP(ct, addr)
			return err
		}
		p.directConfirmed.Store(false)
		log.Printf("peer %s: direct path stale, falling back to relay", p.idHex[:8])
	}
	err := mn.mux.SendTo(p.id, ct)
	mn.directConn.WriteToUDP(ct, addr) // best-effort probe; errors here don't fail the send
	return err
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
			if err := mn.sendData(p, pkt); err == nil {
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
		if len(payload) > 0 && payload[0] == tFrag {
			payload = mn.reasm.Feed(hexID(srcID), payload)
			if payload == nil {
				continue // incomplete; wait for the rest of this message's fragments
			}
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

// directRecvLoop reads the shared direct-path UDP socket: DATA packets only (the handshake always
// goes over the relay — see the file header), matched to a peer by source address. A packet that
// decrypts successfully is the proof the direct path actually works both ways, so it's what flips
// directConfirmed, not just having sent a probe.
func (mn *meshNode) directRecvLoop() {
	buf := make([]byte, 2048)
	for {
		n, from, err := mn.directConn.ReadFromUDP(buf)
		if err != nil {
			return
		}
		data := buf[:n]
		if len(data) == 0 || data[0] != mData {
			continue // handshake fragments and anything else don't travel this path
		}
		mn.mu.RLock()
		p := mn.byDirectAddr[from.String()]
		mn.mu.RUnlock()
		if p == nil {
			continue // not (yet) a known peer's candidate address
		}
		sess := p.sess.Load()
		if sess == nil {
			continue
		}
		pt := sess.Decrypt(data)
		if pt == nil {
			continue
		}
		if !p.directConfirmed.Swap(true) {
			log.Printf("peer %s: direct path confirmed (%s)", p.idHex[:8], from)
		}
		p.lastDirectRx.Store(time.Now().UnixNano())
		if len(pt) == 0 {
			continue // the peer's keepalive; nothing to deliver, but it still proves the path works
		}
		if err := writeToTUN(mn.dev, pt); err != nil {
			log.Printf("TUN write: %v", err)
		}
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
		if err := mn.sendHandshakeMsg(p.id, msg); err != nil {
			log.Printf("peer %s: send RESP: %v", p.idHex[:8], err)
			return
		}
		// unconditional: this also handles the peer renewing its session with us, not just the
		// first handshake — a fresh INIT always wins, matching oneqtunel's resp_create path.
		p.sess.Store(NewMSession(sendKey, recvKey, false, 1, senderIdx))
		p.directConfirmed.Store(false) // a new session invalidates whatever the old one had proven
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
		p.directConfirmed.Store(false)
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
		if err := writeToTUN(mn.dev, pt); err != nil {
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
		if err := mn.sendData(p, ct); err != nil {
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
