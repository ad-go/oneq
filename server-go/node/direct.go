// direct.go: the two-instance direct-UDP mode's session, mirroring mesh.go's peerConn/meshNode but
// for exactly one peer addressed implicitly by the transport (udpTransport is already bound to one
// remote address) rather than by node id over a shared multiplexed connection. Session maintenance
// (renewal before REJECT_AFTER, keepalives) is the same oneqtunel.py-mirroring logic as mesh.go's,
// duplicated rather than shared since the two don't send the same way (tr.Send(msg) here, vs
// mux.SendTo(id, msg) there) — see mesh.go's header for why that logic exists at all.
package main

import (
	"log"
	"sync"
	"sync/atomic"
	"time"
)

type directPeer struct {
	me       *Identity
	peerPub  []byte
	tr       transport
	dev      *tapDevice
	initiate bool

	sess   atomic.Pointer[MSession]
	lastTx atomic.Int64

	hsMu        sync.Mutex
	pendingInit *InitState
	lastInit    time.Time
}

// newDirectPeer sends the first INIT immediately if we're the initiator (-initiate); maintainLoop
// takes over retrying and, later, renewing it.
func newDirectPeer(me *Identity, peerPub []byte, tr transport, dev *tapDevice, initiate bool) *directPeer {
	d := &directPeer{me: me, peerPub: peerPub, tr: tr, dev: dev, initiate: initiate}
	if initiate {
		d.sendInit()
	}
	return d
}

func (d *directPeer) sendInit() {
	msg, st, err := InitCreate(d.me, d.peerPub, 1, 0)
	if err != nil {
		log.Printf("InitCreate: %v", err)
		return
	}
	d.hsMu.Lock()
	d.pendingInit = st
	d.lastInit = time.Now()
	d.hsMu.Unlock()
	if err := d.tr.Send(msg); err != nil {
		log.Printf("send INIT: %v", err)
	}
}

func (d *directPeer) maintainLoop() {
	ticker := time.NewTicker(tickInterval)
	defer ticker.Stop()
	for now := range ticker.C {
		d.tick(now)
	}
}

func (d *directPeer) tick(now time.Time) {
	sess := d.sess.Load()
	if sess != nil && !sess.Usable() {
		d.sess.Store(nil)
		log.Printf("session expired")
		sess = nil
	}
	if d.initiate && (sess == nil || sess.Age() >= rekeyAfter) {
		d.hsMu.Lock()
		// see mesh.go's tick for why pendingInit (not just hsRetry spacing) gates a retry here too.
		due := now.Sub(d.lastInit) >= hsRetry && (d.pendingInit == nil || now.Sub(d.lastInit) >= initPendingTimeout)
		d.hsMu.Unlock()
		if due {
			d.sendInit()
		}
	}
	if sess != nil && now.Sub(time.Unix(0, d.lastTx.Load())) >= keepaliveEvery {
		if pkt, err := sess.Encrypt(nil, mData); err == nil {
			if err := d.tr.Send(pkt); err == nil {
				d.lastTx.Store(now.UnixNano())
			}
		}
	}
}

func (d *directPeer) handleFrame(data []byte) {
	switch data[0] {
	case mInit:
		_, ck, h, E, ek, senderIdx, err := InitConsume(d.me, d.peerPub, data)
		if err != nil {
			return // not a valid INIT yet; keep waiting
		}
		msg, sendKey, recvKey, err := RespCreate(d.me, d.peerPub, ck, h, E, ek, 1, senderIdx)
		if err != nil {
			log.Printf("RespCreate: %v", err)
			return
		}
		if err := d.tr.Send(msg); err != nil {
			log.Printf("send RESP: %v", err)
			return
		}
		d.sess.Store(NewMSession(sendKey, recvKey, false, 1, senderIdx)) // also handles the peer renewing with us
		log.Printf("session established (responder)")
	case mResp:
		d.hsMu.Lock()
		st := d.pendingInit
		d.hsMu.Unlock()
		if st == nil {
			return
		}
		sendKey, recvKey, peerIdx, err := RespConsume(d.me, st, data)
		if err != nil {
			return
		}
		d.hsMu.Lock()
		d.pendingInit = nil
		d.hsMu.Unlock()
		d.sess.Store(NewMSession(sendKey, recvKey, true, 1, peerIdx))
		log.Printf("session established (initiator)")
		// the responder makes the session current on our first packet: see meshNode.confirm
		if pkt, err := d.sess.Load().Encrypt(nil, mData); err != nil {
			log.Printf("confirm session: %v", err)
		} else if err := d.tr.Send(pkt); err != nil {
			log.Printf("confirm session: %v", err)
		}
	case mData:
		sess := d.sess.Load()
		if sess == nil {
			return
		}
		pt := sess.Decrypt(data)
		if len(pt) == 0 {
			return // decrypt failure, or just the peer's keepalive — either way, nothing to deliver
		}
		if err := writeToTAP(d.dev, pt); err != nil {
			log.Printf("TAP write: %v", err)
		}
	}
}

func (d *directPeer) dispatchLoop() {
	for {
		data, err := d.tr.Recv()
		if err != nil {
			log.Fatalf("recv: %v", err)
		}
		if len(data) == 0 {
			continue
		}
		d.handleFrame(data)
	}
}

func (d *directPeer) pumpTunOut() {
	bufs := [][]byte{make([]byte, 2048)}
	sizes := make([]int, 1)
	for {
		n, err := d.dev.Read(bufs, sizes, 0)
		if err != nil {
			log.Fatalf("TAP read: %v", err)
		}
		if n == 0 {
			continue
		}
		sess := d.sess.Load()
		if sess == nil {
			continue // handshake hasn't completed (or is being renewed); drop rather than queue
		}
		ct, err := sess.Encrypt(bufs[0][:sizes[0]], mData)
		if err != nil {
			continue // session expired; maintainLoop will renew it shortly
		}
		if err := d.tr.Send(ct); err != nil {
			log.Printf("send DATA: %v", err)
			continue
		}
		d.lastTx.Store(time.Now().UnixNano())
	}
}
