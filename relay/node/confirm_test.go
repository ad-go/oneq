package main

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/gorilla/websocket"
)

// oneqnode.py 0.0.3+ makes a responder session current only on the initiator's first packet, so the
// initiator has to send one as soon as it has consumed the RESP, not at its next keepalive (25s).
func TestInitiatorConfirmsNewSession(t *testing.T) {
	me, err := GenerateIdentity()
	if err != nil {
		t.Fatal(err)
	}
	peer, err := GenerateIdentity()
	if err != nil {
		t.Fatal(err)
	}
	init, st, err := InitCreate(me, peer.Pub, 1, 0)
	if err != nil {
		t.Fatal(err)
	}
	_, ck, h, E, ek, senderIdx, err := InitConsume(peer, me.Pub, init)
	if err != nil {
		t.Fatal(err)
	}
	resp, sendKey, recvKey, err := RespCreate(peer, me.Pub, ck, h, E, ek, 1, senderIdx)
	if err != nil {
		t.Fatal(err)
	}
	responder := NewMSession(sendKey, recvKey, false, 1, senderIdx)

	frames := make(chan []byte, 4)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		c, err := (&websocket.Upgrader{}).Upgrade(w, r, nil)
		if err != nil {
			return
		}
		defer c.Close()
		for {
			_, data, err := c.ReadMessage()
			if err != nil {
				return
			}
			frames <- data
		}
	}))
	defer srv.Close()
	ws, _, err := websocket.DefaultDialer.Dial("ws"+strings.TrimPrefix(srv.URL, "http"), nil)
	if err != nil {
		t.Fatal(err)
	}
	defer ws.Close()

	mn := newTestMeshNode(me, nil)
	mn.mux = newRelayMux(ws)
	p := &peerConn{id: []byte("0123456789abcdef"), idHex: "0123456789abcdef", pub: peer.Pub, initiator: true,
		pendingInit: st, lastInit: time.Now()}
	mn.handleFrame(p, resp)

	select {
	case f := <-frames:
		pkt := f[16:]
		if len(pkt) != dataHdr+tagLen || pkt[0] != mData {
			t.Fatalf("expected an empty DATA packet, got %d bytes of type %d", len(pkt), pkt[0])
		}
		responder.Decrypt(pkt)
		if responder.window.Check(0) {
			t.Fatal("the responder could not authenticate the confirmation")
		}
	case <-time.After(2 * time.Second):
		t.Fatal("the initiator sent nothing after the RESP")
	}
}

// A keepalive is an empty packet: it must decrypt to an empty, non-nil slice, because every caller
// takes nil for a packet that failed authentication (and would not count it as proof of the path).
func TestDecryptEmptyPacketIsNotAFailure(t *testing.T) {
	key := make([]byte, 32)
	a, b := NewMSession(key, key, true, 1, 1), NewMSession(key, key, false, 1, 1)
	pkt, err := a.Encrypt(nil, mData)
	if err != nil {
		t.Fatal(err)
	}
	if pt := b.Decrypt(pkt); pt == nil || len(pt) != 0 {
		t.Fatalf("want an empty non-nil plaintext, got %#v", pt)
	}
	if b.Decrypt(pkt) != nil {
		t.Fatal("a replayed packet must still be refused")
	}
}
