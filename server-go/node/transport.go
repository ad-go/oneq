// transport abstracts "send a protocol message to the peer" / "receive the next one from it" over
// a raw UDP socket (direct P2P, main.go's original two-node mode): the handshake and the TUN<->wire
// pumps for that mode work against this interface. Relay mode (2026-11-09, extended to multiple
// peers later the same day) is many-to-one over a single WebSocket instead of one-peer-per-socket,
// so it gets its own multiplexer, relayMux, rather than forcing the single-peer Send/Recv shape.
package main

import (
	"encoding/hex"
	"errors"
	"net"
	"sync"

	"github.com/gorilla/websocket"
)

type transport interface {
	Send(msg []byte) error
	Recv() ([]byte, error)
	Close() error
}

// --- direct UDP: handshake messages (INIT/RESP) are fragmented on the wire (fragment.go),
// matching the real Python node, which always does — both are bigger than maxDgram (1200B). DATA
// packets are sent as a single datagram, never fragmented, in Python or here. ---

type udpTransport struct {
	conn   *net.UDPConn
	remote *net.UDPAddr
	reasm  *Reassembler
}

func newUDPTransport(conn *net.UDPConn, remote *net.UDPAddr) *udpTransport {
	return &udpTransport{conn: conn, remote: remote, reasm: NewReassembler()}
}

func (t *udpTransport) Send(msg []byte) error {
	if len(msg) == 0 || (msg[0] != mInit && msg[0] != mResp) {
		_, err := t.conn.WriteToUDP(msg, t.remote)
		return err
	}
	frags, err := Fragment(msg)
	if err != nil {
		return err
	}
	for _, f := range frags {
		if _, err := t.conn.WriteToUDP(f, t.remote); err != nil {
			return err
		}
	}
	return nil
}

func (t *udpTransport) Recv() ([]byte, error) {
	buf := make([]byte, 2048) // every datagram direct mode receives is now <= maxDgram (1200B, handshake fragments) or a DATA packet (TUN MTU + overhead)
	for {
		n, from, err := t.conn.ReadFromUDP(buf)
		if err != nil {
			return nil, err
		}
		if from.String() != t.remote.String() {
			continue // not our configured peer; direct mode talks to exactly one address
		}
		dgram := buf[:n]
		if len(dgram) > 0 && dgram[0] == tFrag {
			if msg := t.reasm.Feed(from.String(), dgram); msg != nil {
				return msg, nil
			}
			continue // incomplete; wait for the rest of this message's fragments
		}
		return dgram, nil
	}
}

func (t *udpTransport) Close() error { return t.conn.Close() }

// --- via relay: GET /v1/relay?comm=X&node=HEX32 (WebSocket), binary frames are
// dst_node_id(16) + payload outbound, src_node_id(16) + payload inbound — see server-go/main.go's
// handleRelay and server/oneqrelay.py's h_relay/route for the server side of this framing.
//
// relayMux multiplexes that one WebSocket across every peer this node talks to: writes carry the
// destination peer's id and are serialized (gorilla/websocket forbids concurrent writers), reads
// come back tagged with the sender's id and are dispatched by the caller (mesh.go) rather than
// filtered here, since unlike udpTransport this is not talking to just one peer. ---

type relayMux struct {
	ws    *websocket.Conn
	wmu   sync.Mutex
}

func newRelayMux(ws *websocket.Conn) *relayMux { return &relayMux{ws: ws} }

func (m *relayMux) SendTo(peerID, msg []byte) error {
	frame := make([]byte, 0, 16+len(msg))
	frame = append(frame, peerID...)
	frame = append(frame, msg...)
	m.wmu.Lock()
	defer m.wmu.Unlock()
	return m.ws.WriteMessage(websocket.BinaryMessage, frame)
}

// RecvFrom blocks for the next frame from any peer. Only one goroutine may call it (the mesh's
// single dispatch loop) since websocket.Conn also forbids concurrent readers.
func (m *relayMux) RecvFrom() (peerID, payload []byte, err error) {
	for {
		mt, data, err := m.ws.ReadMessage()
		if err != nil {
			return nil, nil, err
		}
		if mt != websocket.BinaryMessage || len(data) <= 16 {
			continue
		}
		return data[:16], data[16:], nil
	}
}

func (m *relayMux) Close() error { return m.ws.Close() }

var errBadPeerID = errors.New("peer node id must be 32 hex characters")

func parseNodeIDHex(s string) ([]byte, error) {
	b, err := hex.DecodeString(s)
	if err != nil || len(b) != 16 {
		return nil, errBadPeerID
	}
	return b, nil
}
