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

// --- direct UDP (unchanged behavior from before relay support) ---

type udpTransport struct {
	conn   *net.UDPConn
	remote *net.UDPAddr
}

func (t *udpTransport) Send(msg []byte) error {
	_, err := t.conn.WriteToUDP(msg, t.remote)
	return err
}

func (t *udpTransport) Recv() ([]byte, error) {
	buf := make([]byte, initLen+64) // INIT_LEN (2349) is the largest message; see the 2026-11-09 session notes for the truncation bug this avoids
	for {
		n, from, err := t.conn.ReadFromUDP(buf)
		if err != nil {
			return nil, err
		}
		if from.String() != t.remote.String() {
			continue // not our configured peer; direct mode talks to exactly one address
		}
		return buf[:n], nil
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
