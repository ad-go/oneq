// transport abstracts "send a protocol message to the peer" / "receive the next one from it" over
// either a raw UDP socket (direct P2P, main.go's original mode) or a WebSocket connection to a
// relay's /v1/relay endpoint (new 2026-11-09: see relayclient.go). The handshake and the TUN<->wire
// pumps in main.go work against this interface, so the same code drives both paths.
package main

import (
	"encoding/hex"
	"errors"
	"net"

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
// handleRelay and server/oneqrelay.py's h_relay/route for the server side of this framing. ---

type relayTransport struct {
	ws       *websocket.Conn
	peerID   []byte // the 16-byte node id frames to/from the peer are tagged with
}

func (t *relayTransport) Send(msg []byte) error {
	frame := make([]byte, 0, 16+len(msg))
	frame = append(frame, t.peerID...)
	frame = append(frame, msg...)
	return t.ws.WriteMessage(websocket.BinaryMessage, frame)
}

func (t *relayTransport) Recv() ([]byte, error) {
	for {
		mt, data, err := t.ws.ReadMessage()
		if err != nil {
			return nil, err
		}
		if mt != websocket.BinaryMessage || len(data) <= 16 {
			continue
		}
		if !bytesEqual(data[:16], t.peerID) {
			continue // a frame from some other member; this prototype talks to exactly one peer
		}
		return data[16:], nil
	}
}

func (t *relayTransport) Close() error { return t.ws.Close() }

var errBadPeerID = errors.New("peer node id must be 32 hex characters")

func parseNodeIDHex(s string) ([]byte, error) {
	b, err := hex.DecodeString(s)
	if err != nil || len(b) != 16 {
		return nil, errBadPeerID
	}
	return b, nil
}
