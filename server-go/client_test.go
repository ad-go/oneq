package main

import (
	"bytes"
	"encoding/hex"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/gorilla/websocket"
)

func dial(t *testing.T, wsURL, comm, node, token string) *websocket.Conn {
	t.Helper()
	u := wsURL + "?comm=" + comm + "&node=" + node
	header := http.Header{"Authorization": {"Bearer " + token}}
	c, _, err := websocket.DefaultDialer.Dial(u, header)
	if err != nil {
		t.Fatalf("dial %s: %v", node, err)
	}
	return c
}

func TestRelayDeliversFrame(t *testing.T) {
	dir := t.TempDir()
	store, err := OpenStore(filepath.Join(dir, "test.db"), filepath.Join(dir, "master.key"))
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	secret, err := store.FederationSecret()
	if err != nil {
		t.Fatal(err)
	}
	auth := newAuthStore(secret, store)
	comm := "oneqtest"
	if err := auth.addUser(comm, "alice", "password123", "user"); err != nil {
		t.Fatal(err)
	}
	token, ok := auth.login(comm, "alice", "password123")
	if !ok {
		t.Fatal("test login failed")
	}

	reg := newRegistry()
	srv := httptest.NewServer(http.HandlerFunc(handleRelay(reg, nil, auth)))
	defer srv.Close()
	wsURL := "ws" + strings.TrimPrefix(srv.URL, "http")

	nodeA := "11111111111111111111111111111111"[:32]
	nodeB := "22222222222222222222222222222222"[:32]

	connA := dial(t, wsURL, comm, nodeA, token)
	defer connA.Close()
	connB := dial(t, wsURL, comm, nodeB, token)
	defer connB.Close()

	time.Sleep(100 * time.Millisecond) // let both registrations land

	dstB, _ := hex.DecodeString(nodeB)
	payload := []byte("hello from A, relayed by Go")
	frame := append(append([]byte{}, dstB...), payload...)
	if err := connA.WriteMessage(websocket.BinaryMessage, frame); err != nil {
		t.Fatalf("write: %v", err)
	}

	connB.SetReadDeadline(time.Now().Add(2 * time.Second))
	mt, data, err := connB.ReadMessage()
	if err != nil {
		t.Fatalf("B did not receive relayed frame: %v", err)
	}
	if mt != websocket.BinaryMessage || len(data) <= 16 {
		t.Fatalf("unexpected message: type=%d len=%d", mt, len(data))
	}
	srcA, _ := hex.DecodeString(nodeA)
	if !bytes.Equal(data[:16], srcA) {
		t.Fatalf("src mismatch: got %x want %x", data[:16], srcA)
	}
	if !bytes.Equal(data[16:], payload) {
		t.Fatalf("payload mismatch: got %q want %q", data[16:], payload)
	}
	t.Logf("OK: B received src=%x payload=%q", data[:16], data[16:])
}
