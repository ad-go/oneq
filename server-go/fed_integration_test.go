package main

import (
	"bytes"
	"context"
	"encoding/hex"
	"net"
	"net/http"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/gorilla/websocket"
)

// startRelay boots a full relay (relay+fed) on a random local port and returns its base http:// URL,
// plus a token already valid for community "oneq" on this instance (each has its own user database,
// so each needs its own token — real federation shares a user store across instances, which this
// prototype doesn't do yet, see fed.go's header).
func startRelay(t *testing.T, origin string, secret []byte) (url string, reg *registry, fl *fedLinks, token string) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	store, err := OpenStore(filepath.Join(dir, "test.db"), filepath.Join(dir, "master.key"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { store.Close() })
	auth := newAuthStore(secret, store)
	if err := auth.addUser("oneq", "alice", "password123", "user"); err != nil {
		t.Fatal(err)
	}
	token, ok := auth.login("oneq", "alice", "password123")
	if !ok {
		t.Fatal("test login failed")
	}

	reg = newRegistry()
	fl = newFedLinks()
	mux := http.NewServeMux()
	mux.HandleFunc("/v1/relay", handleRelay(reg, fl, auth))
	mux.HandleFunc("/fed/v1/relay", handleFedAccept(origin, secret, fl, reg))
	srv := &http.Server{Handler: mux}
	go srv.Serve(ln)
	t.Cleanup(func() { srv.Close() })
	return "http://" + ln.Addr().String(), reg, fl, token
}

func TestFederationDeliversAcrossTwoRelays(t *testing.T) {
	secret := bytes.Repeat([]byte{0x42}, 32)
	urlA, _, _, tokenA := startRelay(t, "A", secret)
	urlB, regB, flB, tokenB := startRelay(t, "B", secret)

	// B dials out to A (A accepts inbound federation links; this mirrors x/y/z each dialing its peers).
	go func() {
		for {
			if err := dialFed(context.Background(), urlA, "B", secret, flB, regB); err == nil {
				return // link closed cleanly (test ended)
			}
			time.Sleep(50 * time.Millisecond)
		}
	}()

	// wait for the federation link to come up on both sides
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		if len(flB.all()) > 0 {
			break
		}
		time.Sleep(20 * time.Millisecond)
	}
	if len(flB.all()) == 0 {
		t.Fatal("federation link never established")
	}

	nodeOnA := "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
	nodeOnB := "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"
	comm := "oneq"

	wsA := "ws" + strings.TrimPrefix(urlA, "http") + "/v1/relay?comm=" + comm + "&node=" + nodeOnA
	wsB := "ws" + strings.TrimPrefix(urlB, "http") + "/v1/relay?comm=" + comm + "&node=" + nodeOnB
	connA, _, err := websocket.DefaultDialer.Dial(wsA, http.Header{"Authorization": {"Bearer " + tokenA}})
	if err != nil {
		t.Fatalf("dial node on A: %v", err)
	}
	defer connA.Close()
	connB, _, err := websocket.DefaultDialer.Dial(wsB, http.Header{"Authorization": {"Bearer " + tokenB}})
	if err != nil {
		t.Fatalf("dial node on B: %v", err)
	}
	defer connB.Close()

	time.Sleep(100 * time.Millisecond)

	dstB, _ := hex.DecodeString(nodeOnB)
	payload := []byte("cross-relay hello, A to B via federation")
	frame := append(append([]byte{}, dstB...), payload...)
	if err := connA.WriteMessage(websocket.BinaryMessage, frame); err != nil {
		t.Fatalf("write: %v", err)
	}

	connB.SetReadDeadline(time.Now().Add(3 * time.Second))
	_, data, err := connB.ReadMessage()
	if err != nil {
		t.Fatalf("node on B did not receive the federated frame: %v", err)
	}
	srcA, _ := hex.DecodeString(nodeOnA)
	if !bytes.Equal(data[:16], srcA) || !bytes.Equal(data[16:], payload) {
		t.Fatalf("frame mismatch: src=%x payload=%q", data[:16], data[16:])
	}
	t.Logf("OK: node on relay B received a frame from node on relay A, routed over federation")
}
