package main

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/gorilla/websocket"
)

// echoUpgrade is a bare WS endpoint with no auth, used only to get real *websocket.Conn values to
// register into a controlHub — the hub's own register/push/unregister logic doesn't care who
// authenticated the connection, that's handleNodeControl's job, tested separately below.
func echoUpgrade(t *testing.T, hub *controlHub, key string) *httptest.Server {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		conn, err := controlUpgrader.Upgrade(w, r, nil)
		if err != nil {
			return
		}
		hub.register(key, conn)
		defer hub.unregister(key, conn)
		for {
			if _, _, err := conn.ReadMessage(); err != nil {
				return
			}
		}
	}))
	t.Cleanup(srv.Close)
	return srv
}

func dialWS(t *testing.T, srv *httptest.Server) *websocket.Conn {
	t.Helper()
	u := "ws" + strings.TrimPrefix(srv.URL, "http")
	conn, _, err := websocket.DefaultDialer.Dial(u, nil)
	if err != nil {
		t.Fatalf("dial: %v", err)
	}
	t.Cleanup(func() { conn.Close() })
	return conn
}

func TestControlHubPushNotConnected(t *testing.T) {
	hub := newControlHub()
	sent, err := hub.push("oneq/deadbeef", &controlMsg{})
	if err != nil {
		t.Fatalf("push to nobody: %v", err)
	}
	if sent {
		t.Fatal("push reported sent with no connection registered")
	}
}

func TestControlHubPushDeliversToRegistered(t *testing.T) {
	hub := newControlHub()
	srv := echoUpgrade(t, hub, "oneq/node1")
	client := dialWS(t, srv)

	// give the server goroutine a moment to run register() before pushing.
	waitUntil(t, func() bool {
		hub.mu.Lock()
		defer hub.mu.Unlock()
		return hub.conns["oneq/node1"] != nil
	})

	name := "Pixel"
	sent, err := hub.push("oneq/node1", &controlMsg{DeviceName: &name})
	if err != nil {
		t.Fatalf("push: %v", err)
	}
	if !sent {
		t.Fatal("push reported not sent for a registered connection")
	}
	_, data, err := client.ReadMessage()
	if err != nil {
		t.Fatalf("client read: %v", err)
	}
	var got controlMsg
	if err := json.Unmarshal(data, &got); err != nil {
		t.Fatalf("unmarshal pushed message: %v", err)
	}
	if got.DeviceName == nil || *got.DeviceName != "Pixel" {
		t.Fatalf("got %+v, want DeviceName=Pixel", got)
	}
}

func TestControlHubReconnectReplacesOldConn(t *testing.T) {
	hub := newControlHub()
	srv := echoUpgrade(t, hub, "oneq/node1")
	first := dialWS(t, srv)
	waitUntil(t, func() bool {
		hub.mu.Lock()
		defer hub.mu.Unlock()
		return hub.conns["oneq/node1"] != nil
	})
	hub.mu.Lock()
	firstServerConn := hub.conns["oneq/node1"]
	hub.mu.Unlock()

	dialWS(t, srv) // second connection for the same key, server-side object differs from firstServerConn
	waitUntil(t, func() bool {
		hub.mu.Lock()
		defer hub.mu.Unlock()
		c := hub.conns["oneq/node1"]
		return c != nil && c != firstServerConn
	})

	// the old connection should now be closed server-side (register() closes a replaced entry).
	if _, _, err := first.ReadMessage(); err == nil {
		t.Fatal("expected the replaced connection to be closed")
	}

	sent, err := hub.push("oneq/node1", &controlMsg{})
	if err != nil || !sent {
		t.Fatalf("push after reconnect: sent=%v err=%v", sent, err)
	}
}

func TestHandleNodeControlRejectsBadPoP(t *testing.T) {
	store := newTestStoreForUsers(t)
	auth := newAuthStore(make([]byte, 32), store)
	if err := auth.addUser("oneq", "alice", "testpassword1", "user"); err != nil {
		t.Fatal(err)
	}
	token, ok := auth.login("oneq", "alice", "testpassword1")
	if !ok {
		t.Fatal("login failed")
	}
	hub := newControlHub()
	popSecret := popServerKey(make([]byte, 32))
	mux := http.NewServeMux()
	mux.HandleFunc("GET /v1/c/{comm}/n/{nid}/control", requireAuth(auth, handleNodeControl(hub, popSecret)))
	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)

	u := "ws" + strings.TrimPrefix(srv.URL, "http") + "/v1/c/oneq/n/00112233445566778899aabbccddeeff/control?pop=" + url.QueryEscape("not-base64!!")
	header := http.Header{"Authorization": {"Bearer " + token}}
	_, resp, err := websocket.DefaultDialer.Dial(u, header)
	if err == nil {
		t.Fatal("expected the handshake to fail for a garbage pop param")
	}
	if resp == nil || resp.StatusCode != http.StatusBadRequest {
		status := "<nil response>"
		if resp != nil {
			status = resp.Status
		}
		t.Fatalf("got %s, want 400", status)
	}
}

func TestHandleNodeControlRejectsWrongCommunity(t *testing.T) {
	store := newTestStoreForUsers(t)
	auth := newAuthStore(make([]byte, 32), store)
	if err := auth.addUser("oneq", "alice", "testpassword1", "user"); err != nil {
		t.Fatal(err)
	}
	token, ok := auth.login("oneq", "alice", "testpassword1")
	if !ok {
		t.Fatal("login failed")
	}
	hub := newControlHub()
	popSecret := popServerKey(make([]byte, 32))
	mux := http.NewServeMux()
	mux.HandleFunc("GET /v1/c/{comm}/n/{nid}/control", requireAuth(auth, handleNodeControl(hub, popSecret)))
	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)

	// a valid "oneq" bearer token must not open a control channel for another community.
	u := "ws" + strings.TrimPrefix(srv.URL, "http") + "/v1/c/othercomm/n/00112233445566778899aabbccddeeff/control?pop=" + url.QueryEscape("x")
	header := http.Header{"Authorization": {"Bearer " + token}}
	_, resp, err := websocket.DefaultDialer.Dial(u, header)
	if err == nil {
		t.Fatal("expected the handshake to fail for a token from another community")
	}
	if resp == nil || resp.StatusCode != http.StatusForbidden {
		status := "<nil response>"
		if resp != nil {
			status = resp.Status
		}
		t.Fatalf("got %s, want 403", status)
	}
}

func TestHandleAdminPushConfig(t *testing.T) {
	store := newTestStoreForUsers(t)
	if err := store.CreateUser("oneq", "alice", "hash", "user", 10); err != nil {
		t.Fatal(err)
	}
	if err := store.UpsertNode("oneq", "aabbccddeeff00112233445566778899", &NodeRecord{
		Pub: "pub", Name: "node1", IP: "10.10.0.5", MAC: "02:00:00:00:00:01", Owner: "alice",
	}); err != nil {
		t.Fatal(err)
	}
	hub := newControlHub()

	// unknown node -> 404
	w := httptest.NewRecorder()
	req := httptest.NewRequest("POST", "/x", strings.NewReader(`{}`))
	req.SetPathValue("comm", "oneq")
	req.SetPathValue("nid", "ffffffffffffffffffffffffffffffff")
	handleAdminPushConfig(store, hub)(w, req)
	if w.Code != http.StatusNotFound {
		t.Fatalf("unknown node: got %d, want 404", w.Code)
	}

	// bad relay_urls -> 400
	w = httptest.NewRecorder()
	req = httptest.NewRequest("POST", "/x", strings.NewReader(`{"relay_urls":["not-a-url"]}`))
	req.SetPathValue("comm", "oneq")
	req.SetPathValue("nid", "aabbccddeeff00112233445566778899")
	handleAdminPushConfig(store, hub)(w, req)
	if w.Code != http.StatusBadRequest {
		t.Fatalf("bad relay_urls: got %d, want 400", w.Code)
	}

	// known node, not connected -> 200, sent:false
	w = httptest.NewRecorder()
	req = httptest.NewRequest("POST", "/x", strings.NewReader(`{"device_name":"foo"}`))
	req.SetPathValue("comm", "oneq")
	req.SetPathValue("nid", "aabbccddeeff00112233445566778899")
	handleAdminPushConfig(store, hub)(w, req)
	if w.Code != http.StatusOK {
		t.Fatalf("push to unconnected node: got %d, want 200", w.Code)
	}
	var out map[string]bool
	if err := json.Unmarshal(w.Body.Bytes(), &out); err != nil {
		t.Fatal(err)
	}
	if out["sent"] {
		t.Fatal("expected sent:false for an unconnected node")
	}
}

// waitUntil polls cond for up to ~2s — avoids a fixed sleep for the server goroutine in
// echoUpgrade to reach hub.register() after the client's Dial returns.
func waitUntil(t *testing.T, cond func() bool) {
	t.Helper()
	for i := 0; i < 200; i++ {
		if cond() {
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatal("condition never became true")
}
