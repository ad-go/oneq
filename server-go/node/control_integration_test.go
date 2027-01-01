package main

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/url"
	"os/exec"
	"path/filepath"
	"testing"
	"time"

	"github.com/gorilla/websocket"
)

// TestControlChannelAgainstRealRelay runs a real relay binary and a real node identity (same
// pattern as TestAnnounceAgainstRealRelay) through the whole control-channel path: login, dial the
// control WebSocket with a real PoP proof, have the admin page push a config message over HTTP,
// and confirm the node side of the WebSocket actually receives it with the right fields. Also
// confirms a garbage PoP is rejected at the handshake, over the real wire (not a mock).
func TestControlChannelAgainstRealRelay(t *testing.T) {
	dir := t.TempDir()
	relayBin := filepath.Join(dir, "oneqrelay-go-test.exe")
	build := exec.Command("go", "build", "-o", relayBin, ".")
	build.Dir = ".."
	if out, err := build.CombinedOutput(); err != nil {
		t.Fatalf("build relay: %v: %s", err, out)
	}

	const addr = "127.0.0.1:18090"
	const adminPassword = "test-admin-password-123" // -admin-password is documented fine for "a quick local test" (main.go); not a real credential
	relay := exec.Command(relayBin,
		"-addr", addr,
		"-db", filepath.Join(dir, "test.db"),
		"-master-key-file", filepath.Join(dir, "master.key"),
		"-community", "oneq/10.10.0.0/24",
		"-seed-user", "oneq/alice/testpassword1/user",
		"-admin-password", adminPassword,
	)
	if err := relay.Start(); err != nil {
		t.Fatalf("start relay: %v", err)
	}
	t.Cleanup(func() { relay.Process.Kill(); relay.Wait() })

	deadline := time.Now().Add(10 * time.Second)
	for {
		resp, err := http.Get("http://" + addr + "/v1/health")
		if err == nil {
			resp.Body.Close()
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("relay never came up on %s: %v", addr, err)
		}
		time.Sleep(100 * time.Millisecond)
	}

	me, err := GenerateIdentity()
	if err != nil {
		t.Fatal(err)
	}
	rc, err := dialRelayClient([]string{"http://" + addr}, "oneq", "alice", "testpassword1", nil)
	if err != nil {
		t.Fatalf("login: %v", err)
	}
	myIDHex := hexID(me.NodeID())
	if _, err := rc.RegisterNode("oneq", myIDHex, me.Pub, "control-test-node", freshPoP(rc, me, "oneq", myIDHex)); err != nil {
		t.Fatalf("register: %v", err)
	}

	// --- bad PoP must be rejected at the handshake ---
	badURL := "ws://" + addr + "/v1/c/oneq/n/" + myIDHex + "/control?pop=" + url.QueryEscape("not-valid-base64!!")
	_, resp, err := websocket.DefaultDialer.Dial(badURL, http.Header{"Authorization": {"Bearer " + rc.token}})
	if err == nil {
		t.Fatal("expected a garbage pop param to be rejected")
	}
	if resp == nil || resp.StatusCode != http.StatusBadRequest {
		status := "<nil>"
		if resp != nil {
			status = resp.Status
		}
		t.Fatalf("bad pop: got %s, want 400", status)
	}

	// --- real PoP: handshake must succeed ---
	pop := freshPoP(rc, me, "oneq", myIDHex)
	if pop == nil {
		t.Fatal("freshPoP returned nil")
	}
	popJSON, err := json.Marshal(pop)
	if err != nil {
		t.Fatal(err)
	}
	popB64 := base64.StdEncoding.EncodeToString(popJSON)
	goodURL := "ws://" + addr + "/v1/c/oneq/n/" + myIDHex + "/control?pop=" + url.QueryEscape(popB64)
	conn, _, err := websocket.DefaultDialer.Dial(goodURL, http.Header{"Authorization": {"Bearer " + rc.token}})
	if err != nil {
		t.Fatalf("real pop dial: %v", err)
	}
	t.Cleanup(func() { conn.Close() })

	// --- admin login, then push-config, then confirm the node's socket gets it ---
	loginBody, _ := json.Marshal(map[string]string{"username": "admin", "password": adminPassword})
	loginResp, err := http.Post("http://"+addr+"/admin/api/login", "application/json", bytes.NewReader(loginBody))
	if err != nil {
		t.Fatalf("admin login: %v", err)
	}
	defer loginResp.Body.Close()
	if loginResp.StatusCode != http.StatusOK {
		t.Fatalf("admin login: %s", loginResp.Status)
	}
	var loginOut struct{ Token string }
	if err := json.NewDecoder(loginResp.Body).Decode(&loginOut); err != nil {
		t.Fatal(err)
	}

	pushBody, _ := json.Marshal(map[string]any{"device_name": "pushed-name", "exit_node": true})
	pushReq, _ := http.NewRequest("POST", "http://"+addr+"/admin/api/c/oneq/nodes/"+myIDHex+"/push-config", bytes.NewReader(pushBody))
	pushReq.Header.Set("Authorization", "Bearer "+loginOut.Token)
	pushReq.Header.Set("Content-Type", "application/json")
	pushResp, err := http.DefaultClient.Do(pushReq)
	if err != nil {
		t.Fatalf("push-config: %v", err)
	}
	defer pushResp.Body.Close()
	if pushResp.StatusCode != http.StatusOK {
		t.Fatalf("push-config: %s", pushResp.Status)
	}
	var pushOut struct{ Sent bool }
	if err := json.NewDecoder(pushResp.Body).Decode(&pushOut); err != nil {
		t.Fatal(err)
	}
	if !pushOut.Sent {
		t.Fatal("push-config reported sent:false even though the control socket is connected")
	}

	conn.SetReadDeadline(time.Now().Add(5 * time.Second))
	_, data, err := conn.ReadMessage()
	if err != nil {
		t.Fatalf("node did not receive the pushed message: %v", err)
	}
	var msg controlMsg
	if err := json.Unmarshal(data, &msg); err != nil {
		t.Fatalf("bad pushed message: %v: %s", err, data)
	}
	if msg.DeviceName == nil || *msg.DeviceName != "pushed-name" {
		t.Fatalf("got device_name %v, want pushed-name", msg.DeviceName)
	}
	if msg.ExitNode == nil || !*msg.ExitNode {
		t.Fatalf("got exit_node %v, want true", msg.ExitNode)
	}
}
