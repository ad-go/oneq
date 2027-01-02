package main

import (
	"encoding/json"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestWaitingDeviceGetsPushedSettings(t *testing.T) {
	dir := t.TempDir()
	store, err := OpenStore(filepath.Join(dir, "db"), filepath.Join(dir, "key"))
	must(t, err)
	defer store.Close()
	must(t, store.EnsureCommunity("main", "10.9.9.0/24", 1220, 253))
	must(t, store.AddUser("main", "ana", "h", "user", 5))
	list := newWaitingList()
	now := time.Now()
	list.now = func() time.Time { return now }

	ask := func() (int, map[string]any) {
		req := httptest.NewRequest("POST", "/v1/waiting", strings.NewReader(`{"token":"`+strings.Repeat("ab", 32)+`","name":"pc\u0007-1","os":"windows"}`))
		w := httptest.NewRecorder()
		list.handleAsk()(w, req)
		var out map[string]any
		json.Unmarshal(w.Body.Bytes(), &out)
		return w.Code, out
	}
	code, out := ask()
	if code != 202 || len(out["code"].(string)) != 4 {
		t.Fatalf("first question: %d %v", code, out)
	}
	w := httptest.NewRecorder()
	list.handleList()(w, httptest.NewRequest("GET", "/admin/api/waiting", nil))
	var l struct{ Devices []waitingDevice }
	must(t, json.Unmarshal(w.Body.Bytes(), &l))
	if len(l.Devices) != 1 || l.Devices[0].Name != "pc-1" || l.Devices[0].Code != out["code"] {
		t.Fatalf("list: %s", w.Body.String())
	}

	push := func(user, device string) int {
		req := httptest.NewRequest("POST", "https://relay.example.org/", strings.NewReader(`{"device":"`+device+`","name":"lap-1"}`))
		req.SetPathValue("comm", "main")
		req.SetPathValue("user", user)
		w := httptest.NewRecorder()
		list.handlePush(store, nil)(w, req)
		return w.Code
	}
	if c := push("nobody", l.Devices[0].ID); c != 404 {
		t.Fatalf("unknown user: %d", c)
	}
	if c := push("ana", "missing"); c != 404 {
		t.Fatalf("unknown device: %d", c)
	}
	if c := push("ana", l.Devices[0].ID); c != 200 {
		t.Fatalf("push: %d", c)
	}
	code, out = ask()
	s, _ := out["settings"].(map[string]any)
	if code != 200 || s["user"] != "ana" || s["community"] != "main" || s["name"] != "lap-1" || s["password"] != nil {
		t.Fatalf("settings: %d %v", code, out)
	}
	if code, _ = ask(); code != 202 {
		t.Fatalf("settings handed out twice: %d", code)
	}
	now = now.Add(waitingTTL + time.Second)
	list.mu.Lock()
	list.prune()
	n := len(list.byID)
	list.mu.Unlock()
	if n != 0 {
		t.Fatalf("a silent device stays listed: %d", n)
	}
}
