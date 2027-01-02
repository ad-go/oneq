package main

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestEnrollmentIsUsedOnceAndExpires(t *testing.T) {
	dir := t.TempDir()
	store, err := OpenStore(filepath.Join(dir, "r.db"), filepath.Join(dir, "k"))
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	if err := newAuthStore([]byte("s"), store).addUser("home", "ana", "long password", "user"); err != nil {
		t.Fatal(err)
	}
	mux := http.NewServeMux()
	mux.HandleFunc("POST /admin/api/c/{comm}/users/{user}/enroll", handleAdminEnroll(store))
	mux.HandleFunc("POST /v1/enroll", handleEnroll(store, nil))
	do := func(path, body string) (int, map[string]any) {
		w := httptest.NewRecorder()
		mux.ServeHTTP(w, httptest.NewRequest("POST", "https://relay.example:8443"+path, strings.NewReader(body)))
		out := map[string]any{}
		json.Unmarshal(w.Body.Bytes(), &out)
		return w.Code, out
	}
	code, made := do("/admin/api/c/home/users/ana/enroll", `{"name":"laptop"}`)
	if code != 200 {
		t.Fatalf("create: %d", code)
	}
	link := made["link"].(string)
	secret := link[strings.LastIndex(link, "/")+1:]
	if !strings.HasPrefix(link, "oneq://relay.example:8443/") || !enrollCodeRe.MatchString(secret) {
		t.Fatalf("link %q", link)
	}
	if !enrollFileRe.MatchString("oneq-client-windows-x64~relay.example+8443~" + secret + ".msi") {
		t.Fatal("the file name does not match")
	}
	if made["page"] != "https://relay.example:8443/enroll#"+secret {
		t.Fatalf("page %v", made["page"])
	}
	code, got := do("/v1/enroll", `{"code":"`+secret+`"}`)
	s, _ := got["settings"].(map[string]any)
	if code != 200 || s["user"] != "ana" || s["community"] != "home" || s["name"] != "laptop" || s["password"] != nil {
		t.Fatalf("redeem: %d %v", code, got)
	}
	if code, _ := do("/v1/enroll", `{"code":"`+secret+`"}`); code != 404 {
		t.Fatalf("second use: %d", code)
	}
	old, err := store.addEnrollment("home", "ana", "", time.Now().Add(-enrollTTL-time.Second))
	if err != nil {
		t.Fatal(err)
	}
	if code, _ := do("/v1/enroll", `{"code":"`+old+`"}`); code != 404 {
		t.Fatalf("expired: %d", code)
	}
	if code, _ := do("/admin/api/c/home/users/nobody/enroll", `{}`); code != 404 {
		t.Fatalf("unknown user: %d", code)
	}
}
