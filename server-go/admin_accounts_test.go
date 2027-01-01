package main

import (
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"
)

// An account with no community and role admin manages the whole relay, and stops when it is disabled.
func TestRelayAdministratorAccounts(t *testing.T) {
	dir := t.TempDir()
	store, err := OpenStore(filepath.Join(dir, "r.db"), filepath.Join(dir, "k"))
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	secret := []byte("federation secret for the test")
	cfg := &adminConfig{user: "admin", password: "relay-password", secret: secret, store: store}
	mux := http.NewServeMux()
	mux.HandleFunc("POST /admin/api/login", handleAdminLogin(cfg, newLoginGuard()))
	mux.HandleFunc("GET /admin/api/admins", requireAdmin(cfg, handleAdminRelayAdmins(store)))
	mux.HandleFunc("POST /admin/api/admins", requireAdmin(cfg, handleAdminUserAdd(store, cfg.user)))
	mux.HandleFunc("PUT /admin/api/admins/{user}", requireAdmin(cfg, handleAdminUserEdit(store)))
	mux.HandleFunc("POST /admin/api/communities", requireScoped(cfg, nil, handleAdminCommAdd(store)))
	call := func(token, method, path, body string) (int, string) {
		req := httptest.NewRequest(method, "https://relay.example.org"+path, strings.NewReader(body))
		req.Header.Set("Authorization", "Bearer "+token)
		w := httptest.NewRecorder()
		mux.ServeHTTP(w, req)
		return w.Code, w.Body.String()
	}
	root := makeAdminToken(secret, time.Now())

	for _, bad := range []string{`{"user":"eve","password":"test-only-password","role":"user"}`, `{"user":"admin","password":"test-only-password","role":"admin"}`} {
		if code, body := call(root, "POST", "/admin/api/admins", bad); code != 400 {
			t.Fatalf("accepted %s: %d %s", bad, code, body)
		}
	}
	if code, body := call(root, "POST", "/admin/api/admins", `{"user":"ion","password":"test-only-password","role":"admin"}`); code != 200 {
		t.Fatalf("create: %d %s", code, body)
	}

	base := `{"community":"","username":"ion","password":"test-only-password"`
	if code, body := call("", "POST", "/admin/api/login", base+`}`); code != 200 || !strings.Contains(body, `"qr"`) {
		t.Fatalf("first step: %d %s", code, body)
	}
	s, _, err := store.userTOTP(secret, "", "ion")
	if err != nil {
		t.Fatal(err)
	}
	code, body := call("", "POST", "/admin/api/login", base+`,"totp":"`+hotp(s, time.Now().Unix()/totpPeriod)+`"}`)
	m := regexp.MustCompile(`"token":"([^"]+)"`).FindStringSubmatch(body)
	if code != 200 || m == nil {
		t.Fatalf("second step: %d %s", code, body)
	}
	ion := m[1]
	if code, body := call(ion, "GET", "/admin/api/admins", ""); code != 200 || !strings.Contains(body, `"ion"`) {
		t.Fatalf("list: %d %s", code, body)
	}
	if code, body := call(ion, "POST", "/admin/api/communities", `{"name":"lab","subnet":"10.30.0.0/24"}`); code >= 300 {
		t.Fatalf("community: %d %s", code, body)
	}
	if code, body := call(root, "PUT", "/admin/api/admins/ion", `{"role":"user"}`); code != 400 {
		t.Fatalf("role user without a community: %d %s", code, body)
	}
	if _, ok := newAuthStore(secret, store).login("", "ion", "test-only-password"); ok {
		t.Fatal("a relay administrator logged in as a node")
	}
	if code, body := call(root, "PUT", "/admin/api/admins/ion", `{"disabled":true}`); code != 200 {
		t.Fatalf("disable: %d %s", code, body)
	}
	if code, _ := call(ion, "GET", "/admin/api/admins", ""); code != 401 {
		t.Fatalf("a disabled administrator still gets in: %d", code)
	}
}
