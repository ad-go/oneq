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

func TestCommunityLoginAndScope(t *testing.T) {
	dir := t.TempDir()
	store, err := OpenStore(filepath.Join(dir, "r.db"), filepath.Join(dir, "k"))
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	secret := []byte("federation secret for the test")
	for _, c := range []string{"main", "lab"} {
		if err := store.CreateCommunity(c, "10.20.0.0/24", 1220, 10); err != nil {
			t.Fatal(err)
		}
	}
	auth := newAuthStore(secret, store)
	for _, u := range [][3]string{{"main", "boss", "admin"}, {"main", "ana", "admin"}, {"main", "bob", "user"}} {
		if err := auth.addUser(u[0], u[1], "test-only-password", u[2]); err != nil {
			t.Fatal(err)
		}
	}
	cfg := &adminConfig{user: "admin", password: "relay-password", secret: secret, store: store}
	protected := []string{"main", "main/boss"}
	mux := http.NewServeMux()
	mux.HandleFunc("POST /admin/api/login", handleAdminLogin(cfg, newLoginGuard()))
	mux.HandleFunc("GET /admin/api/overview", requireScoped(cfg, protected, handleAdminOverview(store, newRegistry())))
	mux.HandleFunc("GET /admin/api/c/{comm}", requireScoped(cfg, protected, handleAdminComm(store, newRegistry(), protected...)))
	mux.HandleFunc("POST /admin/api/c/{comm}/users", requireScoped(cfg, protected, handleAdminUserAdd(store)))
	mux.HandleFunc("PUT /admin/api/c/{comm}/users/{user}", requireScoped(cfg, protected, handleAdminUserEdit(store, protected...)))
	mux.HandleFunc("POST /admin/api/communities", requireAdmin(cfg, handleAdminCommAdd(store)))
	call := func(token, method, path, body string) (int, string) {
		req := httptest.NewRequest(method, "https://x.1q.ro"+path, strings.NewReader(body))
		req.Header.Set("Authorization", "Bearer "+token)
		w := httptest.NewRecorder()
		mux.ServeHTTP(w, req)
		return w.Code, w.Body.String()
	}
	tokenRe := regexp.MustCompile(`"token":"([^"]+)"`)
	login := func(user string) string {
		base := `{"community":"main","username":"` + user + `","password":"test-only-password"`
		code, body := call("", "POST", "/admin/api/login", base+`}`)
		if code != 200 || !strings.Contains(body, `"qr"`) || strings.Contains(body, `"token"`) {
			t.Fatalf("%s first step: %d %s", user, code, body)
		}
		s, _, err := store.userTOTP(secret, "main", user)
		if err != nil {
			t.Fatal(err)
		}
		code, body = call("", "POST", "/admin/api/login", base+`,"totp":"`+hotp(s, time.Now().Unix()/totpPeriod)+`"}`)
		m := tokenRe.FindStringSubmatch(body)
		if code != 200 || m == nil {
			t.Fatalf("%s second step: %d %s", user, code, body)
		}
		if _, body := call("", "POST", "/admin/api/login", base+`}`); strings.Contains(body, `"qr"`) {
			t.Fatalf("%s: the secret is offered again", user)
		}
		return m[1]
	}
	ana, bob := login("ana"), login("bob")

	if _, body := call(ana, "GET", "/admin/api/overview", ""); !strings.Contains(body, `"main"`) || strings.Contains(body, `"lab"`) {
		t.Fatalf("overview shows other communities: %s", body)
	}
	for _, c := range []struct {
		who, token, method, path, body string
		want                           int
	}{
		{"own community", ana, "GET", "/admin/api/c/main", "", 200},
		{"other community", ana, "GET", "/admin/api/c/lab", "", 403},
		{"new community", ana, "POST", "/admin/api/communities", `{"name":"x","subnet":"10.30.0.0/24"}`, 401},
		{"admin adds a user", ana, "POST", "/admin/api/c/main/users", `{"user":"cid","password":"test-only-password"}`, 200},
		{"admin on the approver", ana, "PUT", "/admin/api/c/main/users/boss", `{"password":"test-only-password2"}`, 403},
		{"approver name in the body", ana, "POST", "/admin/api/c/main/users", `{"USER":"boss","password":"test-only-password"}`, 403},
		{"user looks", bob, "GET", "/admin/api/c/main", "", 200},
		{"user changes", bob, "PUT", "/admin/api/c/main/users/ana", `{"role":"user"}`, 403},
	} {
		if code, body := call(c.token, c.method, c.path, c.body); code != c.want {
			t.Errorf("%s: %d %s, want %d", c.who, code, body, c.want)
		}
	}
	if err := store.SetDisabled("main", "ana", true); err != nil {
		t.Fatal(err)
	}
	if code, _ := call(ana, "GET", "/admin/api/c/main", ""); code != 401 {
		t.Fatalf("a disabled account keeps its session: %d", code)
	}
	if err := store.DeleteUser("main", "bob"); err != nil {
		t.Fatal(err)
	}
	if left, _ := store.enrolledUsers("main"); left["bob"] {
		t.Fatal("the TOTP secret outlived the account")
	}
}
