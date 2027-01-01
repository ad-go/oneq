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

func TestBulkUsersForAdministratorsOnly(t *testing.T) {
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
	for _, u := range [][3]string{{"main", "ana", "admin"}, {"main", "bob", "user"}, {"main", "pc-001", "user"}} {
		if err := auth.addUser(u[0], u[1], "test-only-password", u[2]); err != nil {
			t.Fatal(err)
		}
	}
	cfg := &adminConfig{user: "admin", password: "relay-password", secret: secret, store: store}
	mux := http.NewServeMux()
	mux.HandleFunc("POST /admin/api/c/{comm}/users/bulk", requireScoped(cfg, nil, handleAdminUserBulk(store)))
	call := func(token, comm, body string) (int, string) {
		req := httptest.NewRequest("POST", "https://relay.example.org/admin/api/c/"+comm+"/users/bulk", strings.NewReader(body))
		req.Header.Set("Authorization", "Bearer "+token)
		w := httptest.NewRecorder()
		mux.ServeHTTP(w, req)
		return w.Code, w.Body.String()
	}
	of := func(user string) string {
		acc, _ := store.GetUser("main", user)
		return makeScopeToken(secret, "main", user, acc.TokGen, time.Now())
	}
	body := `{"prefix":"pc-","count":3}`
	if code, _ := call(of("bob"), "main", body); code != 403 {
		t.Fatalf("a read-only account made users: %d", code)
	}
	if code, _ := call(of("ana"), "lab", body); code != 403 {
		t.Fatalf("users made in another community: %d", code)
	}
	for _, bad := range []string{`{"prefix":"=x","count":1}`, `{"prefix":"pc-","count":201}`, `{"prefix":"pc-","count":0}`} {
		if code, _ := call(of("ana"), "main", bad); code != 400 {
			t.Fatalf("accepted %s: %d", bad, code)
		}
	}
	code, out := call(of("ana"), "main", body)
	var got struct{ Users []bulkAccount }
	if code != 200 || json.Unmarshal([]byte(out), &got) != nil || len(got.Users) != 3 || got.Users[0].User != "pc-002" {
		t.Fatalf("bulk: %d %s", code, out)
	}
	for _, u := range got.Users {
		if _, ok := auth.login("main", u.User, u.Password); !ok {
			t.Fatalf("%s cannot log in with the returned password", u.User)
		}
	}
}
