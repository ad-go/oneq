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

	// with nodes: one reservation each, under the account's number, with its own address
	must(t, store.AddReservation("main", Reservation{Name: "lap-001", Owner: "ana", IP: "10.9.9.9"}))
	code, out = call(of("ana"), "main", `{"prefix":"st-","count":2,"nodes":true,"node_prefix":"lap-"}`)
	got.Users = nil
	if code != 200 || json.Unmarshal([]byte(out), &got) != nil || len(got.Users) != 2 ||
		got.Users[0].User != "st-002" || got.Users[0].Node != "lap-002" || got.Users[1].Node != "lap-003" || got.Users[0].IP == got.Users[1].IP {
		t.Fatalf("bulk with nodes: %d %s", code, out)
	}
	if r, _ := store.GetReservation("main", "lap-002"); r == nil || r.Owner != "st-002" || r.IP != got.Users[0].IP {
		t.Fatalf("reservation: %+v", r)
	}
	if code, out = call(of("ana"), "main", `{"prefix":"no-","count":1,"nodes":true,"max_nodes":0}`); code != 400 {
		t.Fatalf("a node for an account that may have none: %d %s", code, out)
	}

	// many nodes for one account: numbered past the taken names, within the account's quota
	mux.HandleFunc("POST /admin/api/c/{comm}/reservations/bulk", requireScoped(cfg, nil, handleAdminNodeBulk(store)))
	nodes := func(body string) (int, string) {
		req := httptest.NewRequest("POST", "https://relay.example.org/admin/api/c/main/reservations/bulk", strings.NewReader(body))
		req.Header.Set("Authorization", "Bearer "+of("ana"))
		w := httptest.NewRecorder()
		mux.ServeHTTP(w, req)
		return w.Code, w.Body.String()
	}
	code, out = nodes(`{"prefix":"lap-","count":2,"owner":"bob"}`)
	var made struct{ Nodes []Reservation }
	if code != 200 || json.Unmarshal([]byte(out), &made) != nil || len(made.Nodes) != 2 || made.Nodes[0].Name != "lap-004" || made.Nodes[0].Owner != "bob" {
		t.Fatalf("bulk nodes: %d %s", code, out)
	}
	if code, out = nodes(`{"prefix":"x-","count":4,"owner":"bob"}`); code != 409 {
		t.Fatalf("more nodes than the account may have: %d %s", code, out)
	}
}
