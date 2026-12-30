package main

import (
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
)

func newTestStoreForUsers(t *testing.T) *Store {
	t.Helper()
	dir := t.TempDir()
	s, err := OpenStore(filepath.Join(dir, "test.db"), filepath.Join(dir, "master.key"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { s.Close() })
	if err := s.CreateCommunity("oneq", "10.10.0.0/24", 1400, 100); err != nil {
		t.Fatal(err)
	}
	return s
}

func userReq(method, comm, user, body string) (*httptest.ResponseRecorder, *http.Request) {
	path := "/admin/api/c/" + comm + "/users"
	if user != "" {
		path += "/" + user
	}
	req := httptest.NewRequest(method, path, strings.NewReader(body))
	req.SetPathValue("comm", comm)
	if user != "" {
		req.SetPathValue("user", user)
	}
	return httptest.NewRecorder(), req
}

func TestAdminUserAddCreatesAccount(t *testing.T) {
	s := newTestStoreForUsers(t)
	h := handleAdminUserAdd(s)
	rec, req := userReq("POST", "oneq", "", `{"user":"carol","password":"longenough","role":"user","max_nodes":3}`)
	h(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, body = %s", rec.Code, rec.Body.String())
	}
	u, err := s.GetUser("oneq", "carol")
	if err != nil || u == nil {
		t.Fatalf("user not created: %v", err)
	}
	if u.Role != "user" || u.MaxNodes != 3 {
		t.Fatalf("record = %+v", u)
	}
}

func TestAdminUserAddRejectsDuplicate(t *testing.T) {
	s := newTestStoreForUsers(t)
	if err := s.CreateUser("oneq", "carol", "hash", "user", 5); err != nil {
		t.Fatal(err)
	}
	h := handleAdminUserAdd(s)
	rec, req := userReq("POST", "oneq", "", `{"user":"carol","password":"longenough"}`)
	h(rec, req)
	if rec.Code != http.StatusConflict {
		t.Fatalf("status = %d, want 409, body = %s", rec.Code, rec.Body.String())
	}
}

func TestAdminUserEditUpdatesRoleAndQuota(t *testing.T) {
	s := newTestStoreForUsers(t)
	if err := s.CreateUser("oneq", "carol", "hash", "user", 5); err != nil {
		t.Fatal(err)
	}
	h := handleAdminUserEdit(s)
	rec, req := userReq("PUT", "oneq", "carol", `{"role":"admin","max_nodes":9,"disabled":true}`)
	h(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, body = %s", rec.Code, rec.Body.String())
	}
	u, err := s.GetUser("oneq", "carol")
	if err != nil || u == nil {
		t.Fatal(err)
	}
	if u.Role != "admin" || u.MaxNodes != 9 || !u.Disabled {
		t.Fatalf("record = %+v", u)
	}
}

func TestAdminUserDelRemovesAccount(t *testing.T) {
	s := newTestStoreForUsers(t)
	if err := s.CreateUser("oneq", "carol", "hash", "user", 5); err != nil {
		t.Fatal(err)
	}
	h := handleAdminUserDel(s)
	rec, req := userReq("DELETE", "oneq", "carol", "")
	h(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, body = %s", rec.Code, rec.Body.String())
	}
	u, err := s.GetUser("oneq", "carol")
	if err != nil || u != nil {
		t.Fatalf("user should be gone, got %+v", u)
	}
}

func TestAdminUserDelRefusesWhileOwningNodes(t *testing.T) {
	s := newTestStoreForUsers(t)
	if err := s.CreateUser("oneq", "carol", "hash", "user", 5); err != nil {
		t.Fatal(err)
	}
	if err := s.UpsertNode("oneq", testNodeID, &NodeRecord{Pub: "pub", Name: "a", IP: "10.10.0.5", MAC: "02:aa:bb:cc:dd:ee", Owner: "carol"}); err != nil {
		t.Fatal(err)
	}
	h := handleAdminUserDel(s)
	rec, req := userReq("DELETE", "oneq", "carol", "")
	h(rec, req)
	if rec.Code != http.StatusConflict {
		t.Fatalf("status = %d, want 409, body = %s", rec.Code, rec.Body.String())
	}
	u, err := s.GetUser("oneq", "carol")
	if err != nil || u == nil {
		t.Fatalf("user should still exist: %v", err)
	}
}
