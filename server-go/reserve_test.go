package main

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"oneqrelaygo/exportcrypto"
)

func addNode(t *testing.T, s *Store, body string) *httptest.ResponseRecorder {
	t.Helper()
	req := httptest.NewRequest("POST", "/admin/api/c/oneq/nodes", strings.NewReader(body))
	req.Host = "x.example.org"
	req.SetPathValue("comm", "oneq")
	rec := httptest.NewRecorder()
	handleAdminAddNode(s, nil)(rec, req)
	return rec
}

func TestAdminAddNodeReservesAndTheJoiningNodeTakesIt(t *testing.T) {
	s := newTestStoreForNodeEdit(t)
	hash, err := hashPassword("account-password", 1<<15)
	if err != nil {
		t.Fatal(err)
	}
	if err := s.SetPassword("oneq", "alice", hash); err != nil {
		t.Fatal(err)
	}
	if rec := addNode(t, s, `{"name":"laptop","owner":"alice","account_password":"wrong-password"}`); rec.Code != http.StatusForbidden {
		t.Fatalf("wrong password: %d", rec.Code)
	}
	rec := addNode(t, s, `{"name":"laptop","owner":"alice","ip":"10.10.0.77","account_password":"account-password"}`)
	if rec.Code != http.StatusOK {
		t.Fatalf("status %d: %s", rec.Code, rec.Body.String())
	}
	plain, err := exportcrypto.Decrypt("account-password", rec.Body.Bytes())
	if err != nil {
		t.Fatal(err)
	}
	var file struct {
		Settings map[string]any `json:"settings"`
	}
	if err := json.Unmarshal(plain, &file); err != nil || file.Settings["name"] != "laptop" || file.Settings["user"] != "alice" {
		t.Fatalf("settings: %v %s", err, plain)
	}
	if u, _ := s.GetUser("oneq", "alice"); u.Hash != hash {
		t.Fatal("the account password must not change")
	}
	if rec := addNode(t, s, `{"name":"other","owner":"alice","ip":"10.10.0.77","account_password":"account-password"}`); rec.Code != http.StatusConflict {
		t.Fatalf("reserved address handed out twice: %d", rec.Code)
	}

	// another account cannot take it by using the name
	bob, err := joinNode(s, "oneq", "bob", "user", []byte("bbbbbbbbbbbbbbbb"), "pubB", "laptop", false)
	if err != nil || bob.IP == "10.10.0.77" {
		t.Fatalf("bob: %+v %v", bob, err)
	}
	n, err := joinNode(s, "oneq", "alice", "user", []byte("aaaaaaaaaaaaaaaa"), "pubA", "laptop", false)
	if err != nil || n.IP != "10.10.0.77" {
		t.Fatalf("alice: %+v %v", n, err)
	}
	if r, _ := s.GetReservation("oneq", "laptop"); r != nil {
		t.Fatal("the reservation must be gone once claimed")
	}
}
