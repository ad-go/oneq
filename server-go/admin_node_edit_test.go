package main

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"

	"oneqrelaygo/exportcrypto"
)

func newTestStoreForNodeEdit(t *testing.T) *Store {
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
	for _, u := range []string{"alice", "bob"} {
		if err := s.CreateUser("oneq", u, "hash", "user", 10); err != nil {
			t.Fatal(err)
		}
	}
	return s
}

const (
	testNodeID  = "abcd1234abcd1234abcd1234abcd1234"
	testNodeID2 = "11112222333344445555666677778888"
)

func putEditReq(comm, id, body string) (*httptest.ResponseRecorder, *http.Request) {
	req := httptest.NewRequest("PUT", "/admin/api/c/"+comm+"/nodes/"+id, strings.NewReader(body))
	req.SetPathValue("comm", comm)
	req.SetPathValue("nid", id)
	return httptest.NewRecorder(), req
}

func TestAdminEditNodeFullUpdate(t *testing.T) {
	s := newTestStoreForNodeEdit(t)
	if err := s.UpsertNode("oneq", testNodeID, &NodeRecord{Pub: "pub", Name: "old", IP: "10.10.0.5", MAC: "02:aa:bb:cc:dd:ee", Owner: "alice"}); err != nil {
		t.Fatal(err)
	}

	h := handleAdminEditNode(s)
	rec, req := putEditReq("oneq", testNodeID, `{"name":"new-name","owner":"bob","ip":"10.10.0.6","mac":"02:11:22:33:44:55"}`)
	h(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, body = %s", rec.Code, rec.Body.String())
	}

	r, err := s.GetNode("oneq", testNodeID)
	if err != nil {
		t.Fatal(err)
	}
	if r.Name != "new-name" || r.Owner != "bob" || r.IP != "10.10.0.6" || r.MAC != "02:11:22:33:44:55" {
		t.Fatalf("record after edit = %+v", r)
	}
}

func TestAdminEditNodeRejectsBadName(t *testing.T) {
	s := newTestStoreForNodeEdit(t)
	if err := s.UpsertNode("oneq", testNodeID, &NodeRecord{Pub: "pub", Name: "old", IP: "10.10.0.5", MAC: "02:aa:bb:cc:dd:ee", Owner: "alice"}); err != nil {
		t.Fatal(err)
	}

	h := handleAdminEditNode(s)
	rec, req := putEditReq("oneq", testNodeID, `{"name":"has a space","owner":"alice","ip":"10.10.0.5","mac":"02:aa:bb:cc:dd:ee"}`)
	h(rec, req)
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("status = %d, want 400", rec.Code)
	}
	r, _ := s.GetNode("oneq", testNodeID)
	if r.Name != "old" {
		t.Fatalf("name changed despite rejection: %q", r.Name)
	}
}

func TestAdminEditNodeRejectsBadMAC(t *testing.T) {
	s := newTestStoreForNodeEdit(t)
	if err := s.UpsertNode("oneq", testNodeID, &NodeRecord{Pub: "pub", Name: "old", IP: "10.10.0.5", MAC: "02:aa:bb:cc:dd:ee", Owner: "alice"}); err != nil {
		t.Fatal(err)
	}

	h := handleAdminEditNode(s)
	rec, req := putEditReq("oneq", testNodeID, `{"name":"old","owner":"alice","ip":"10.10.0.5","mac":"not-a-mac"}`)
	h(rec, req)
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("status = %d, want 400", rec.Code)
	}
}

func TestAdminEditNodeRejectsIPOutsideSubnet(t *testing.T) {
	s := newTestStoreForNodeEdit(t)
	if err := s.UpsertNode("oneq", testNodeID, &NodeRecord{Pub: "pub", Name: "old", IP: "10.10.0.5", MAC: "02:aa:bb:cc:dd:ee", Owner: "alice"}); err != nil {
		t.Fatal(err)
	}

	h := handleAdminEditNode(s)
	rec, req := putEditReq("oneq", testNodeID, `{"name":"old","owner":"alice","ip":"192.168.1.5","mac":"02:aa:bb:cc:dd:ee"}`)
	h(rec, req)
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("status = %d, want 400, body=%s", rec.Code, rec.Body.String())
	}
}

func TestAdminEditNodeRejectsIPCollision(t *testing.T) {
	s := newTestStoreForNodeEdit(t)
	if err := s.UpsertNode("oneq", testNodeID, &NodeRecord{Pub: "pub", Name: "a", IP: "10.10.0.5", MAC: "02:aa:bb:cc:dd:ee", Owner: "alice"}); err != nil {
		t.Fatal(err)
	}
	const other = "ffff1234ffff1234ffff1234ffff1234"
	if err := s.UpsertNode("oneq", other, &NodeRecord{Pub: "pub2", Name: "b", IP: "10.10.0.6", MAC: "02:ff:ff:ff:ff:ff", Owner: "alice"}); err != nil {
		t.Fatal(err)
	}

	h := handleAdminEditNode(s)
	rec, req := putEditReq("oneq", testNodeID, `{"name":"a","owner":"alice","ip":"10.10.0.6","mac":"02:aa:bb:cc:dd:ee"}`)
	h(rec, req)
	if rec.Code != http.StatusConflict {
		t.Fatalf("status = %d, want 409, body=%s", rec.Code, rec.Body.String())
	}
}

func TestAdminEditNodeRejectsMACCollision(t *testing.T) {
	s := newTestStoreForNodeEdit(t)
	if err := s.UpsertNode("oneq", testNodeID, &NodeRecord{Pub: "pub", Name: "a", IP: "10.10.0.5", MAC: "02:aa:bb:cc:dd:ee", Owner: "alice"}); err != nil {
		t.Fatal(err)
	}
	const other = "ffff1234ffff1234ffff1234ffff1234"
	if err := s.UpsertNode("oneq", other, &NodeRecord{Pub: "pub2", Name: "b", IP: "10.10.0.6", MAC: "02:ff:ff:ff:ff:ff", Owner: "alice"}); err != nil {
		t.Fatal(err)
	}

	h := handleAdminEditNode(s)
	rec, req := putEditReq("oneq", testNodeID, `{"name":"a","owner":"alice","ip":"10.10.0.5","mac":"02:ff:ff:ff:ff:ff"}`)
	h(rec, req)
	if rec.Code != http.StatusConflict {
		t.Fatalf("status = %d, want 409, body=%s", rec.Code, rec.Body.String())
	}
}

func TestAdminEditNodeRejectsUnknownOwner(t *testing.T) {
	s := newTestStoreForNodeEdit(t)
	if err := s.UpsertNode("oneq", testNodeID, &NodeRecord{Pub: "pub", Name: "a", IP: "10.10.0.5", MAC: "02:aa:bb:cc:dd:ee", Owner: "alice"}); err != nil {
		t.Fatal(err)
	}

	h := handleAdminEditNode(s)
	rec, req := putEditReq("oneq", testNodeID, `{"name":"a","owner":"nobody","ip":"10.10.0.5","mac":"02:aa:bb:cc:dd:ee"}`)
	h(rec, req)
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("status = %d, want 400, body=%s", rec.Code, rec.Body.String())
	}
	r, err := s.GetNode("oneq", testNodeID)
	if err != nil {
		t.Fatal(err)
	}
	if r.Owner != "alice" {
		t.Fatalf("owner should be unchanged, got %q", r.Owner)
	}
}

func TestAdminEditNodeEnforcesOwnerQuotaOnChange(t *testing.T) {
	s := newTestStoreForNodeEdit(t)
	if err := s.CreateUser("oneq", "quota1", "hash", "user", 1); err != nil {
		t.Fatal(err)
	}
	if err := s.UpsertNode("oneq", testNodeID, &NodeRecord{Pub: "pub", Name: "a", IP: "10.10.0.5", MAC: "02:aa:bb:cc:dd:ee", Owner: "alice"}); err != nil {
		t.Fatal(err)
	}
	if err := s.UpsertNode("oneq", testNodeID2, &NodeRecord{Pub: "pub2", Name: "b", IP: "10.10.0.6", MAC: "02:ff:ff:ff:ff:ff", Owner: "quota1"}); err != nil {
		t.Fatal(err)
	}

	h := handleAdminEditNode(s)
	rec, req := putEditReq("oneq", testNodeID, `{"name":"a","owner":"quota1","ip":"10.10.0.5","mac":"02:aa:bb:cc:dd:ee"}`)
	h(rec, req)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("status = %d, want 403, body=%s", rec.Code, rec.Body.String())
	}
}

func TestAdminEditNodeUnknown(t *testing.T) {
	s := newTestStoreForNodeEdit(t)
	h := handleAdminEditNode(s)
	rec, req := putEditReq("oneq", "deadbeefdeadbeefdeadbeefdeadbeef", `{"name":"x","owner":"alice","ip":"10.10.0.5","mac":"02:aa:bb:cc:dd:ee"}`)
	h(rec, req)
	if rec.Code != http.StatusNotFound {
		t.Fatalf("status = %d, want 404", rec.Code)
	}
}

func TestAdminExportNodeSetsPasswordAndEncrypts(t *testing.T) {
	s := newTestStoreForNodeEdit(t)
	if err := s.AddUser("oneq", "alice", "irrelevant-old-hash", "user", 5); err != nil {
		t.Fatal(err)
	}
	if err := s.UpsertNode("oneq", testNodeID, &NodeRecord{Pub: "pub", Name: "m", Owner: "alice", IP: "10.10.0.213"}); err != nil {
		t.Fatal(err)
	}

	h := handleAdminExportNode(s, nil)
	body := `{"account_password":"brand-new-pw","export_passphrase":"export-pass-123"}`
	req := httptest.NewRequest("POST", "/admin/api/c/oneq/nodes/"+testNodeID+"/export", strings.NewReader(body))
	req.Host = "x.1q.ro"
	req.SetPathValue("comm", "oneq")
	req.SetPathValue("nid", testNodeID)
	rec := httptest.NewRecorder()
	h(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, body = %s", rec.Code, rec.Body.String())
	}

	// the account's password actually changed server-side
	u, err := s.GetUser("oneq", "alice")
	if err != nil {
		t.Fatal(err)
	}
	if !checkPassword(u.Hash, "brand-new-pw") {
		t.Fatal("stored hash does not match the new password")
	}

	// the response is an encrypted envelope, not plaintext
	if strings.Contains(rec.Body.String(), "brand-new-pw") {
		t.Fatal("the real password appears in clear in the HTTP response")
	}

	plaintext, err := exportcrypto.Decrypt("export-pass-123", rec.Body.Bytes())
	if err != nil {
		t.Fatalf("decrypt: %v", err)
	}
	var out struct {
		Settings struct {
			Relays   []string `json:"relays"`
			User     string   `json:"user"`
			Password string   `json:"password"`
			Name     string   `json:"name"`
		} `json:"settings"`
	}
	if err := json.Unmarshal(plaintext, &out); err != nil {
		t.Fatalf("decode plaintext: %v, %s", err, plaintext)
	}
	if out.Settings.Password != "brand-new-pw" || out.Settings.User != "alice" || out.Settings.Name != "m" {
		t.Fatalf("settings = %+v", out.Settings)
	}
	if len(out.Settings.Relays) != 1 || out.Settings.Relays[0] != "https://x.1q.ro" {
		t.Fatalf("relays = %v", out.Settings.Relays)
	}
}

func TestAdminExportNodeRejectsShortPasswords(t *testing.T) {
	s := newTestStoreForNodeEdit(t)
	if err := s.AddUser("oneq", "alice", "irrelevant-old-hash", "user", 5); err != nil {
		t.Fatal(err)
	}
	if err := s.UpsertNode("oneq", testNodeID, &NodeRecord{Pub: "pub", Name: "m", Owner: "alice"}); err != nil {
		t.Fatal(err)
	}

	h := handleAdminExportNode(s, nil)
	for _, body := range []string{
		`{"account_password":"short","export_passphrase":"export-pass-123"}`,
		`{"account_password":"brand-new-pw","export_passphrase":"short"}`,
	} {
		req := httptest.NewRequest("POST", "/admin/api/c/oneq/nodes/"+testNodeID+"/export", strings.NewReader(body))
		req.SetPathValue("comm", "oneq")
		req.SetPathValue("nid", testNodeID)
		rec := httptest.NewRecorder()
		h(rec, req)
		if rec.Code != http.StatusBadRequest {
			t.Fatalf("body %s: status = %d, want 400", body, rec.Code)
		}
	}

	// neither rejected attempt should have touched the stored password
	u, err := s.GetUser("oneq", "alice")
	if err != nil {
		t.Fatal(err)
	}
	if u.Hash != "irrelevant-old-hash" {
		t.Fatal("password was changed despite validation failure")
	}
}

func approveReq(comm, id, body string) (*httptest.ResponseRecorder, *http.Request) {
	req := httptest.NewRequest("POST", "/admin/api/c/"+comm+"/nodes/"+id+"/approve", strings.NewReader(body))
	req.SetPathValue("comm", comm)
	req.SetPathValue("nid", id)
	return httptest.NewRecorder(), req
}

func TestAdminApprovePendingAllocatesAndSetsOwner(t *testing.T) {
	s := newTestStoreForNodeEdit(t)
	if err := s.AddUser("oneq", "alice", "hash", "user", 5); err != nil {
		t.Fatal(err)
	}
	if err := s.UpsertAnnounce("oneq", testNodeID, "pub", "my-laptop", "SN-1", true, []string{"192.168.9.0/24"}); err != nil {
		t.Fatal(err)
	}

	h := handleAdminApprovePending(s)
	rec, req := approveReq("oneq", testNodeID, `{"owner":"alice"}`)
	h(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, body = %s", rec.Code, rec.Body.String())
	}
	var out struct{ ID, Name, IP, MAC, Owner string }
	if err := json.Unmarshal(rec.Body.Bytes(), &out); err != nil {
		t.Fatal(err)
	}
	if out.Owner != "alice" || out.Name != "my-laptop" || out.IP == "" || out.MAC == "" {
		t.Fatalf("approve result = %+v", out)
	}

	r, err := s.GetNode("oneq", testNodeID)
	if err != nil || r == nil {
		t.Fatalf("GetNode: %v, %v", r, err)
	}
	if r.Pending {
		t.Fatal("approved node is still reported as pending")
	}
	if r.IP != out.IP || r.MAC != out.MAC || r.Owner != "alice" {
		t.Fatalf("stored record disagrees with response: %+v", r)
	}
	// the self-reported hints must survive approval untouched
	if r.DeviceName != "my-laptop" || r.Serial != "SN-1" || !r.ExitCapable || len(r.RoutableNets) != 1 {
		t.Fatalf("self-reported fields lost on approval: %+v", r)
	}
}

func TestAdminApprovePendingNameOverride(t *testing.T) {
	s := newTestStoreForNodeEdit(t)
	if err := s.AddUser("oneq", "alice", "hash", "user", 5); err != nil {
		t.Fatal(err)
	}
	if err := s.UpsertAnnounce("oneq", testNodeID, "pub", "device-reported-name", "", false, nil); err != nil {
		t.Fatal(err)
	}
	h := handleAdminApprovePending(s)
	rec, req := approveReq("oneq", testNodeID, `{"owner":"alice","name":"admin-chosen-name"}`)
	h(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, body = %s", rec.Code, rec.Body.String())
	}
	r, err := s.GetNode("oneq", testNodeID)
	if err != nil || r == nil {
		t.Fatalf("GetNode: %v, %v", r, err)
	}
	if r.Name != "admin-chosen-name" {
		t.Fatalf("name = %q, want the admin's override", r.Name)
	}
}

func TestAdminApprovePendingRejectsUnknownOwner(t *testing.T) {
	s := newTestStoreForNodeEdit(t)
	if err := s.UpsertAnnounce("oneq", testNodeID, "pub", "x", "", false, nil); err != nil {
		t.Fatal(err)
	}
	h := handleAdminApprovePending(s)
	rec, req := approveReq("oneq", testNodeID, `{"owner":"nobody"}`)
	h(rec, req)
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("status = %d, want 400, body = %s", rec.Code, rec.Body.String())
	}
}

func TestAdminApprovePendingRejectsAlreadyOwned(t *testing.T) {
	s := newTestStoreForNodeEdit(t)
	if err := s.AddUser("oneq", "alice", "hash", "user", 5); err != nil {
		t.Fatal(err)
	}
	if err := s.UpsertNode("oneq", testNodeID, &NodeRecord{Pub: "pub", Name: "a", IP: "10.10.0.5", MAC: "02:aa:bb:cc:dd:ee", Owner: "alice"}); err != nil {
		t.Fatal(err)
	}
	h := handleAdminApprovePending(s)
	rec, req := approveReq("oneq", testNodeID, `{"owner":"alice"}`)
	h(rec, req)
	if rec.Code != http.StatusConflict {
		t.Fatalf("status = %d, want 409 (already a member, not pending)", rec.Code)
	}
}

func TestAdminApprovePendingEnforcesOwnerQuota(t *testing.T) {
	s := newTestStoreForNodeEdit(t)
	if err := s.AddUser("oneq", "alice", "hash", "user", 1); err != nil {
		t.Fatal(err)
	}
	if err := s.UpsertNode("oneq", testNodeID2, &NodeRecord{Pub: "pub2", Name: "already-owns-one", IP: "10.10.0.5", MAC: "02:aa:bb:cc:dd:ee", Owner: "alice"}); err != nil {
		t.Fatal(err)
	}
	if err := s.UpsertAnnounce("oneq", testNodeID, "pub", "x", "", false, nil); err != nil {
		t.Fatal(err)
	}
	h := handleAdminApprovePending(s)
	rec, req := approveReq("oneq", testNodeID, `{"owner":"alice"}`)
	h(rec, req)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("status = %d, want 403 (quota), body = %s", rec.Code, rec.Body.String())
	}
}
