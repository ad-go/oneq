package main

import (
	"crypto/mlkem"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

type approvalFixture struct {
	t     *testing.T
	a     *approvals
	store *Store
	auth  *authStore
	mux   *http.ServeMux
	skey  []byte
	clock time.Time
}

func newApprovalFixture(t *testing.T) *approvalFixture {
	t.Helper()
	dir := t.TempDir()
	store, err := OpenStore(filepath.Join(dir, "test.db"), filepath.Join(dir, "master.key"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { store.db.Close() })
	secret := []byte("test-secret-for-approval-xxxxxx")
	f := &approvalFixture{t: t, store: store, auth: newAuthStore(secret, store), skey: popServerKey(secret), clock: time.Now()}
	if err := store.EnsureCommunity("oneq", "10.10.0.0/24", 1300, 50); err != nil {
		t.Fatal(err)
	}
	for _, u := range []string{"alice", "bob"} {
		if err := f.auth.addUser("oneq", u, "password-of-"+u, "member"); err != nil {
			t.Fatal(err)
		}
	}
	f.a = newApprovals("oneq/alice", f.skey)
	f.a.now = func() time.Time { return f.clock }
	guard := newLoginGuard()
	f.mux = http.NewServeMux()
	f.mux.HandleFunc("POST /admin/api/approval", f.a.handleRequest(guard))
	f.mux.HandleFunc("POST /admin/api/approval/status", f.a.handleStatus(secret))
	f.mux.HandleFunc("GET /v1/c/{comm}/nodes/{nid}/approvals", requireAuth(f.auth, f.a.handleList(store)))
	f.mux.HandleFunc("POST /v1/c/{comm}/nodes/{nid}/approvals/{id}", requireAuth(f.auth, f.a.handleDecide(store, guard)))
	return f
}

// node registers a node with a freshly made public key, owned by owner, and returns its id.
func (f *approvalFixture) node(owner, ip string) string {
	f.t.Helper()
	pub := make([]byte, popPubLen)
	x, _ := randomHex(popXLen)
	raw, _ := hex.DecodeString(x)
	copy(pub, raw)
	// MakeChallenge needs a real ML-KEM encapsulation key
	copy(pub[popXLen:], testKemPub(f.t))
	sum := sha256.Sum256(pub)
	id := hex.EncodeToString(sum[:16])
	err := f.store.UpsertNode("oneq", id, &NodeRecord{Pub: base64.StdEncoding.EncodeToString(pub), Name: owner, IP: ip,
		MAC: "02:00:00:00:00:" + ip[len(ip)-2:], Owner: owner})
	if err != nil {
		f.t.Fatal(err)
	}
	return id
}

func (f *approvalFixture) do(method, path, user, body, remote string) (int, map[string]any) {
	f.t.Helper()
	req := httptest.NewRequest(method, path, strings.NewReader(body))
	req.RemoteAddr = remote + ":40000"
	if user != "" {
		tok, ok := f.auth.login("oneq", user, "password-of-"+user)
		if !ok {
			f.t.Fatal("login failed")
		}
		req.Header.Set("Authorization", "Bearer "+tok)
	}
	w := httptest.NewRecorder()
	f.mux.ServeHTTP(w, req)
	out := map[string]any{}
	json.Unmarshal(w.Body.Bytes(), &out)
	return w.Code, out
}

func (f *approvalFixture) ask(remote string) (string, string) {
	f.t.Helper()
	code, q := f.do("POST", "/admin/api/approval", "", "", remote)
	if code != 200 {
		f.t.Fatalf("request: HTTP %d", code)
	}
	return q["id"].(string), q["secret"].(string)
}

// challenge lists the pending requests for nid and returns the proof its owner's key would give for request id.
func (f *approvalFixture) proof(user, nid, id string) string {
	f.t.Helper()
	code, out := f.do("GET", "/v1/c/oneq/nodes/"+nid+"/approvals", user, "", "10.0.0.1")
	if code != 200 {
		f.t.Fatalf("list: HTTP %d", code)
	}
	for _, e := range out["requests"].([]any) {
		r := e.(map[string]any)
		if r["id"] != id {
			continue
		}
		ch := r["challenge"].(map[string]any)
		nonce, _ := base64.StdEncoding.DecodeString(ch["nonce"].(string))
		exp := int64(ch["exp"].(float64))
		raw, _ := hex.DecodeString(nid)
		p := popProof(popR(f.skey, raw, nonce, exp), raw, nonce, exp)
		b, _ := json.Marshal(popProofMsg{Nonce: ch["nonce"].(string), Exp: exp, Proof: base64.StdEncoding.EncodeToString(p)})
		return string(b)
	}
	f.t.Fatalf("request %s not listed", id)
	return ""
}

func (f *approvalFixture) decide(user, nid, id string, approve bool, pop string) int {
	f.t.Helper()
	yes := "false"
	if approve {
		yes = "true"
	}
	code, _ := f.do("POST", "/v1/c/oneq/nodes/"+nid+"/approvals/"+id, user, `{"approve":`+yes+`,"pop":`+pop+`}`, "10.0.0.1")
	return code
}

func (f *approvalFixture) status(id, secret string) map[string]any {
	f.t.Helper()
	_, out := f.do("POST", "/admin/api/approval/status", "", `{"id":"`+id+`","secret":"`+secret+`"}`, "198.51.100.7")
	return out
}

func TestApprovalGivesTheTokenOnceToTheBrowserThatAsked(t *testing.T) {
	f := newApprovalFixture(t)
	nid := f.node("alice", "10.10.0.11")
	id, secret := f.ask("198.51.100.7")
	if s := f.status(id, secret)["state"]; s != "pending" {
		t.Fatalf("state %v", s)
	}
	if s := f.status(id, "wrong")["state"]; s != "expired" {
		t.Fatalf("a wrong secret learned the state: %v", s)
	}
	pop := f.proof("alice", nid, id)
	if code := f.decide("alice", nid, id, true, pop); code != 200 {
		t.Fatalf("approve: HTTP %d", code)
	}
	if code := f.decide("alice", nid, id, false, pop); code != 404 {
		t.Fatalf("a second decision was taken: HTTP %d", code)
	}
	out := f.status(id, secret)
	tok, _ := out["token"].(string)
	if out["state"] != "approved" || !checkAdminToken([]byte("test-secret-for-approval-xxxxxx"), tok, f.clock) {
		t.Fatalf("no token: %v", out)
	}
	if s := f.status(id, secret)["state"]; s != "expired" {
		t.Fatalf("the token was handed out twice: %v", s)
	}
}

func TestApprovalRefusesOthersAndForgedProofs(t *testing.T) {
	f := newApprovalFixture(t)
	alice, alice2, bob := f.node("alice", "10.10.0.11"), f.node("alice", "10.10.0.12"), f.node("bob", "10.10.0.13")
	id, secret := f.ask("198.51.100.7")
	if code, _ := f.do("GET", "/v1/c/oneq/nodes/"+bob+"/approvals", "bob", "", "10.0.0.1"); code != 403 {
		t.Fatalf("an account that is not an approver listed requests: HTTP %d", code)
	}
	if code, _ := f.do("GET", "/v1/c/oneq/nodes/"+bob+"/approvals", "alice", "", "10.0.0.1"); code != 403 {
		t.Fatalf("someone else's node was accepted: HTTP %d", code)
	}
	if code, _ := f.do("GET", "/v1/c/oneq/nodes/"+alice+"/approvals", "", "", "10.0.0.1"); code != 401 {
		t.Fatalf("no token: HTTP %d", code)
	}
	pop := f.proof("alice", alice, id)
	if code := f.decide("alice", alice2, id, true, pop); code != 403 {
		t.Fatalf("one node's proof worked for another: HTTP %d", code)
	}
	zero := `{"nonce":"AAAAAAAAAAAAAAAAAAAAAA==","exp":1,"proof":"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="}`
	if code := f.decide("alice", alice, id, true, zero); code != 403 {
		t.Fatalf("a forged proof was accepted: HTTP %d", code)
	}
	if s := f.status(id, secret)["state"]; s != "pending" {
		t.Fatalf("state %v", s)
	}
}

func TestApprovalExpiresAndIsLimited(t *testing.T) {
	f := newApprovalFixture(t)
	nid := f.node("alice", "10.10.0.11")
	id, secret := f.ask("198.51.100.7")
	pop := f.proof("alice", nid, id)
	f.ask("198.51.100.7")
	if code, _ := f.do("POST", "/admin/api/approval", "", "", "198.51.100.7"); code != 429 {
		t.Fatalf("a third pending request from one address: HTTP %d", code)
	}
	f.clock = f.clock.Add(approvalTTL + time.Second)
	if code := f.decide("alice", nid, id, true, pop); code != 404 {
		t.Fatalf("an expired request was approved: HTTP %d", code)
	}
	if s := f.status(id, secret)["state"]; s != "expired" {
		t.Fatalf("state %v", s)
	}
}

func TestRefusedRequestsLockOutTheAddress(t *testing.T) {
	f := newApprovalFixture(t)
	nid := f.node("alice", "10.10.0.11")
	for i := 0; i < 10; i++ {
		code, q := f.do("POST", "/admin/api/approval", "", "", "203.0.113.9")
		if code == 429 {
			return
		}
		id := q["id"].(string)
		f.decide("alice", nid, id, false, f.proof("alice", nid, id))
	}
	t.Fatal("ten refused requests and the address is still not locked out")
}

func TestApproverListIsParsed(t *testing.T) {
	if newApprovals("", nil) != nil || newApprovals("alice", nil) != nil {
		t.Fatal("the feature must be off without a community/user entry")
	}
	if a := newApprovals("oneq/alice, oneq/admin", nil); len(a.approvers) != 2 {
		t.Fatalf("%v", a.approvers)
	}
}

// testKemPub is a valid ML-KEM-768 encapsulation key (the private half is thrown away).
func testKemPub(t *testing.T) []byte {
	t.Helper()
	dk, err := mlkem.GenerateKey768()
	if err != nil {
		t.Fatal(err)
	}
	return dk.EncapsulationKey().Bytes()
}

func TestRequesterIPBehindProxies(t *testing.T) {
	a := &approvals{proxies: parseProxies("172.172.0.0/16, 192.0.2.1")}
	for _, c := range []struct{ peer, xff, want string }{
		{"172.172.0.4", "203.0.113.5", "203.0.113.5"},
		{"172.172.0.4", "10.0.0.99, 203.0.113.5", "203.0.113.5"}, // the left entry was written by the client
		{"127.0.0.1", "203.0.113.5, 172.172.0.9", "203.0.113.5"},  // a local nginx behind the outer proxy
		{"192.0.2.1", "", "192.0.2.1"},
		{"198.51.100.7", "203.0.113.5", "198.51.100.7"}, // not a proxy: its header is ignored
		{"172.172.0.4", "junk", "172.172.0.4"},
	} {
		req := httptest.NewRequest("POST", "/admin/api/approval", nil)
		req.RemoteAddr = c.peer + ":1000"
		if c.xff != "" {
			req.Header.Set("X-Forwarded-For", c.xff)
		}
		if got := a.requesterIP(req); got != c.want {
			t.Errorf("peer %s xff %q: %s, want %s", c.peer, c.xff, got, c.want)
		}
	}
}
