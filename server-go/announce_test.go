package main

import (
	"crypto/ecdh"
	"crypto/mlkem"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"golang.org/x/crypto/chacha20poly1305"
)

// answerPoPForTest plays the node's side of the PoP protocol (pop.go's header: never ported to a
// real Go node-to-Go-relay round trip, only cross-checked against the real Python client in
// pop_test.go) against popTestPrivB64/popTestPubB64/popTestNidHex, the same fixed identity
// pop_test.go uses — so this test is the first proof that a Go answerer, using exactly these
// formulas, satisfies this Go relay's own MakeChallenge/VerifyPoP. node/pop.go's AnswerPoP (the
// real node binary's implementation) carries the identical math; it cannot import this package
// (both are "package main") so it isn't shared code, only shared design, confirmed independently
// in node/pop_test.go against the very same fixed vector.
func answerPoPForTest(t *testing.T, privB64 string, ch *popChallenge) *popProofMsg {
	t.Helper()
	priv, err := base64.StdEncoding.DecodeString(privB64)
	if err != nil || len(priv) != 32+64 {
		t.Fatalf("bad test private key: %v", err)
	}
	xPriv, err := ecdh.X25519().NewPrivateKey(priv[:32])
	if err != nil {
		t.Fatal(err)
	}
	dk, err := mlkem.NewDecapsulationKey768(priv[32:])
	if err != nil {
		t.Fatal(err)
	}
	e, err1 := base64.StdEncoding.DecodeString(ch.E)
	ct, err2 := base64.StdEncoding.DecodeString(ch.CT)
	nonce, err3 := base64.StdEncoding.DecodeString(ch.Nonce)
	enc, err4 := base64.StdEncoding.DecodeString(ch.Enc)
	if err1 != nil || err2 != nil || err3 != nil || err4 != nil {
		t.Fatal("bad challenge encoding")
	}
	ePub, err := ecdh.X25519().NewPublicKey(e)
	if err != nil {
		t.Fatal(err)
	}
	dh, err := xPriv.ECDH(ePub)
	if err != nil {
		t.Fatal(err)
	}
	kKem, err := dk.Decapsulate(ct)
	if err != nil {
		t.Fatal(err)
	}
	pub, err := base64.StdEncoding.DecodeString(popTestPubB64)
	if err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256(pub)
	nid := sum[:16]
	key := popKey(kKem, dh, nid, nonce)
	aead, err := chacha20poly1305.New(key)
	if err != nil {
		t.Fatal(err)
	}
	aad := append(append(append([]byte{}, nid...), nonce...), popBeU64(ch.Exp)...)
	r, err := aead.Open(nil, make([]byte, 12), enc, aad)
	if err != nil {
		t.Fatalf("AEAD open (wrong challenge?): %v", err)
	}
	proof := popProof(r, nid, nonce, ch.Exp)
	return &popProofMsg{Nonce: ch.Nonce, Exp: ch.Exp, Proof: base64.StdEncoding.EncodeToString(proof)}
}

func newTestStoreForAnnounce(t *testing.T) *Store {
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

func announceReq(comm, body string) (*httptest.ResponseRecorder, *http.Request) {
	req := httptest.NewRequest("POST", "/v1/c/"+comm+"/announce", strings.NewReader(body))
	req.SetPathValue("comm", comm)
	return httptest.NewRecorder(), req
}

func TestAnnounceCreatesPendingNode(t *testing.T) {
	s := newTestStoreForAnnounce(t)
	popSecret := popServerKey([]byte("test-secret-for-announce-xxxxxx"))

	ch, err := MakeChallenge(popSecret, mustB64Decode(t, popTestPubB64), time.Now())
	if err != nil {
		t.Fatal(err)
	}
	proof := answerPoPForTest(t, popTestPrivB64, ch)
	body, _ := json.Marshal(map[string]any{
		"pub": popTestPubB64, "pop": proof, "device_name": "laptop-1", "serial": "SN-123",
		"exit_capable": true, "routable_nets": []string{"192.168.50.0/24"},
	})

	rec, req := announceReq("oneq", string(body))
	handleAnnounce(s, popSecret)(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, body = %s", rec.Code, rec.Body.String())
	}
	var out map[string]any
	if err := json.Unmarshal(rec.Body.Bytes(), &out); err != nil {
		t.Fatal(err)
	}
	if out["id"] != popTestNidHex {
		t.Fatalf("id = %v, want %s", out["id"], popTestNidHex)
	}
	if out["pending"] != true {
		t.Fatalf("pending = %v, want true", out["pending"])
	}

	r, err := s.GetNode("oneq", popTestNidHex)
	if err != nil || r == nil {
		t.Fatalf("GetNode: %v, %v", r, err)
	}
	if !r.Pending || r.Owner != "" || r.IP != "" || r.MAC != "" {
		t.Fatalf("expected a pending node with no owner/ip/mac, got %+v", r)
	}
	if r.DeviceName != "laptop-1" || r.Serial != "SN-123" || !r.ExitCapable {
		t.Fatalf("self-reported fields not stored: %+v", r)
	}
	if len(r.RoutableNets) != 1 || r.RoutableNets[0] != "192.168.50.0/24" {
		t.Fatalf("routable_nets = %v", r.RoutableNets)
	}
}

func TestAnnounceRejectsBadProof(t *testing.T) {
	s := newTestStoreForAnnounce(t)
	popSecret := popServerKey([]byte("test-secret-for-announce-xxxxxx"))
	body, _ := json.Marshal(map[string]any{
		"pub": popTestPubB64,
		"pop": &popProofMsg{Nonce: base64.StdEncoding.EncodeToString(make([]byte, 16)), Exp: time.Now().Add(time.Minute).Unix(),
			Proof: base64.StdEncoding.EncodeToString(make([]byte, 32))},
		"device_name": "x",
	})
	rec, req := announceReq("oneq", string(body))
	handleAnnounce(s, popSecret)(rec, req)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("status = %d, want 403", rec.Code)
	}
	if n, _ := s.CountPending("oneq"); n != 0 {
		t.Fatalf("a rejected announce must not create a pending row, got %d", n)
	}
}

func TestAnnounceRejectsOverlapWithCommunitySubnet(t *testing.T) {
	s := newTestStoreForAnnounce(t)
	popSecret := popServerKey([]byte("test-secret-for-announce-xxxxxx"))
	ch, err := MakeChallenge(popSecret, mustB64Decode(t, popTestPubB64), time.Now())
	if err != nil {
		t.Fatal(err)
	}
	proof := answerPoPForTest(t, popTestPrivB64, ch)
	body, _ := json.Marshal(map[string]any{
		"pub": popTestPubB64, "pop": proof, "routable_nets": []string{"10.10.0.0/24"},
	})
	rec, req := announceReq("oneq", string(body))
	handleAnnounce(s, popSecret)(rec, req)
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("status = %d, body = %s, want 400", rec.Code, rec.Body.String())
	}
}

func TestAnnounceRefreshesSelfReportedFieldsWithoutTouchingAdminFields(t *testing.T) {
	s := newTestStoreForAnnounce(t)
	popSecret := popServerKey([]byte("test-secret-for-announce-xxxxxx"))
	if err := s.UpsertNode("oneq", popTestNidHex, &NodeRecord{Pub: popTestPubB64, Name: "admin-named", IP: "10.10.0.9", MAC: "02:aa:bb:cc:dd:ee", Owner: "alice", ExitNode: true}); err != nil {
		t.Fatal(err)
	}
	ch, err := MakeChallenge(popSecret, mustB64Decode(t, popTestPubB64), time.Now())
	if err != nil {
		t.Fatal(err)
	}
	proof := answerPoPForTest(t, popTestPrivB64, ch)
	body, _ := json.Marshal(map[string]any{"pub": popTestPubB64, "pop": proof, "device_name": "re-announced", "exit_capable": false})
	rec, req := announceReq("oneq", string(body))
	handleAnnounce(s, popSecret)(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, body = %s", rec.Code, rec.Body.String())
	}
	r, err := s.GetNode("oneq", popTestNidHex)
	if err != nil || r == nil {
		t.Fatalf("GetNode: %v, %v", r, err)
	}
	if r.Pending {
		t.Fatal("a node that already has an owner must not become pending by re-announcing")
	}
	if r.Name != "admin-named" || r.IP != "10.10.0.9" || r.MAC != "02:aa:bb:cc:dd:ee" || r.Owner != "alice" || !r.ExitNode {
		t.Fatalf("announce must not touch admin-owned fields, got %+v", r)
	}
	if r.DeviceName != "re-announced" || r.ExitCapable {
		t.Fatalf("self-reported fields should have refreshed, got %+v", r)
	}
}

func mustB64Decode(t *testing.T, s string) []byte {
	t.Helper()
	b, err := base64.StdEncoding.DecodeString(s)
	if err != nil {
		t.Fatal(err)
	}
	return b
}
