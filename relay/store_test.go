package main

import (
	"bytes"
	"os"
	"path/filepath"
	"testing"
)

func TestFederationSecretPersistsAcrossRestart(t *testing.T) {
	dir := t.TempDir()
	dbPath := filepath.Join(dir, "test.db")
	keyPath := filepath.Join(dir, "master.key")

	s1, err := OpenStore(dbPath, keyPath)
	if err != nil {
		t.Fatal(err)
	}
	secret1, err := s1.FederationSecret()
	if err != nil {
		t.Fatal(err)
	}
	s1.Close()

	// Simulates a restart: same files, a fresh Store.
	s2, err := OpenStore(dbPath, keyPath)
	if err != nil {
		t.Fatal(err)
	}
	defer s2.Close()
	secret2, err := s2.FederationSecret()
	if err != nil {
		t.Fatal(err)
	}

	if !bytes.Equal(secret1, secret2) {
		t.Fatal("federation secret changed across restart — every federation link and token would silently break (this was a real bug before persistence)")
	}
	t.Logf("OK: federation secret is stable across restart (%d bytes)", len(secret1))
}

func TestFederationSecretEncryptedAtRest(t *testing.T) {
	dir := t.TempDir()
	dbPath := filepath.Join(dir, "test.db")
	keyPath := filepath.Join(dir, "master.key")

	s, err := OpenStore(dbPath, keyPath)
	if err != nil {
		t.Fatal(err)
	}
	secret, err := s.FederationSecret()
	if err != nil {
		t.Fatal(err)
	}
	var stored string
	if err := s.db.QueryRow("SELECT value_enc FROM meta WHERE key = 'fed_secret'").Scan(&stored); err != nil {
		t.Fatal(err)
	}
	s.Close()

	if bytes.Contains([]byte(stored), secret) {
		t.Fatal("the plaintext secret appears in the stored column — it is not actually encrypted")
	}
	// the raw .db file on disk must not contain the plaintext secret either
	raw, err := os.ReadFile(dbPath)
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Contains(raw, secret) {
		t.Fatal("the plaintext secret appears somewhere in the database file on disk")
	}
	t.Logf("OK: federation secret is encrypted at rest (not present in the DB file)")
}

func TestNodeRegistryRoundTrip(t *testing.T) {
	dir := t.TempDir()
	s, err := OpenStore(filepath.Join(dir, "test.db"), filepath.Join(dir, "master.key"))
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()

	if err := s.EnsureCommunity("oneq", "10.10.0.0/24", 1220, 253); err != nil {
		t.Fatal(err)
	}
	if err := s.UpsertNode("oneq", "aabbccdd00112233aabbccdd00112233", &NodeRecord{
		Pub: "cHVi", Name: "alice-laptop", IP: "10.10.0.5", MAC: "02:00:00:00:00:01", Owner: "alice",
	}); err != nil {
		t.Fatal(err)
	}

	got, err := s.GetNode("oneq", "aabbccdd00112233aabbccdd00112233")
	if err != nil {
		t.Fatal(err)
	}
	if got == nil || got.IP != "10.10.0.5" || got.Name != "alice-laptop" {
		t.Fatalf("got %+v", got)
	}

	list, err := s.ListNodes("oneq")
	if err != nil {
		t.Fatal(err)
	}
	if len(list) != 1 {
		t.Fatalf("expected 1 node, got %d", len(list))
	}

	if err := s.DeleteNode("oneq", "aabbccdd00112233aabbccdd00112233"); err != nil {
		t.Fatal(err)
	}
	got, err = s.GetNode("oneq", "aabbccdd00112233aabbccdd00112233")
	if err != nil {
		t.Fatal(err)
	}
	if got != nil {
		t.Fatal("node still present after delete")
	}
	t.Logf("OK: node registry round trip (create, read, list, delete)")
}

func TestUserAccountRoundTrip(t *testing.T) {
	dir := t.TempDir()
	s, err := OpenStore(filepath.Join(dir, "test.db"), filepath.Join(dir, "master.key"))
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()

	hash, err := hashPassword("correct horse battery staple", 1<<14) // smaller N for test speed
	if err != nil {
		t.Fatal(err)
	}
	if err := s.AddUser("oneq", "alice", hash, "admin", 5); err != nil {
		t.Fatal(err)
	}

	rec, err := s.GetUser("oneq", "alice")
	if err != nil {
		t.Fatal(err)
	}
	if rec == nil || rec.Role != "admin" || rec.Disabled {
		t.Fatalf("got %+v", rec)
	}
	if !checkPassword(rec.Hash, "correct horse battery staple") {
		t.Fatal("password check failed for the stored hash")
	}
	if checkPassword(rec.Hash, "wrong password") {
		t.Fatal("wrong password was accepted")
	}

	if rec2, err := s.GetUser("oneq", "nobody"); err != nil || rec2 != nil {
		t.Fatalf("expected no user, got %+v err=%v", rec2, err)
	}
	t.Logf("OK: user account round trip (store, fetch, password check)")
}
