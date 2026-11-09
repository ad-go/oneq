// Persistent storage: communities, user accounts and the node registry, backed by SQLite —
// modernc.org/sqlite, a pure-Go driver (no cgo, no C compiler needed), so the single static
// binary / native cross-compile story from README.md is unaffected. This replaces the in-memory
// maps nodeStore/authStore used before (2026-11-09); meshdb.py's Store (SQLite + WAL) is the model.
//
// Sensitive values — right now just the federation HMAC secret, which used to be re-randomized on
// every restart (breaking every federation link and invalidating every outstanding token each
// time) — are encrypted at rest with AES-256-GCM under a local master key (master.key, generated
// on first run like a node's identity file, 0600). This is field-level encryption, not whole-
// database encryption (SQLCipher): simpler, keeps the pure-Go/no-cgo property, and only the values
// that actually need confidentiality pay for it. Password hashes (scrypt) are already one-way and
// don't need this; a future per-account TOTP secret would be the next candidate.
package main

import (
	"crypto/aes"
	"crypto/cipher"
	cryptorand "crypto/rand"
	"database/sql"
	"encoding/base64"
	"errors"
	"fmt"
	"os"

	_ "modernc.org/sqlite"
)

const schema = `
CREATE TABLE IF NOT EXISTS communities (
	name TEXT PRIMARY KEY,
	subnet TEXT NOT NULL,
	mtu INTEGER NOT NULL DEFAULT 1220,
	max_nodes INTEGER NOT NULL DEFAULT 253
);
CREATE TABLE IF NOT EXISTS users (
	comm TEXT NOT NULL,
	user TEXT NOT NULL,
	hash TEXT NOT NULL,
	role TEXT NOT NULL DEFAULT 'user',
	tokgen INTEGER NOT NULL DEFAULT 0,
	disabled INTEGER NOT NULL DEFAULT 0,
	max_nodes INTEGER NOT NULL DEFAULT 5,
	PRIMARY KEY (comm, user)
);
CREATE TABLE IF NOT EXISTS nodes (
	comm TEXT NOT NULL,
	id TEXT NOT NULL,
	pub TEXT NOT NULL,
	name TEXT NOT NULL DEFAULT '',
	ip TEXT NOT NULL,
	mac TEXT NOT NULL,
	owner TEXT NOT NULL,
	PRIMARY KEY (comm, id)
);
CREATE TABLE IF NOT EXISTS meta (
	key TEXT PRIMARY KEY,
	value_enc TEXT NOT NULL
);
`

type Store struct {
	db        *sql.DB
	masterKey []byte
}

// OpenStore opens (creating if needed) the SQLite database at path and loads/generates the AES
// master key at keyPath (0600, like a node identity file).
func OpenStore(path, keyPath string) (*Store, error) {
	masterKey, err := loadOrCreateMasterKey(keyPath)
	if err != nil {
		return nil, fmt.Errorf("master key: %w", err)
	}
	db, err := sql.Open("sqlite", path+"?_pragma=journal_mode(WAL)&_pragma=busy_timeout(5000)")
	if err != nil {
		return nil, err
	}
	if _, err := db.Exec(schema); err != nil {
		db.Close()
		return nil, fmt.Errorf("schema: %w", err)
	}
	return &Store{db: db, masterKey: masterKey}, nil
}

func (s *Store) Close() error { return s.db.Close() }

func loadOrCreateMasterKey(path string) ([]byte, error) {
	if b, err := os.ReadFile(path); err == nil {
		key, err := base64.StdEncoding.DecodeString(string(b))
		if err != nil || len(key) != 32 {
			return nil, errors.New(path + ": not a valid 32-byte base64 key")
		}
		return key, nil
	}
	key := make([]byte, 32)
	if _, err := cryptorand.Read(key); err != nil {
		return nil, err
	}
	if err := os.WriteFile(path, []byte(base64.StdEncoding.EncodeToString(key)), 0600); err != nil {
		return nil, err
	}
	return key, nil
}

// encrypt/decrypt: AES-256-GCM, random 12-byte nonce prepended to the ciphertext, base64 for
// storage as TEXT. Values are per-row independent (no shared nonce reuse across rows/calls).
func (s *Store) encrypt(plaintext []byte) (string, error) {
	block, err := aes.NewCipher(s.masterKey)
	if err != nil {
		return "", err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return "", err
	}
	nonce := make([]byte, gcm.NonceSize())
	if _, err := cryptorand.Read(nonce); err != nil {
		return "", err
	}
	ct := gcm.Seal(nonce, nonce, plaintext, nil)
	return base64.StdEncoding.EncodeToString(ct), nil
}

func (s *Store) decrypt(stored string) ([]byte, error) {
	raw, err := base64.StdEncoding.DecodeString(stored)
	if err != nil {
		return nil, err
	}
	block, err := aes.NewCipher(s.masterKey)
	if err != nil {
		return nil, err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}
	if len(raw) < gcm.NonceSize() {
		return nil, errors.New("ciphertext too short")
	}
	nonce, ct := raw[:gcm.NonceSize()], raw[gcm.NonceSize():]
	return gcm.Open(nil, nonce, ct, nil)
}

// --- federation secret: persisted (encrypted) in meta, generated once on first use. Fixes a real
// bug in the pre-persistence relay: the secret was random per process, so EVERY restart broke
// every federation link (signatures no longer verified) and silently invalidated every token and
// password-derived login a user had open — nothing checked that explicitly, it just stopped
// working. ---

func (s *Store) FederationSecret() ([]byte, error) {
	var encHex string
	err := s.db.QueryRow("SELECT value_enc FROM meta WHERE key = 'fed_secret'").Scan(&encHex)
	if err == nil {
		return s.decrypt(encHex)
	}
	if !errors.Is(err, sql.ErrNoRows) {
		return nil, err
	}
	secret := make([]byte, 32)
	if _, err := cryptorand.Read(secret); err != nil {
		return nil, err
	}
	enc, err := s.encrypt(secret)
	if err != nil {
		return nil, err
	}
	if _, err := s.db.Exec("INSERT INTO meta (key, value_enc) VALUES ('fed_secret', ?)", enc); err != nil {
		return nil, err
	}
	return secret, nil
}

// --- communities ---

func (s *Store) EnsureCommunity(name, subnet string, mtu, maxNodes int) error {
	_, err := s.db.Exec(`INSERT INTO communities (name, subnet, mtu, max_nodes) VALUES (?, ?, ?, ?)
		ON CONFLICT(name) DO NOTHING`, name, subnet, mtu, maxNodes)
	return err
}

func (s *Store) Community(name string) (subnet string, mtu int, ok bool) {
	err := s.db.QueryRow("SELECT subnet, mtu FROM communities WHERE name = ?", name).Scan(&subnet, &mtu)
	return subnet, mtu, err == nil
}

type CommunityRecord struct {
	Name, Subnet string
}

func (s *Store) ListCommunities() ([]CommunityRecord, error) {
	rows, err := s.db.Query("SELECT name, subnet FROM communities")
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []CommunityRecord
	for rows.Next() {
		var c CommunityRecord
		if err := rows.Scan(&c.Name, &c.Subnet); err != nil {
			return nil, err
		}
		out = append(out, c)
	}
	return out, rows.Err()
}

// --- users ---

func (s *Store) AddUser(comm, user, passwordHash, role string, maxNodes int) error {
	_, err := s.db.Exec(`INSERT INTO users (comm, user, hash, role, max_nodes) VALUES (?, ?, ?, ?, ?)
		ON CONFLICT(comm, user) DO UPDATE SET hash = excluded.hash, role = excluded.role, max_nodes = excluded.max_nodes`,
		comm, user, passwordHash, role, maxNodes)
	return err
}

type UserRecord struct {
	Hash               string
	Role               string
	TokGen             int
	Disabled           bool
	MaxNodes           int
}

func (s *Store) GetUser(comm, user string) (*UserRecord, error) {
	var r UserRecord
	var disabled int
	err := s.db.QueryRow("SELECT hash, role, tokgen, disabled, max_nodes FROM users WHERE comm = ? AND user = ?",
		comm, user).Scan(&r.Hash, &r.Role, &r.TokGen, &disabled, &r.MaxNodes)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	r.Disabled = disabled != 0
	return &r, nil
}

// --- nodes ---

func (s *Store) UpsertNode(comm, id, pub, name, ip, mac, owner string) error {
	_, err := s.db.Exec(`INSERT INTO nodes (comm, id, pub, name, ip, mac, owner) VALUES (?, ?, ?, ?, ?, ?, ?)
		ON CONFLICT(comm, id) DO UPDATE SET name = excluded.name`,
		comm, id, pub, name, ip, mac, owner)
	return err
}

type NodeRecord struct {
	Pub, Name, IP, MAC, Owner string
}

func (s *Store) GetNode(comm, id string) (*NodeRecord, error) {
	var r NodeRecord
	err := s.db.QueryRow("SELECT pub, name, ip, mac, owner FROM nodes WHERE comm = ? AND id = ?", comm, id).
		Scan(&r.Pub, &r.Name, &r.IP, &r.MAC, &r.Owner)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	return &r, nil
}

func (s *Store) ListNodes(comm string) (map[string]*NodeRecord, error) {
	rows, err := s.db.Query("SELECT id, pub, name, ip, mac, owner FROM nodes WHERE comm = ?", comm)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := map[string]*NodeRecord{}
	for rows.Next() {
		var id string
		r := &NodeRecord{}
		if err := rows.Scan(&id, &r.Pub, &r.Name, &r.IP, &r.MAC, &r.Owner); err != nil {
			return nil, err
		}
		out[id] = r
	}
	return out, rows.Err()
}

func (s *Store) DeleteNode(comm, id string) error {
	_, err := s.db.Exec("DELETE FROM nodes WHERE comm = ? AND id = ?", comm, id)
	return err
}

func (s *Store) UsedIPsAndMACs(comm string) (ips, macs map[string]bool, err error) {
	rows, err := s.db.Query("SELECT ip, mac FROM nodes WHERE comm = ?", comm)
	if err != nil {
		return nil, nil, err
	}
	defer rows.Close()
	ips, macs = map[string]bool{}, map[string]bool{}
	for rows.Next() {
		var ip, mac string
		if err := rows.Scan(&ip, &mac); err != nil {
			return nil, nil, err
		}
		ips[ip], macs[mac] = true, true
	}
	return ips, macs, rows.Err()
}
