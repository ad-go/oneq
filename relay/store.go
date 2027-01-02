// Persistent storage: communities, user accounts and the node registry, backed by SQLite —
// modernc.org/sqlite, a pure-Go driver (no cgo, no C compiler needed), so the single static
// binary / native cross-compile story from README.md is unaffected. This replaces the in-memory
// maps nodeStore/authStore; meshdb.py's Store (SQLite + WAL) is the model.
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
	"strings"

	_ "modernc.org/sqlite"
)

// Schema changes mostly aren't migrated (no ALTER TABLE on upgrade): a database file with an
// outdated admin/routes/relay-delegation/PoP schema needs to be deleted and recreated to pick up
// the current columns/tables. The exception is columns added once this prototype started running
// against real data on x/y/z, where dropping the database in place is no longer an option: those
// are NOT NULL and migrated additively in OpenStore (addColumnIfMissing below) instead.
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
	owner TEXT NOT NULL DEFAULT '',
	offer INTEGER NOT NULL DEFAULT 0,
	nat_type TEXT NOT NULL DEFAULT '',
	exit_node INTEGER NOT NULL DEFAULT 0,
	exit_node_by TEXT NOT NULL DEFAULT '',
	pop INTEGER NOT NULL DEFAULT 0,
	endpoints TEXT NOT NULL DEFAULT '',
	device_name TEXT NOT NULL DEFAULT '',
	serial TEXT NOT NULL DEFAULT '',
	exit_capable INTEGER NOT NULL DEFAULT 0,
	routable_nets TEXT NOT NULL DEFAULT '',
	PRIMARY KEY (comm, id)
);
CREATE TABLE IF NOT EXISTS admin_totp (
	comm TEXT NOT NULL,
	user TEXT NOT NULL,
	secret TEXT NOT NULL,
	enrolled INTEGER NOT NULL DEFAULT 0,
	PRIMARY KEY (comm, user)
);
CREATE TABLE IF NOT EXISTS reservations (
	comm TEXT NOT NULL,
	name TEXT NOT NULL,
	owner TEXT NOT NULL,
	ip TEXT NOT NULL,
	PRIMARY KEY (comm, name)
);
CREATE TABLE IF NOT EXISTS routes (
	comm TEXT NOT NULL,
	cidr TEXT NOT NULL,
	via TEXT NOT NULL,
	by TEXT NOT NULL DEFAULT '',
	prio INTEGER NOT NULL DEFAULT 100,
	PRIMARY KEY (comm, cidr, via)
);
CREATE TABLE IF NOT EXISTS relay_grants (
	comm TEXT NOT NULL,
	id TEXT NOT NULL,
	by TEXT NOT NULL DEFAULT '',
	max_kbps INTEGER NOT NULL,
	exp INTEGER NOT NULL DEFAULT 0,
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
	for _, col := range []string{
		"device_name TEXT NOT NULL DEFAULT ''",
		"serial TEXT NOT NULL DEFAULT ''",
		"exit_capable INTEGER NOT NULL DEFAULT 0",
		"routable_nets TEXT NOT NULL DEFAULT ''",
	} {
		if err := addColumnIfMissing(db, "nodes", col); err != nil {
			db.Close()
			return nil, fmt.Errorf("migrate nodes: %w", err)
		}
	}
	if _, err := db.Exec(enrollSchema); err != nil {
		db.Close()
		return nil, fmt.Errorf("schema: %w", err)
	}
	return &Store{db: db, masterKey: masterKey}, nil
}

// addColumnIfMissing runs "ALTER TABLE table ADD COLUMN colDef" (SQLite has no ADD COLUMN IF NOT
// EXISTS), swallowing only the "duplicate column name" error a column that's already there (CREATE
// TABLE IF NOT EXISTS on a fresh database, or a previous run of this same migration) produces.
func addColumnIfMissing(db *sql.DB, table, colDef string) error {
	_, err := db.Exec("ALTER TABLE " + table + " ADD COLUMN " + colDef)
	if err != nil && !strings.Contains(err.Error(), "duplicate column name") {
		return err
	}
	return nil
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

// --- communities: create_community/update_community/delete_community (meshdb.py) ---

func (s *Store) EnsureCommunity(name, subnet string, mtu, maxNodes int) error {
	_, err := s.db.Exec(`INSERT INTO communities (name, subnet, mtu, max_nodes) VALUES (?, ?, ?, ?)
		ON CONFLICT(name) DO NOTHING`, name, subnet, mtu, maxNodes)
	return err
}

// CreateCommunity mirrors create_community: fails (regErr 409, checked by the caller) if the name
// is already taken — EnsureCommunity above is silent-if-exists, used only at relay startup.
func (s *Store) CreateCommunity(name, subnet string, mtu, maxNodes int) error {
	_, err := s.db.Exec("INSERT INTO communities (name, subnet, mtu, max_nodes) VALUES (?, ?, ?, ?)", name, subnet, mtu, maxNodes)
	return err
}

func (s *Store) Community(name string) (subnet string, mtu int, ok bool) {
	err := s.db.QueryRow("SELECT subnet, mtu FROM communities WHERE name = ?", name).Scan(&subnet, &mtu)
	return subnet, mtu, err == nil
}

type CommunityRecord struct {
	Name, Subnet string
	MTU, MaxNodes int
}

func (s *Store) GetCommunity(name string) (*CommunityRecord, error) {
	var c CommunityRecord
	c.Name = name
	err := s.db.QueryRow("SELECT subnet, mtu, max_nodes FROM communities WHERE name = ?", name).Scan(&c.Subnet, &c.MTU, &c.MaxNodes)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	return &c, nil
}

func (s *Store) ListCommunities() ([]CommunityRecord, error) {
	rows, err := s.db.Query("SELECT name, subnet, mtu, max_nodes FROM communities")
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []CommunityRecord
	for rows.Next() {
		var c CommunityRecord
		if err := rows.Scan(&c.Name, &c.Subnet, &c.MTU, &c.MaxNodes); err != nil {
			return nil, err
		}
		out = append(out, c)
	}
	return out, rows.Err()
}

// UpdateCommunity mirrors update_community: nil fields are left unchanged.
func (s *Store) UpdateCommunity(name string, mtu, maxNodes *int) error {
	if mtu != nil {
		if _, err := s.db.Exec("UPDATE communities SET mtu = ? WHERE name = ?", *mtu, name); err != nil {
			return err
		}
	}
	if maxNodes != nil {
		if _, err := s.db.Exec("UPDATE communities SET max_nodes = ? WHERE name = ?", *maxNodes, name); err != nil {
			return err
		}
	}
	return nil
}

// DeleteCommunity mirrors delete_community: cascades to its users, nodes, routes and relay grants.
func (s *Store) DeleteCommunity(name string) error {
	tx, err := s.db.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	for _, t := range []string{"users", "nodes", "routes", "reservations", "relay_grants", "admin_totp"} {
		if _, err := tx.Exec("DELETE FROM "+t+" WHERE comm = ?", name); err != nil {
			return err
		}
	}
	if _, err := tx.Exec("DELETE FROM communities WHERE name = ?", name); err != nil {
		return err
	}
	return tx.Commit()
}

// --- users: add_user/update_user/set_password/set_disabled/delete_user/users (meshdb.py) ---

func (s *Store) AddUser(comm, user, passwordHash, role string, maxNodes int) error {
	_, err := s.db.Exec(`INSERT INTO users (comm, user, hash, role, max_nodes) VALUES (?, ?, ?, ?, ?)
		ON CONFLICT(comm, user) DO UPDATE SET hash = excluded.hash, role = excluded.role, max_nodes = excluded.max_nodes`,
		comm, user, passwordHash, role, maxNodes)
	return err
}

// CreateUser mirrors add_user: fails (regErr 409, checked by the caller) if the account exists —
// AddUser above is upsert, used only for -seed-user at relay startup.
func (s *Store) CreateUser(comm, user, passwordHash, role string, maxNodes int) error {
	_, err := s.db.Exec("INSERT INTO users (comm, user, hash, role, max_nodes) VALUES (?, ?, ?, ?, ?)",
		comm, user, passwordHash, role, maxNodes)
	return err
}

type UserRecord struct {
	Hash     string
	Role     string
	TokGen   int
	Disabled bool
	MaxNodes int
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

type UserSummary struct {
	User               string
	Role               string
	Disabled           bool
	MaxNodes, NumNodes int
}

// ListUsers mirrors Registry.users: every account of a community, with its node count, no hashes.
func (s *Store) ListUsers(comm string) ([]UserSummary, error) {
	rows, err := s.db.Query(`SELECT u.user, u.role, u.disabled, u.max_nodes,
		(SELECT COUNT(*) FROM nodes n WHERE n.comm = u.comm AND n.owner = u.user)
		FROM users u WHERE u.comm = ?`, comm)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []UserSummary
	for rows.Next() {
		var u UserSummary
		var disabled int
		if err := rows.Scan(&u.User, &u.Role, &disabled, &u.MaxNodes, &u.NumNodes); err != nil {
			return nil, err
		}
		u.Disabled = disabled != 0
		out = append(out, u)
	}
	return out, rows.Err()
}

// UpdateUser mirrors update_user: nil fields are left unchanged; a role change bumps tokgen (so
// tokens already issued, which carry the old role, stop being accepted — see auth.go's authenticate).
func (s *Store) UpdateUser(comm, user string, role *string, maxNodes *int) error {
	if role != nil {
		if _, err := s.db.Exec("UPDATE users SET role = ?, tokgen = tokgen + 1 WHERE comm = ? AND user = ? AND role != ?",
			*role, comm, user, *role); err != nil {
			return err
		}
	}
	if maxNodes != nil {
		if _, err := s.db.Exec("UPDATE users SET max_nodes = ? WHERE comm = ? AND user = ?", *maxNodes, comm, user); err != nil {
			return err
		}
	}
	return nil
}

// SetPassword mirrors set_password: also bumps tokgen, revoking every token issued under the old password.
func (s *Store) SetPassword(comm, user, passwordHash string) error {
	_, err := s.db.Exec("UPDATE users SET hash = ?, tokgen = tokgen + 1 WHERE comm = ? AND user = ?", passwordHash, comm, user)
	return err
}

func (s *Store) SetDisabled(comm, user string, disabled bool) error {
	_, err := s.db.Exec("UPDATE users SET disabled = ?, tokgen = tokgen + 1 WHERE comm = ? AND user = ?", disabled, comm, user)
	return err
}

func (s *Store) DeleteUser(comm, user string) error {
	if _, err := s.db.Exec("DELETE FROM reservations WHERE comm = ? AND owner = ?", comm, user); err != nil {
		return err
	}
	if err := s.resetUserTOTP(comm, user); err != nil {
		return err
	}
	_, err := s.db.Exec("DELETE FROM users WHERE comm = ? AND user = ?", comm, user)
	return err
}

// --- nodes: join_node/delete_node/members (meshdb.py) ---

type NodeRecord struct {
	Pub, Name, IP, MAC, Owner, NatType, ExitNodeBy string
	Offer, ExitNode, PoP                           bool
	Endpoints                                      []string // "ip:port" candidates this node reported reaching it at (set_presence in meshdb.py; simplified here to live on the node row, not a separate TTL presence record — see nodes.go's header)

	// Self-reported at announce time (nodes.go's handleAnnounce), before the node has even logged
	// in — proved only by possession of its own key (VerifyPoP), never by a community account. The
	// admin page surfaces these as hints; they never drive ExitNode/the routes table by themselves
	// (see handleAdminApprovePending/handleAdminEditNode) — the operator still decides.
	DeviceName   string
	Serial       string
	ExitCapable  bool
	RoutableNets []string

	// Pending is true once Owner == "": a record created by announce alone, with no account behind
	// it yet (IP/MAC are also unset). Derived, not stored.
	Pending bool
}

func (s *Store) UpsertNode(comm, id string, r *NodeRecord) error {
	_, err := s.db.Exec(`INSERT INTO nodes (comm, id, pub, name, ip, mac, owner, offer, nat_type, exit_node, exit_node_by, pop, endpoints)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
		ON CONFLICT(comm, id) DO UPDATE SET name = excluded.name, offer = excluded.offer, nat_type = excluded.nat_type,
			pop = excluded.pop, endpoints = excluded.endpoints`,
		comm, id, r.Pub, r.Name, r.IP, r.MAC, r.Owner, r.Offer, r.NatType, r.ExitNode, r.ExitNodeBy, r.PoP, joinEndpoints(r.Endpoints))
	return err
}

// AdminUpdateNode is the operator's own write path, separate from UpsertNode (the node's own
// self-registration, which never moves ip/mac/owner once allocated — see UpsertNode's ON CONFLICT
// clause above). Only the admin page calls this; it touches exactly the 4 columns it names.
func (s *Store) AdminUpdateNode(comm, id, name, ip, mac, owner string) error {
	_, err := s.db.Exec("UPDATE nodes SET name = ?, ip = ?, mac = ?, owner = ? WHERE comm = ? AND id = ?",
		name, ip, mac, owner, comm, id)
	return err
}

// UpsertAnnounce is handleAnnounce's write path (nodes.go): the self-reported columns only, for a
// caller that has proved possession of the key but nothing else. On a brand new node id this
// creates a Pending row (owner/name/ip/mac all ""); on an existing one — pending or already a full
// member — it only ever refreshes these 4 columns, never owner/name/ip/mac/exit_node/routes.
func (s *Store) UpsertAnnounce(comm, id, pub, deviceName, serial string, exitCapable bool, routableNets []string) error {
	_, err := s.db.Exec(`INSERT INTO nodes (comm, id, pub, ip, mac, device_name, serial, exit_capable, routable_nets)
		VALUES (?, ?, ?, '', '', ?, ?, ?, ?)
		ON CONFLICT(comm, id) DO UPDATE SET device_name = excluded.device_name, serial = excluded.serial,
			exit_capable = excluded.exit_capable, routable_nets = excluded.routable_nets`,
		comm, id, pub, deviceName, serial, exitCapable, joinEndpoints(routableNets))
	return err
}

func joinEndpoints(eps []string) string { return strings.Join(eps, ",") }
func splitEndpoints(s string) []string {
	if s == "" {
		return nil
	}
	return strings.Split(s, ",")
}

const nodeColumns = "pub, name, ip, mac, owner, offer, nat_type, exit_node, exit_node_by, pop, endpoints, device_name, serial, exit_capable, routable_nets"

func scanNode(r *NodeRecord, scan func(...any) error) error {
	var offer, exitNode, pop, exitCapable int
	var endpoints, routableNets string
	if err := scan(&r.Pub, &r.Name, &r.IP, &r.MAC, &r.Owner, &offer, &r.NatType, &exitNode, &r.ExitNodeBy, &pop, &endpoints,
		&r.DeviceName, &r.Serial, &exitCapable, &routableNets); err != nil {
		return err
	}
	r.Offer, r.ExitNode, r.PoP, r.ExitCapable = offer != 0, exitNode != 0, pop != 0, exitCapable != 0
	r.Endpoints = splitEndpoints(endpoints)
	r.RoutableNets = splitEndpoints(routableNets)
	r.Pending = r.Owner == ""
	return nil
}

func (s *Store) GetNode(comm, id string) (*NodeRecord, error) {
	var r NodeRecord
	row := s.db.QueryRow("SELECT "+nodeColumns+" FROM nodes WHERE comm = ? AND id = ?", comm, id)
	if err := scanNode(&r, row.Scan); errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	} else if err != nil {
		return nil, err
	}
	return &r, nil
}

func (s *Store) ListNodes(comm string) (map[string]*NodeRecord, error) {
	rows, err := s.db.Query("SELECT id, "+nodeColumns+" FROM nodes WHERE comm = ?", comm)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := map[string]*NodeRecord{}
	for rows.Next() {
		var id string
		r := &NodeRecord{}
		if err := scanNode(r, func(dst ...any) error { return rows.Scan(append([]any{&id}, dst...)...) }); err != nil {
			return nil, err
		}
		out[id] = r
	}
	return out, rows.Err()
}

// CountNodes excludes pending rows (owner == "", created by announce alone): they haven't been
// approved into the community yet, so they must not be able to fill up max_nodes and block real
// registrations — a flood of unauthenticated announces is cheap for an attacker otherwise.
func (s *Store) CountNodes(comm string) (int, error) {
	var n int
	err := s.db.QueryRow("SELECT COUNT(*) FROM nodes WHERE comm = ? AND owner != ''", comm).Scan(&n)
	return n, err
}

// CountPending mirrors CountNodes for the opposite set — its own cap (handleAnnounce) so the same
// flood can't grow the table without bound either.
func (s *Store) CountPending(comm string) (int, error) {
	var n int
	err := s.db.QueryRow("SELECT COUNT(*) FROM nodes WHERE comm = ? AND owner = ''", comm).Scan(&n)
	return n, err
}

func (s *Store) CountNodesByOwner(comm, owner string) (int, error) {
	var n int
	err := s.db.QueryRow("SELECT COUNT(*) FROM nodes WHERE comm = ? AND owner = ?", comm, owner).Scan(&n)
	return n, err
}

// DeleteNode mirrors delete_node: also drops any route whose gateway is this node, same as
// meshdb.py (a route through a node that is gone points nowhere).
func (s *Store) DeleteNode(comm, id string) error {
	tx, err := s.db.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if _, err := tx.Exec("DELETE FROM nodes WHERE comm = ? AND id = ?", comm, id); err != nil {
		return err
	}
	if _, err := tx.Exec("DELETE FROM routes WHERE comm = ? AND via = ?", comm, id); err != nil {
		return err
	}
	if _, err := tx.Exec("DELETE FROM relay_grants WHERE comm = ? AND id = ?", comm, id); err != nil {
		return err
	}
	return tx.Commit()
}

func (s *Store) UsedIPsAndMACs(comm string) (ips, macs map[string]bool, err error) {
	rows, err := s.db.Query("SELECT ip, mac FROM nodes WHERE comm = ? UNION ALL SELECT ip, '' FROM reservations WHERE comm = ?", comm, comm)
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

func (s *Store) SetExitNode(comm, id string, enabled bool, by string) error {
	setBy := by
	if !enabled {
		setBy = ""
	}
	_, err := s.db.Exec("UPDATE nodes SET exit_node = ?, exit_node_by = ? WHERE comm = ? AND id = ?", enabled, setBy, comm, id)
	return err
}

// --- routes through a gateway node: set_route/del_route/routes (meshdb.py). Unlike meshdb.py this
// has no "legacy one-gateway-per-network" key shape to stay compatible with — this store is new. ---

type RouteRecord struct {
	CIDR, Via, By string
	Prio          int
}

// SetRoute mirrors set_route, minus the legacy-key migration (nothing to migrate from here).
func (s *Store) SetRoute(comm, cidr, via, by string, prio int) error {
	_, err := s.db.Exec(`INSERT INTO routes (comm, cidr, via, by, prio) VALUES (?, ?, ?, ?, ?)
		ON CONFLICT(comm, cidr, via) DO UPDATE SET prio = excluded.prio, by = excluded.by`, comm, cidr, via, by, prio)
	return err
}

func (s *Store) DelRoute(comm, cidr string, via string) (int64, error) {
	var res sql.Result
	var err error
	if via == "" {
		res, err = s.db.Exec("DELETE FROM routes WHERE comm = ? AND cidr = ?", comm, cidr)
	} else {
		res, err = s.db.Exec("DELETE FROM routes WHERE comm = ? AND cidr = ? AND via = ?", comm, cidr, via)
	}
	if err != nil {
		return 0, err
	}
	return res.RowsAffected()
}

func (s *Store) CountRoutes(comm, cidr string) (int, error) {
	var n int
	err := s.db.QueryRow("SELECT COUNT(*) FROM routes WHERE comm = ? AND cidr = ?", comm, cidr).Scan(&n)
	return n, err
}

func (s *Store) CountAllRoutes(comm string) (int, error) {
	var n int
	err := s.db.QueryRow("SELECT COUNT(*) FROM routes WHERE comm = ?", comm).Scan(&n)
	return n, err
}

// RouteGateways returns the via-node-ids already routing cidr, used to enforce ROUTE_MAX_GATEWAYS.
func (s *Store) RouteGateways(comm, cidr string) ([]string, error) {
	rows, err := s.db.Query("SELECT via FROM routes WHERE comm = ? AND cidr = ?", comm, cidr)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []string
	for rows.Next() {
		var v string
		if err := rows.Scan(&v); err != nil {
			return nil, err
		}
		out = append(out, v)
	}
	return out, rows.Err()
}

// ListRoutes mirrors Registry.routes: only routes whose gateway node still exists and whose owner
// is still a live (non-disabled) account, sorted by network, then priority.
func (s *Store) ListRoutes(comm string) ([]RouteRecord, error) {
	rows, err := s.db.Query(`SELECT r.cidr, r.via, r.by, r.prio FROM routes r
		JOIN nodes n ON n.comm = r.comm AND n.id = r.via
		JOIN users u ON u.comm = n.comm AND u.user = n.owner
		WHERE r.comm = ? AND u.disabled = 0
		ORDER BY r.cidr, r.prio, r.via`, comm)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []RouteRecord
	for rows.Next() {
		var r RouteRecord
		if err := rows.Scan(&r.CIDR, &r.Via, &r.By, &r.Prio); err != nil {
			return nil, err
		}
		out = append(out, r)
	}
	return out, rows.Err()
}

// --- delegated relay nodes: grant_relay/revoke_relay/relay_grants (meshdb.py) ---

type RelayGrant struct {
	By       string
	MaxKbps  int
	ExpMs    int64 // 0 = no expiry
}

func (s *Store) GrantRelay(comm, id, by string, maxKbps int, expMs int64) error {
	_, err := s.db.Exec(`INSERT INTO relay_grants (comm, id, by, max_kbps, exp) VALUES (?, ?, ?, ?, ?)
		ON CONFLICT(comm, id) DO UPDATE SET by = excluded.by, max_kbps = excluded.max_kbps, exp = excluded.exp`,
		comm, id, by, maxKbps, expMs)
	return err
}

func (s *Store) RevokeRelay(comm, id string) (bool, error) {
	res, err := s.db.Exec("DELETE FROM relay_grants WHERE comm = ? AND id = ?", comm, id)
	if err != nil {
		return false, err
	}
	n, err := res.RowsAffected()
	return n > 0, err
}

// RelayGrant returns the grant for one node if present and not expired (nowMs).
func (s *Store) RelayGrant(comm, id string, nowMs int64) (*RelayGrant, error) {
	var g RelayGrant
	err := s.db.QueryRow("SELECT by, max_kbps, exp FROM relay_grants WHERE comm = ? AND id = ?", comm, id).Scan(&g.By, &g.MaxKbps, &g.ExpMs)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	if g.ExpMs != 0 && g.ExpMs <= nowMs {
		return nil, nil
	}
	return &g, nil
}

// RelayGrants mirrors relay_grants: node id -> grant, for every grant in force (not expired).
func (s *Store) RelayGrants(comm string, nowMs int64) (map[string]*RelayGrant, error) {
	rows, err := s.db.Query("SELECT id, by, max_kbps, exp FROM relay_grants WHERE comm = ? AND (exp = 0 OR exp > ?)", comm, nowMs)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := map[string]*RelayGrant{}
	for rows.Next() {
		var id string
		g := &RelayGrant{}
		if err := rows.Scan(&id, &g.By, &g.MaxKbps, &g.ExpMs); err != nil {
			return nil, err
		}
		out[id] = g
	}
	return out, rows.Err()
}
