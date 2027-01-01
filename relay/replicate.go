// Registry replication between federated relays (the counterpart of meshdb.py's Store.merge /
// changes_since and oneqrelay.py's /fed/v1/sync; the wire format is NOT the Python one, so a Go and
// a Python relay still do not replicate with each other).
//
// The tables of store.go stay as they are. SQLite triggers note every written key in repl_dirty;
// stamp() turns those into versioned records in repl_rec (value as JSON, millisecond clock, origin,
// tombstone for a deletion). The newer (ts, origin) wins. lseq is the local change counter a peer
// reads from ("everything after cursor N"); records learned from one peer get a new lseq, so they
// travel on to the others.
//
// One signed POST does both directions: the caller pushes its changes and gets the peer's. So a
// relay nobody can dial (behind NAT) still replicates both ways.
//
// A database that has no replication tables yet is seeded with ts=1: every later change beats the
// seeded rows, and between two seeded rows with the same key the higher origin name wins. Rows that
// exist on only one relay are copied to the others, including ones deleted elsewhere before
// replication existed: align the registries before the first start.
package main

import (
	"bytes"
	"context"
	"crypto/hmac"
	cryptorand "crypto/rand"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net/http"
	"sort"
	"strconv"
	"strings"
	"time"
)

type replTable struct {
	name       string
	keys, vals []string
}

var replTables = []replTable{
	{"communities", []string{"name"}, []string{"subnet", "mtu", "max_nodes"}},
	{"users", []string{"comm", "user"}, []string{"hash", "role", "tokgen", "disabled", "max_nodes"}},
	{"nodes", []string{"comm", "id"}, []string{"pub", "name", "ip", "mac", "owner", "offer", "nat_type", "exit_node", "exit_node_by", "pop", "endpoints"}},
	{"routes", []string{"comm", "cidr", "via"}, []string{"by", "prio"}},
	{"reservations", []string{"comm", "name"}, []string{"owner", "ip"}},
	{"relay_grants", []string{"comm", "id"}, []string{"by", "max_kbps", "exp"}},
	{"admin_totp", []string{"comm", "user"}, []string{"secret", "enrolled"}},
}

const (
	replPath      = "/fed/v1/sync"
	replInterval  = 5 * time.Second
	replBatch     = 500
	replMaxBody   = 8 << 20
	replMaxSkewMs = 5 * 60 * 1000
)

type replRecord struct {
	Kind    string `json:"k"`
	Key     string `json:"key"` // JSON array of the key columns
	Val     string `json:"val"` // JSON array of the value columns, "" for a deletion
	TS      int64  `json:"ts"`
	Origin  string `json:"o"`
	Deleted bool   `json:"d"`
}

type replMessage struct {
	Epoch   string       `json:"epoch"`  // of the sender's database
	Cursor  int64        `json:"cursor"` // request: send me changes after this
	Next    int64        `json:"next"`   // reply: cursor to ask with next time
	More    bool         `json:"more"`
	Records []replRecord `json:"records"`
}

type Replicator struct {
	s      *Store
	origin string
	epoch  string
}

const sqlNowMs = "CAST((julianday('now') - 2440587.5) * 86400000 AS INTEGER)"

func quoteCols(cols []string, prefix string) string {
	out := make([]string, len(cols))
	for i, c := range cols {
		out[i] = prefix + `"` + c + `"`
	}
	return strings.Join(out, ", ")
}

// NewReplicator creates the replication tables and triggers and, the first time, seeds the records
// from the rows already there.
func NewReplicator(s *Store, origin string) (*Replicator, error) {
	tx, err := s.db.Begin()
	if err != nil {
		return nil, err
	}
	defer tx.Rollback()
	var existed int
	if err := tx.QueryRow("SELECT COUNT(*) FROM sqlite_master WHERE type='table' AND name='repl_rec'").Scan(&existed); err != nil {
		return nil, err
	}
	stmts := []string{
		`CREATE TABLE IF NOT EXISTS repl_rec (kind TEXT NOT NULL, key TEXT NOT NULL, val TEXT NOT NULL, ts INTEGER NOT NULL,
			origin TEXT NOT NULL, deleted INTEGER NOT NULL, lseq INTEGER NOT NULL, PRIMARY KEY (kind, key))`,
		`CREATE INDEX IF NOT EXISTS repl_rec_lseq ON repl_rec (lseq)`,
		`CREATE TABLE IF NOT EXISTS repl_dirty (kind TEXT NOT NULL, key TEXT NOT NULL, ms INTEGER NOT NULL, PRIMARY KEY (kind, key))`,
		`CREATE TABLE IF NOT EXISTS repl_meta (key TEXT PRIMARY KEY, value TEXT NOT NULL)`,
	}
	for _, t := range replTables {
		for _, ev := range []struct{ name, row string }{{"INSERT", "NEW."}, {"UPDATE", "NEW."}, {"DELETE", "OLD."}} {
			// DELETE + INSERT, not OR REPLACE: the outer statement's conflict handling (UPSERT) wins over it.
			// Dropped first so that a database with an older trigger gets this one.
			trigger := fmt.Sprintf("repl_%s_%s", t.name, strings.ToLower(ev.name))
			stmts = append(stmts, "DROP TRIGGER IF EXISTS "+trigger, fmt.Sprintf(`CREATE TRIGGER %s AFTER %s ON %s BEGIN
				DELETE FROM repl_dirty WHERE kind = '%s' AND key = json_array(%s);
				INSERT INTO repl_dirty (kind, key, ms) VALUES ('%s', json_array(%s), %s); END`,
				trigger, ev.name, t.name, t.name, quoteCols(t.keys, ev.row), t.name, quoteCols(t.keys, ev.row), sqlNowMs))
		}
		if existed == 0 {
			stmts = append(stmts, fmt.Sprintf(`INSERT OR REPLACE INTO repl_dirty (kind, key, ms) SELECT '%s', json_array(%s), 0 FROM %s`,
				t.name, quoteCols(t.keys, ""), t.name))
		}
	}
	b := make([]byte, 8)
	if _, err := cryptorand.Read(b); err != nil {
		return nil, err
	}
	for _, q := range stmts {
		if _, err := tx.Exec(q); err != nil {
			return nil, fmt.Errorf("replication schema: %w", err)
		}
	}
	if _, err := tx.Exec("INSERT OR IGNORE INTO repl_meta (key, value) VALUES ('epoch', ?)", hex.EncodeToString(b)); err != nil {
		return nil, err
	}
	r := &Replicator{s: s, origin: origin}
	if err := tx.QueryRow("SELECT value FROM repl_meta WHERE key='epoch'").Scan(&r.epoch); err != nil {
		return nil, err
	}
	if err := r.stampTx(tx); err != nil {
		return nil, err
	}
	return r, tx.Commit()
}

// write runs f in a transaction that holds SQLite's write lock from its first statement, so nothing
// else can change a row between stamping the local changes and applying remote ones.
func (r *Replicator) write(f func(tx *sql.Tx) error) error {
	tx, err := r.s.db.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if _, err := tx.Exec("UPDATE repl_dirty SET ms = ms WHERE 0"); err != nil {
		return err
	}
	if err := f(tx); err != nil {
		return err
	}
	return tx.Commit()
}

func tableByName(name string) *replTable {
	for i := range replTables {
		if replTables[i].name == name {
			return &replTables[i]
		}
	}
	return nil
}

func decodeCols(s string, n int) ([]any, error) {
	d := json.NewDecoder(strings.NewReader(s))
	d.UseNumber()
	var out []any
	if err := d.Decode(&out); err != nil {
		return nil, err
	}
	if len(out) != n {
		return nil, fmt.Errorf("%d columns, want %d", len(out), n)
	}
	for i, v := range out {
		switch x := v.(type) {
		case json.Number:
			num, err := x.Int64()
			if err != nil {
				return nil, err
			}
			out[i] = num
		case string:
		default:
			return nil, fmt.Errorf("bad column type %T", v)
		}
	}
	return out, nil
}

func whereKeys(t *replTable) string {
	parts := make([]string, len(t.keys))
	for i, k := range t.keys {
		parts[i] = `"` + k + `" = ?`
	}
	return strings.Join(parts, " AND ")
}

func putRecord(tx *sql.Tx, rec replRecord) error {
	_, err := tx.Exec(`INSERT OR REPLACE INTO repl_rec (kind, key, val, ts, origin, deleted, lseq)
		VALUES (?, ?, ?, ?, ?, ?, (SELECT COALESCE(MAX(lseq), 0) + 1 FROM repl_rec))`,
		rec.Kind, rec.Key, rec.Val, rec.TS, rec.Origin, rec.Deleted)
	return err
}

func (r *Replicator) stampTx(tx *sql.Tx) error {
	rows, err := tx.Query("SELECT kind, key, ms FROM repl_dirty ORDER BY ms")
	if err != nil {
		return err
	}
	type dirty struct {
		kind, key string
		ms        int64
	}
	var list []dirty
	for rows.Next() {
		var d dirty
		if err := rows.Scan(&d.kind, &d.key, &d.ms); err != nil {
			rows.Close()
			return err
		}
		list = append(list, d)
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return err
	}
	for _, d := range list {
		t := tableByName(d.kind)
		if t == nil {
			continue
		}
		keys, err := decodeCols(d.key, len(t.keys))
		if err != nil {
			return err
		}
		rec := replRecord{Kind: d.kind, Key: d.key, Origin: r.origin, TS: d.ms}
		err = tx.QueryRow(fmt.Sprintf("SELECT json_array(%s) FROM %s WHERE %s", quoteCols(t.vals, ""), t.name, whereKeys(t)), keys...).Scan(&rec.Val)
		if errors.Is(err, sql.ErrNoRows) {
			rec.Deleted = true
		} else if err != nil {
			return err
		}
		var oldVal string
		var oldTS int64
		var oldDeleted bool
		err = tx.QueryRow("SELECT val, ts, deleted FROM repl_rec WHERE kind = ? AND key = ?", d.kind, d.key).Scan(&oldVal, &oldTS, &oldDeleted)
		if err != nil && !errors.Is(err, sql.ErrNoRows) {
			return err
		}
		found := err == nil
		if found && oldVal == rec.Val && oldDeleted == rec.Deleted {
			continue // rewritten with the same content (a node re-registering every 20 s)
		}
		if d.ms == 0 {
			rec.TS = 1
		}
		if found && rec.TS <= oldTS {
			rec.TS = oldTS + 1
		}
		if err := putRecord(tx, rec); err != nil {
			return err
		}
	}
	_, err = tx.Exec("DELETE FROM repl_dirty")
	return err
}

// Merge applies records received from a peer and returns how many were newer than what we had.
func (r *Replicator) Merge(records []replRecord) (int, error) {
	applied := 0
	err := r.write(func(tx *sql.Tx) error {
		if err := r.stampTx(tx); err != nil {
			return err
		}
		limit := time.Now().UnixMilli() + replMaxSkewMs
		for _, rec := range records {
			t := tableByName(rec.Kind)
			if t == nil {
				continue
			}
			if rec.TS > limit {
				log.Printf("replication: %s record from %s is more than 5 min in the future, ignored (check the clocks)", rec.Kind, rec.Origin)
				continue
			}
			keys, err := decodeCols(rec.Key, len(t.keys))
			if err != nil {
				return fmt.Errorf("%s key: %w", rec.Kind, err)
			}
			var ts int64
			var origin string
			err = tx.QueryRow("SELECT ts, origin FROM repl_rec WHERE kind = ? AND key = ?", rec.Kind, rec.Key).Scan(&ts, &origin)
			if err != nil && !errors.Is(err, sql.ErrNoRows) {
				return err
			}
			if err == nil && (rec.TS < ts || (rec.TS == ts && rec.Origin <= origin)) {
				continue
			}
			if rec.Deleted {
				_, err = tx.Exec(fmt.Sprintf("DELETE FROM %s WHERE %s", t.name, whereKeys(t)), keys...)
			} else {
				vals, derr := decodeCols(rec.Val, len(t.vals))
				if derr != nil {
					return fmt.Errorf("%s value: %w", rec.Kind, derr)
				}
				all := append(append([]string{}, t.keys...), t.vals...)
				_, err = tx.Exec(fmt.Sprintf("INSERT OR REPLACE INTO %s (%s) VALUES (%s)", t.name, quoteCols(all, ""),
					strings.TrimSuffix(strings.Repeat("?,", len(all)), ",")), append(append([]any{}, keys...), vals...)...)
			}
			if err != nil {
				return err
			}
			if err := putRecord(tx, rec); err != nil {
				return err
			}
			// the triggers fired for our own apply: it is not a local change
			if _, err := tx.Exec("DELETE FROM repl_dirty WHERE kind = ? AND key = ?", rec.Kind, rec.Key); err != nil {
				return err
			}
			applied++
		}
		return nil
	})
	if err == nil && applied > 0 {
		err = r.fixDuplicateIPs()
	}
	return applied, err
}

// fixDuplicateIPs: two relays can give the same address to two new nodes before they hear of each
// other. The node with the higher id moves. Every relay computes the same result.
func (r *Replicator) fixDuplicateIPs() error {
	comms, err := r.s.ListCommunities()
	if err != nil {
		return err
	}
	for _, c := range comms {
		nodes, err := r.s.ListNodes(c.Name)
		if err != nil {
			return err
		}
		ids := make([]string, 0, len(nodes))
		taken := map[string]bool{}
		for id, n := range nodes {
			ids = append(ids, id)
			taken[n.IP] = true
		}
		sort.Strings(ids)
		seen := map[string]bool{}
		for _, id := range ids {
			ip := nodes[id].IP
			if !seen[ip] {
				seen[ip] = true
				continue
			}
			nid, err := hex.DecodeString(id)
			if err != nil {
				continue
			}
			newIP, err := allocIP(c.Subnet, nid, taken)
			if err != nil {
				return err
			}
			if _, err := r.s.db.Exec("UPDATE nodes SET ip = ? WHERE comm = ? AND id = ?", newIP, c.Name, id); err != nil {
				return err
			}
			taken[newIP], seen[newIP] = true, true
			log.Printf("replication: %s was held by two nodes, %.8s moves to %s (restart that node)", ip, id, newIP)
		}
	}
	return nil
}

// Changes returns up to replBatch records after cursor.
func (r *Replicator) Changes(cursor int64) (out []replRecord, next int64, more bool, err error) {
	next = cursor
	err = r.write(func(tx *sql.Tx) error {
		if err := r.stampTx(tx); err != nil {
			return err
		}
		rows, err := tx.Query("SELECT kind, key, val, ts, origin, deleted, lseq FROM repl_rec WHERE lseq > ? ORDER BY lseq LIMIT ?", cursor, replBatch+1)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var rec replRecord
			var lseq int64
			if err := rows.Scan(&rec.Kind, &rec.Key, &rec.Val, &rec.TS, &rec.Origin, &rec.Deleted, &lseq); err != nil {
				return err
			}
			if len(out) == replBatch {
				more = true
				break
			}
			out, next = append(out, rec), lseq
		}
		return rows.Err()
	})
	return out, next, more, err
}

// replReplySig binds a reply to the request it answers, so a reply cannot be forged or replayed on
// a plain-HTTP link. It does not hide the content (password hashes): use https between relays.
func replReplySig(secret []byte, requestSig string, body []byte) string {
	mac := hmac.New(sha256.New, secret)
	mac.Write([]byte("fed-reply|" + requestSig + "|"))
	mac.Write(body)
	return hex.EncodeToString(mac.Sum(nil))
}

func bodyHash(b []byte) string {
	h := sha256.Sum256(b)
	return hex.EncodeToString(h[:])
}

// Handler serves POST /fed/v1/sync.
func (r *Replicator) Handler(secret []byte) http.HandlerFunc {
	return func(w http.ResponseWriter, req *http.Request) {
		body, err := io.ReadAll(io.LimitReader(req.Body, replMaxBody))
		if err != nil {
			http.Error(w, "bad body", http.StatusBadRequest)
			return
		}
		origin, sig := req.Header.Get("X-Fed-Origin"), req.Header.Get("X-Fed-Sig")
		ts, err := strconv.ParseInt(req.Header.Get("X-Fed-Ts"), 10, 64)
		d := time.Now().Unix() - ts
		if err != nil || origin == "" || d > 60 || d < -60 ||
			!hmac.Equal([]byte(sig), []byte(fedSignature(secret, origin, ts, "POST", replPath, bodyHash(body)))) {
			http.Error(w, "bad federation signature", http.StatusUnauthorized)
			return
		}
		var in replMessage
		if err := json.Unmarshal(body, &in); err != nil {
			http.Error(w, "bad json", http.StatusBadRequest)
			return
		}
		if _, err := r.Merge(in.Records); err != nil {
			log.Printf("replication: merge from %s: %v", origin, err)
			http.Error(w, "merge failed", http.StatusInternalServerError)
			return
		}
		out := replMessage{Epoch: r.epoch}
		out.Records, out.Next, out.More, err = r.Changes(in.Cursor)
		if err != nil {
			http.Error(w, "read failed", http.StatusInternalServerError)
			return
		}
		b, _ := json.Marshal(out)
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("X-Fed-Sig", replReplySig(secret, sig, b))
		w.Write(b)
	}
}

// replCursor is what we remember about one peer, in memory: after a restart everything is exchanged
// again, which is cheap for a registry of this size.
type replCursor struct {
	epoch      string
	pull, push int64
}

// SyncOnce exchanges one batch with a peer; more says another call has work left.
func (r *Replicator) SyncOnce(ctx context.Context, peerURL string, secret []byte, cur *replCursor) (more bool, err error) {
	records, pushNext, pushMore, err := r.Changes(cur.push)
	if err != nil {
		return false, err
	}
	body, err := json.Marshal(replMessage{Epoch: r.epoch, Cursor: cur.pull, Records: records})
	if err != nil {
		return false, err
	}
	ctx, cancel := context.WithTimeout(ctx, 20*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, "POST", strings.TrimRight(peerURL, "/")+replPath, bytes.NewReader(body))
	if err != nil {
		return false, err
	}
	ts := time.Now().Unix()
	sig := fedSignature(secret, r.origin, ts, "POST", replPath, bodyHash(body))
	req.Header.Set("X-Fed-Origin", r.origin)
	req.Header.Set("X-Fed-Ts", strconv.FormatInt(ts, 10))
	req.Header.Set("X-Fed-Sig", sig)
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		return false, err
	}
	defer resp.Body.Close()
	reply, err := io.ReadAll(io.LimitReader(resp.Body, replMaxBody))
	if err != nil {
		return false, err
	}
	if resp.StatusCode != http.StatusOK {
		return false, fmt.Errorf("HTTP %d", resp.StatusCode)
	}
	if !hmac.Equal([]byte(resp.Header.Get("X-Fed-Sig")), []byte(replReplySig(secret, sig, reply))) {
		return false, errors.New("bad reply signature")
	}
	var in replMessage
	if err := json.Unmarshal(reply, &in); err != nil {
		return false, err
	}
	if cur.epoch != in.Epoch {
		// first contact, or the peer's database was replaced: start over both ways
		restarted := cur.epoch != ""
		*cur = replCursor{epoch: in.Epoch}
		if restarted {
			return true, nil
		}
	}
	if _, err := r.Merge(in.Records); err != nil {
		return false, err
	}
	cur.pull, cur.push = in.Next, pushNext
	return in.More || pushMore, nil
}

// Run keeps one peer in step until ctx ends.
func (r *Replicator) Run(ctx context.Context, peerURL string, secret []byte) {
	if strings.HasPrefix(peerURL, "http://") {
		log.Printf("replication with %s is not encrypted: the registry (password hashes included) travels in clear", peerURL)
	}
	var cur replCursor
	lastErr := ""
	for {
		more, err := r.SyncOnce(ctx, peerURL, secret, &cur)
		msg := ""
		if err != nil {
			msg = err.Error()
		}
		if msg != lastErr && ctx.Err() == nil {
			if msg == "" {
				log.Printf("replication with %s works again", peerURL)
			} else {
				log.Printf("replication with %s: %s", peerURL, msg)
			}
			lastErr = msg
		}
		wait := replInterval
		if more && err == nil {
			wait = 0
		}
		select {
		case <-ctx.Done():
			return
		case <-time.After(wait):
		}
	}
}
