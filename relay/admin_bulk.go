// Many accounts at once: POST /admin/api/c/{comm}/users/bulk, for the relay administrator and the community's
// administrators. The relay makes the passwords and sends them back once; only their hashes are kept.
// With "nodes", each account also gets a node reservation (reserve.go) under the same number.
package main

import (
	"crypto/rand"
	"encoding/json"
	"fmt"
	"math/big"
	"net/http"
	"regexp"
)

const maxBulkUsers = 200 // each password is hashed with scrypt

// no l, I, 1, O or 0: these are read and typed by people
const passwordAlphabet = "abcdefghijkmnpqrstuvwxyzABCDEFGHJKLMNPQRSTUVWXYZ23456789"

// starts with a letter or digit, so that a name is never a formula in a spreadsheet
var bulkPrefixRe = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_.@-]{0,55}$`)

func randomPassword() (string, error) {
	b := make([]byte, 16)
	for i := range b {
		n, err := rand.Int(rand.Reader, big.NewInt(int64(len(passwordAlphabet))))
		if err != nil {
			return "", err
		}
		b[i] = passwordAlphabet[n.Int64()]
	}
	return string(b), nil
}

type bulkAccount struct {
	User     string `json:"user"`
	Password string `json:"password"`
	Node     string `json:"node,omitempty"`
	IP       string `json:"ip,omitempty"`
}

func handleAdminUserBulk(store *Store) http.HandlerFunc {
	return func(w http.ResponseWriter, req *http.Request) {
		comm := req.PathValue("comm")
		var body struct {
			Prefix, Role string
			Count        int
			MaxNodes     *int `json:"max_nodes"`
			Nodes        bool
			NodePrefix   string `json:"node_prefix"` // empty: the user prefix
		}
		if err := json.NewDecoder(req.Body).Decode(&body); err != nil {
			http.Error(w, "bad body", http.StatusBadRequest)
			return
		}
		if body.Role == "" {
			body.Role = "user"
		}
		maxNodes := 5
		if body.MaxNodes != nil {
			maxNodes = *body.MaxNodes
		}
		if !bulkPrefixRe.MatchString(body.Prefix) || body.Count < 1 || body.Count > maxBulkUsers ||
			(body.Role != "user" && body.Role != "admin") || maxNodes < 0 || maxNodes > 10000 {
			http.Error(w, fmt.Sprintf("need a prefix starting with a letter or digit, 1-%d users, role user or admin, max_nodes 0-10000", maxBulkUsers), http.StatusBadRequest)
			return
		}
		c, err := store.GetCommunity(comm)
		if err != nil || c == nil {
			http.Error(w, "unknown community", http.StatusNotFound)
			return
		}
		var taken map[string]bool // node names in use
		var used map[string]bool  // addresses in use
		if body.Nodes {
			if body.NodePrefix == "" {
				body.NodePrefix = body.Prefix
			}
			if !bulkPrefixRe.MatchString(body.NodePrefix) || maxNodes < 1 {
				http.Error(w, "with nodes: the node name prefix starts with a letter or digit and max_nodes is at least 1", http.StatusBadRequest)
				return
			}
			var members int
			if taken, members, err = store.nodeNames(comm); err == nil {
				used, _, err = store.UsedIPsAndMACs(comm)
			}
			if err != nil {
				http.Error(w, "storage error", http.StatusInternalServerError)
				return
			}
			if members+body.Count > c.MaxNodes {
				http.Error(w, fmt.Sprintf("the community has room for %d more nodes", max(c.MaxNodes-members, 0)), http.StatusConflict)
				return
			}
		}
		// numbered names; the numbers already taken are passed over
		created := []bulkAccount{}
		for i := 1; len(created) < body.Count && i < 100000; i++ {
			name := fmt.Sprintf("%s%03d", body.Prefix, i)
			existing, err := store.GetUser(comm, name)
			if err != nil {
				break
			}
			if existing != nil {
				continue
			}
			var node, ip string
			if body.Nodes {
				node = fmt.Sprintf("%s%03d", body.NodePrefix, i)
				if taken[node] {
					continue
				}
				if ip, err = allocIP(c.Subnet, []byte(node), used); err != nil {
					break
				}
			}
			password, err := randomPassword()
			if err != nil {
				break
			}
			hash, err := hashPassword(password, 1<<15)
			if err != nil || store.CreateUser(comm, name, hash, body.Role, maxNodes) != nil {
				break
			}
			account := bulkAccount{User: name, Password: password}
			if body.Nodes {
				// an account whose node could not be reserved is still reported, for its password
				if store.AddReservation(comm, Reservation{Name: node, Owner: name, IP: ip}) != nil {
					created = append(created, account)
					break
				}
				account.Node, account.IP, used[ip] = node, ip, true
			}
			created = append(created, account)
		}
		// whatever was made is reported, with its passwords: they cannot be asked for again
		if len(created) == 0 {
			http.Error(w, "storage error", http.StatusInternalServerError)
			return
		}
		w.Header().Set("Cache-Control", "no-store")
		writeJSON(w, map[string]any{"users": created, "requested": body.Count})
	}
}

// nodeNames are the names taken by nodes and reservations, and how many places of the community
// they fill.
func (s *Store) nodeNames(comm string) (map[string]bool, int, error) {
	nodes, err := s.ListNodes(comm)
	if err != nil {
		return nil, 0, err
	}
	reserved, err := s.ListReservations(comm)
	if err != nil {
		return nil, 0, err
	}
	names, members := map[string]bool{}, len(reserved)
	for _, n := range nodes {
		names[n.Name] = true
		if n.Owner != "" {
			members++
		}
	}
	for _, r := range reserved {
		names[r.Name] = true
	}
	return names, members, nil
}

// POST /admin/api/c/{comm}/reservations/bulk {"prefix","count","owner"}: numbered node reservations
// for one account. No settings files: those need the account's password.
func handleAdminNodeBulk(store *Store) http.HandlerFunc {
	return func(w http.ResponseWriter, req *http.Request) {
		comm := req.PathValue("comm")
		var body struct {
			Prefix, Owner string
			Count         int
		}
		if err := json.NewDecoder(req.Body).Decode(&body); err != nil {
			http.Error(w, "bad body", http.StatusBadRequest)
			return
		}
		if !bulkPrefixRe.MatchString(body.Prefix) || body.Count < 1 || body.Count > maxBulkUsers {
			http.Error(w, fmt.Sprintf("need a prefix starting with a letter or digit and 1-%d nodes", maxBulkUsers), http.StatusBadRequest)
			return
		}
		c, err := store.GetCommunity(comm)
		if err != nil || c == nil {
			http.Error(w, "unknown community", http.StatusNotFound)
			return
		}
		u, err := store.GetUser(comm, body.Owner)
		if err != nil || u == nil || u.Disabled {
			http.Error(w, "unknown or disabled account", http.StatusBadRequest)
			return
		}
		taken, members, err := store.nodeNames(comm)
		if err != nil {
			http.Error(w, "storage error", http.StatusInternalServerError)
			return
		}
		used, _, err := store.UsedIPsAndMACs(comm)
		if err != nil {
			http.Error(w, "storage error", http.StatusInternalServerError)
			return
		}
		owned, err := store.nodesOf(comm, body.Owner)
		if err != nil {
			http.Error(w, "storage error", http.StatusInternalServerError)
			return
		}
		if members+body.Count > c.MaxNodes {
			http.Error(w, fmt.Sprintf("the community has room for %d more nodes", max(c.MaxNodes-members, 0)), http.StatusConflict)
			return
		}
		if owned+body.Count > u.MaxNodes {
			http.Error(w, fmt.Sprintf("this account may have %d more nodes (raise max nodes under Users)", max(u.MaxNodes-owned, 0)), http.StatusConflict)
			return
		}
		created := []Reservation{}
		for i := 1; len(created) < body.Count && i < 100000; i++ {
			name := fmt.Sprintf("%s%03d", body.Prefix, i)
			if taken[name] {
				continue
			}
			ip, err := allocIP(c.Subnet, []byte(name), used)
			if err != nil {
				break
			}
			r := Reservation{Name: name, Owner: body.Owner, IP: ip}
			if store.AddReservation(comm, r) != nil {
				break
			}
			used[ip] = true
			created = append(created, r)
		}
		if len(created) == 0 {
			http.Error(w, "no node could be reserved", http.StatusInternalServerError)
			return
		}
		writeJSON(w, map[string]any{"nodes": created, "requested": body.Count})
	}
}

// nodesOf counts the nodes and reservations of one account.
func (s *Store) nodesOf(comm, owner string) (int, error) {
	n, err := s.CountNodesByOwner(comm, owner)
	if err != nil {
		return 0, err
	}
	reserved, err := s.ListReservations(comm)
	if err != nil {
		return 0, err
	}
	for _, r := range reserved {
		if r.Owner == owner {
			n++
		}
	}
	return n, nil
}
