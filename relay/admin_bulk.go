// Many accounts at once: POST /admin/api/c/{comm}/users/bulk, for the relay administrator and the community's
// administrators. The relay makes the passwords and sends them back once; only their hashes are kept.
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
}

func handleAdminUserBulk(store *Store) http.HandlerFunc {
	return func(w http.ResponseWriter, req *http.Request) {
		comm := req.PathValue("comm")
		var body struct {
			Prefix, Role string
			Count        int
			MaxNodes     *int `json:"max_nodes"`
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
		if c, err := store.GetCommunity(comm); err != nil || c == nil {
			http.Error(w, "unknown community", http.StatusNotFound)
			return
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
			password, err := randomPassword()
			if err != nil {
				break
			}
			hash, err := hashPassword(password, 1<<15)
			if err != nil || store.CreateUser(comm, name, hash, body.Role, maxNodes) != nil {
				break
			}
			created = append(created, bulkAccount{name, password})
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
