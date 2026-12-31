// "Add node" on the admin page. A node is identified by its key, which only the device has, so a
// node cannot be created before it exists: what the operator creates is a reservation (name,
// account, address). The first node of that account that joins under that name takes it.
package main

import (
	"database/sql"
	"encoding/json"
	"errors"
	"net"
	"net/http"

	"oneqrelaygo/exportcrypto"
)

type Reservation struct {
	Name  string `json:"name"`
	Owner string `json:"owner"`
	IP    string `json:"ip"`
}

func (s *Store) AddReservation(comm string, r Reservation) error {
	_, err := s.db.Exec("INSERT INTO reservations (comm, name, owner, ip) VALUES (?, ?, ?, ?)", comm, r.Name, r.Owner, r.IP)
	return err
}

func (s *Store) GetReservation(comm, name string) (*Reservation, error) {
	r := Reservation{Name: name}
	err := s.db.QueryRow("SELECT owner, ip FROM reservations WHERE comm = ? AND name = ?", comm, name).Scan(&r.Owner, &r.IP)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	return &r, nil
}

func (s *Store) ListReservations(comm string) ([]Reservation, error) {
	rows, err := s.db.Query("SELECT name, owner, ip FROM reservations WHERE comm = ? ORDER BY name", comm)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []Reservation{}
	for rows.Next() {
		var r Reservation
		if err := rows.Scan(&r.Name, &r.Owner, &r.IP); err != nil {
			return nil, err
		}
		out = append(out, r)
	}
	return out, rows.Err()
}

func (s *Store) DeleteReservation(comm, name string) error {
	_, err := s.db.Exec("DELETE FROM reservations WHERE comm = ? AND name = ?", comm, name)
	return err
}

// claimReservation returns the reservation a joining node is entitled to, or nil. The address is
// dropped from it if a node took it in the meantime.
func claimReservation(store *Store, comm, user, name string) (*Reservation, error) {
	if name == "" {
		return nil, nil
	}
	r, err := store.GetReservation(comm, name)
	if err != nil || r == nil || r.Owner != user {
		return nil, err
	}
	nodes, err := store.ListNodes(comm)
	if err != nil {
		return nil, err
	}
	for _, n := range nodes {
		if n.IP == r.IP {
			r.IP = ""
		}
	}
	return r, nil
}

// handleAdminAddNode reserves a node and returns its settings file, encrypted with the account's
// password (which is verified, never changed, and is what the clients ask for on import).
func handleAdminAddNode(store *Store, fpm *fedPeerManager) http.HandlerFunc {
	return func(w http.ResponseWriter, req *http.Request) {
		comm := req.PathValue("comm")
		var body struct {
			Name            string `json:"name"`
			Owner           string `json:"owner"`
			IP              string `json:"ip"`
			AccountPassword string `json:"account_password"`
		}
		if err := json.NewDecoder(req.Body).Decode(&body); err != nil {
			http.Error(w, "bad request", http.StatusBadRequest)
			return
		}
		fail := func(code int, msg string) { http.Error(w, msg, code) }
		if !nameRe.MatchString(body.Name) {
			fail(http.StatusBadRequest, "invalid name")
			return
		}
		c, err := store.GetCommunity(comm)
		if err != nil {
			fail(http.StatusInternalServerError, "storage error")
			return
		}
		if c == nil {
			fail(http.StatusNotFound, "unknown community")
			return
		}
		u, err := store.GetUser(comm, body.Owner)
		if err != nil {
			fail(http.StatusInternalServerError, "storage error")
			return
		}
		if u == nil || u.Disabled {
			fail(http.StatusBadRequest, "unknown or disabled account")
			return
		}
		if !checkPassword(u.Hash, body.AccountPassword) {
			fail(http.StatusForbidden, "wrong password for this account")
			return
		}
		nodes, err := store.ListNodes(comm)
		if err != nil {
			fail(http.StatusInternalServerError, "storage error")
			return
		}
		reserved, err := store.ListReservations(comm)
		if err != nil {
			fail(http.StatusInternalServerError, "storage error")
			return
		}
		members, owned := 0, 0
		for _, n := range nodes {
			if n.Name == body.Name {
				fail(http.StatusConflict, "a node with this name exists")
				return
			}
			if n.Owner != "" {
				members++
			}
			if n.Owner == body.Owner {
				owned++
			}
		}
		for _, r := range reserved {
			if r.Name == body.Name {
				fail(http.StatusConflict, "this name is already reserved")
				return
			}
			members++
			if r.Owner == body.Owner {
				owned++
			}
		}
		if members >= c.MaxNodes {
			fail(http.StatusConflict, "community is full")
			return
		}
		if owned >= u.MaxNodes {
			fail(http.StatusConflict, "node quota exceeded for this account (raise max nodes under Users)")
			return
		}
		used, _, err := store.UsedIPsAndMACs(comm)
		if err != nil {
			fail(http.StatusInternalServerError, "storage error")
			return
		}
		ip := body.IP
		if ip == "" {
			if ip, err = allocIP(c.Subnet, []byte(body.Name), used); err != nil {
				writeRegErr(w, err)
				return
			}
		} else {
			_, subnet, err := net.ParseCIDR(c.Subnet)
			parsed := net.ParseIP(ip).To4()
			if err != nil || parsed == nil || !subnet.Contains(parsed) {
				fail(http.StatusBadRequest, "the address is not in the community subnet")
				return
			}
			ip = parsed.String()
			if used[ip] {
				fail(http.StatusConflict, "the address is in use")
				return
			}
		}
		rec := &NodeRecord{Name: body.Name, Owner: body.Owner, IP: ip}
		out, _ := buildNodeSettings(rec, comm, body.Name, fpm, req.Host, body.AccountPassword)
		plain, err := json.Marshal(out)
		if err != nil {
			fail(http.StatusInternalServerError, "encode error")
			return
		}
		envelope, err := exportcrypto.Encrypt(body.AccountPassword, plain)
		if err != nil {
			fail(http.StatusBadRequest, err.Error())
			return
		}
		if err := store.AddReservation(comm, Reservation{Name: body.Name, Owner: body.Owner, IP: ip}); err != nil {
			fail(http.StatusInternalServerError, "storage error")
			return
		}
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("Content-Disposition", `attachment; filename="oneq-settings-`+body.Name+`.enc.json"`)
		w.Write(envelope)
	}
}

func handleAdminDeleteReservation(store *Store) http.HandlerFunc {
	return func(w http.ResponseWriter, req *http.Request) {
		if err := store.DeleteReservation(req.PathValue("comm"), req.PathValue("name")); err != nil {
			http.Error(w, "storage error", http.StatusInternalServerError)
			return
		}
		w.WriteHeader(http.StatusNoContent)
	}
}
