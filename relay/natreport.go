// What a node reports about its NAT beyond the type, kept for the other members, and the probe that
// tells a node whether its public address takes packets from a port it never contacted.
package main

import (
	"bytes"
	"crypto/rand"
	"encoding/binary"
	"encoding/json"
	"net"
	"net/http"
	"net/netip"
	"sync"
	"time"
)

type natReport struct {
	Type    string `json:"type"`
	Mapped  string `json:"mapped,omitempty"`
	Inbound *bool  `json:"inbound,omitempty"`
	Delta   int    `json:"delta,omitempty"`
	CGNAT   bool   `json:"cgnat,omitempty"`
	Via     string `json:"via,omitempty"`
}

// clean drops whatever is not a well-formed value: it is passed on to other members.
func (n natReport) clean() natReport {
	if _, err := netip.ParseAddrPort(n.Mapped); err != nil {
		n.Mapped = ""
	}
	if n.Delta < -65535 || n.Delta > 65535 {
		n.Delta = 0
	}
	if n.Via != "pcp" && n.Via != "natpmp" && n.Via != "upnp" {
		n.Via = ""
	}
	return n
}

// setNodeNat stores the details; the type is in the node record.
func (s *Store) setNodeNat(comm, id string, n natReport) error {
	n = n.clean()
	n.Type = ""
	b, err := json.Marshal(n)
	if err != nil {
		return err
	}
	_, err = s.db.Exec(`INSERT INTO node_nat (comm, id, info) VALUES (?, ?, ?)
		ON CONFLICT (comm, id) DO UPDATE SET info = excluded.info WHERE excluded.info <> node_nat.info`, comm, id, string(b))
	return err
}

func (s *Store) nodeNats(comm string) (map[string]natReport, error) {
	rows, err := s.db.Query("SELECT id, info FROM node_nat WHERE comm = ?", comm)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := map[string]natReport{}
	for rows.Next() {
		var id, info string
		if err := rows.Scan(&id, &info); err != nil {
			return nil, err
		}
		var n natReport
		if json.Unmarshal([]byte(info), &n) == nil {
			out[id] = n
		}
	}
	return out, rows.Err()
}

// natTestTarget accepts only the caller's own address, so the relay cannot be made to send packets
// anywhere else.
func natTestTarget(endpoint, caller string) (netip.AddrPort, bool) {
	ap, err := netip.ParseAddrPort(endpoint)
	from, err2 := netip.ParseAddr(caller)
	if err != nil || err2 != nil || ap.Port() == 0 {
		return ap, false
	}
	a := ap.Addr().Unmap()
	if a != from.Unmap() || a.IsLoopback() || a.IsUnspecified() || a.IsMulticast() || a.IsLinkLocalUnicast() {
		return ap, false
	}
	return netip.AddrPortFrom(a, ap.Port()), true
}

// stunProbe sends a Binding request from a new socket and waits for the answer.
func stunProbe(target netip.AddrPort) bool {
	conn, err := net.DialUDP("udp", nil, net.UDPAddrFromAddrPort(target))
	if err != nil {
		return false
	}
	defer conn.Close()
	req := make([]byte, 20)
	binary.BigEndian.PutUint16(req, 0x0001)
	binary.BigEndian.PutUint32(req[4:], 0x2112A442)
	if _, err := rand.Read(req[8:]); err != nil {
		return false
	}
	buf := make([]byte, 1500)
	for try := 0; try < 2; try++ {
		if _, err := conn.Write(req); err != nil {
			return false
		}
		conn.SetReadDeadline(time.Now().Add(time.Second))
		for {
			n, err := conn.Read(buf)
			if err != nil {
				break
			}
			if n >= 20 && binary.BigEndian.Uint16(buf) == 0x0101 && bytes.Equal(buf[4:20], req[4:20]) {
				return true
			}
		}
	}
	return false
}

// natTestLimiter: per node, a burst of three probes, then one every five seconds.
type natTestLimiter struct {
	mu   sync.Mutex
	next map[string]time.Time
}

func (l *natTestLimiter) allow(key string) bool {
	const every, burst = 5 * time.Second, 3
	now := time.Now()
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.next == nil || len(l.next) > 5000 {
		l.next = map[string]time.Time{}
	}
	at := l.next[key]
	if at.Before(now) {
		at = now
	}
	if at.Sub(now) > (burst-1)*every {
		return false
	}
	l.next[key] = at.Add(every)
	return true
}

// POST /v1/c/{comm}/nodes/{nid}/nat-test {"endpoint": "ip:port"} -> {"reachable": bool}
func handleNatTest(store *Store, haveStun bool) http.HandlerFunc {
	limit := &natTestLimiter{}
	return func(w http.ResponseWriter, req *http.Request) {
		comm, nid := req.PathValue("comm"), req.PathValue("nid")
		c := claimsFrom(req)
		if !haveStun {
			http.Error(w, "this relay has no NAT test service", http.StatusServiceUnavailable)
			return
		}
		nodes, err := store.ListNodes(comm)
		if err != nil {
			http.Error(w, "storage error", http.StatusInternalServerError)
			return
		}
		rec, ok := nodes[nid]
		if !ok || (rec.Owner != c.User && c.Role != "admin") {
			http.Error(w, "node is not registered to this account", http.StatusForbidden)
			return
		}
		var body struct {
			Endpoint string `json:"endpoint"`
		}
		if err := json.NewDecoder(http.MaxBytesReader(w, req.Body, 1024)).Decode(&body); err != nil {
			http.Error(w, "bad body", http.StatusBadRequest)
			return
		}
		target, ok := natTestTarget(body.Endpoint, clientIP(req))
		if !ok {
			http.Error(w, "the endpoint must be your own public address as ip:port", http.StatusBadRequest)
			return
		}
		if !limit.allow(comm + "/" + nid) {
			http.Error(w, "too many NAT tests", http.StatusTooManyRequests)
			return
		}
		writeJSON(w, map[string]any{"reachable": stunProbe(target)})
	}
}
