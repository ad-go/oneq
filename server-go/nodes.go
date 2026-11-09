// Node registry HTTP API: PUT/GET/DELETE /v1/c/{comm}/nodes[/{nid}], GET /v1/c/{comm}.
// Mirrors meshdb.py's join_node IP/MAC allocation exactly (same hash-based formulas, so a real
// oneq node pointed at this prototype would get IPs allocated the same deterministic way) and
// oneqrelay.py's h_put_node response shape. In-memory only (no persistence, no restart survival),
// and skips: proof-of-possession, NAT info, relay delegation/offer, routes, per-user node quotas,
// auth (claims()) — see main.go's file header for the full list of what's out of scope.
package main

import (
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"net"
	"net/http"
	"strings"
	"sync"
	"time"
)

type community struct {
	Subnet string // CIDR, e.g. "10.10.0.0/24"
	MTU    int
}

type nodeRec struct {
	Pub  string `json:"pub"`
	Name string `json:"name"`
	IP   string `json:"ip"`
	MAC  string `json:"mac"`
}

type nodeStore struct {
	mu    sync.Mutex
	comms map[string]community
	nodes map[string]map[string]*nodeRec // comm -> nodeIDhex -> rec
}

func newNodeStore() *nodeStore {
	return &nodeStore{
		comms: map[string]community{"oneq": {Subnet: "10.10.0.0/24", MTU: 1220}},
		nodes: map[string]map[string]*nodeRec{},
	}
}

// deriveMAC mirrors meshdb.derive_mac: sha256("mac"+node_id+salt byte), 0x02 prefix (locally administered, unicast) + 5 bytes.
func deriveMAC(nodeID []byte, salt byte) string {
	h := sha256.Sum256(append(append([]byte("mac"), nodeID...), salt))
	b := append([]byte{0x02}, h[:5]...)
	parts := make([]string, len(b))
	for i, x := range b {
		parts[i] = hex.EncodeToString([]byte{x})
	}
	return strings.Join(parts, ":")
}

// allocIP mirrors meshdb._alloc_ip: deterministic pseudo-random start from sha256("alloc"+node_id),
// linear probe over the network's host addresses for the first address not in `taken`.
func allocIP(subnet string, nodeID []byte, taken map[string]bool) (string, error) {
	_, ipnet, err := net.ParseCIDR(subnet)
	if err != nil {
		return "", err
	}
	ones, bits := ipnet.Mask.Size()
	n := (1 << uint(bits-ones)) - 2
	if n <= 0 {
		return "", errBadSubnet
	}
	h := sha256.Sum256(append([]byte("alloc"), nodeID...))
	start := int(h[0])<<56 | int(h[1])<<48 | int(h[2])<<40 | int(h[3])<<32 | int(h[4])<<24 | int(h[5])<<16 | int(h[6])<<8 | int(h[7])
	if start < 0 {
		start = -start
	}
	start %= n
	base := ipnet.IP.To4()
	netInt := uint32(base[0])<<24 | uint32(base[1])<<16 | uint32(base[2])<<8 | uint32(base[3])
	for i := 0; i < n; i++ {
		off := uint32((start+i)%n) + 1
		ip := netInt + off
		ipStr := net.IPv4(byte(ip>>24), byte(ip>>16), byte(ip>>8), byte(ip)).String()
		if !taken[ipStr] {
			return ipStr, nil
		}
	}
	return "", errCommFull
}

var (
	errBadSubnet = &httpErr{"bad subnet"}
	errCommFull  = &httpErr{"community address space is full"}
)

type httpErr struct{ msg string }

func (e *httpErr) Error() string { return e.msg }

func handlePutNode(ns *nodeStore) http.HandlerFunc {
	return func(w http.ResponseWriter, req *http.Request) {
		comm, nid := req.PathValue("comm"), req.PathValue("nid")
		raw, err := hex.DecodeString(nid)
		if err != nil || len(raw) != 16 {
			http.Error(w, "bad node id", http.StatusBadRequest)
			return
		}
		var body struct {
			Pub  string `json:"pub"`
			Name string `json:"name"`
		}
		if err := json.NewDecoder(req.Body).Decode(&body); err != nil {
			http.Error(w, "bad body", http.StatusBadRequest)
			return
		}
		pub, err := base64.StdEncoding.DecodeString(body.Pub)
		if err != nil {
			http.Error(w, "bad public key", http.StatusBadRequest)
			return
		}
		sum := sha256.Sum256(pub)
		if hex.EncodeToString(sum[:16]) != nid {
			http.Error(w, "node id does not match public key", http.StatusBadRequest)
			return
		}

		ns.mu.Lock()
		defer ns.mu.Unlock()
		c, ok := ns.comms[comm]
		if !ok {
			http.Error(w, "unknown community", http.StatusNotFound)
			return
		}
		if ns.nodes[comm] == nil {
			ns.nodes[comm] = map[string]*nodeRec{}
		}
		rec, exists := ns.nodes[comm][nid]
		if !exists {
			taken := map[string]bool{}
			for _, r := range ns.nodes[comm] {
				taken[r.IP] = true
			}
			ip, err := allocIP(c.Subnet, raw, taken)
			if err != nil {
				http.Error(w, err.Error(), http.StatusInsufficientStorage)
				return
			}
			macs := map[string]bool{}
			for _, r := range ns.nodes[comm] {
				macs[r.MAC] = true
			}
			var mac string
			for salt := byte(0); ; salt++ {
				mac = deriveMAC(raw, salt)
				if !macs[mac] {
					break
				}
			}
			rec = &nodeRec{Pub: body.Pub, Name: body.Name, IP: ip, MAC: mac}
			ns.nodes[comm][nid] = rec
		} else if body.Name != "" {
			rec.Name = body.Name
		}

		ones, _ := prefixOf(c.Subnet)
		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(map[string]any{
			"ip": rec.IP, "mac": rec.MAC, "prefix": ones, "mtu": c.MTU,
			"subnet": c.Subnet, "now_ms": time.Now().UnixMilli(),
		})
	}
}

func prefixOf(cidr string) (int, int) {
	_, n, err := net.ParseCIDR(cidr)
	if err != nil {
		return 0, 0
	}
	ones, bits := n.Mask.Size()
	return ones, bits
}

func handleListNodes(ns *nodeStore, reg *registry) http.HandlerFunc {
	return func(w http.ResponseWriter, req *http.Request) {
		comm := req.PathValue("comm")
		ns.mu.Lock()
		defer ns.mu.Unlock()
		out := []map[string]any{}
		for id, r := range ns.nodes[comm] {
			online := reg.get(comm+"/"+id) != nil
			out = append(out, map[string]any{
				"id": id, "ip": r.IP, "mac": r.MAC, "name": r.Name, "online": online,
			})
		}
		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(out)
	}
}

func handleDeleteNode(ns *nodeStore) http.HandlerFunc {
	return func(w http.ResponseWriter, req *http.Request) {
		comm, nid := req.PathValue("comm"), req.PathValue("nid")
		ns.mu.Lock()
		if ns.nodes[comm] != nil {
			delete(ns.nodes[comm], nid)
		}
		ns.mu.Unlock()
		w.WriteHeader(http.StatusNoContent)
	}
}

func handleComm(ns *nodeStore) http.HandlerFunc {
	return func(w http.ResponseWriter, req *http.Request) {
		comm := req.PathValue("comm")
		ns.mu.Lock()
		c, ok := ns.comms[comm]
		ns.mu.Unlock()
		if !ok {
			http.Error(w, "unknown community", http.StatusNotFound)
			return
		}
		ones, _ := prefixOf(c.Subnet)
		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(map[string]any{"subnet": c.Subnet, "prefix": ones, "mtu": c.MTU})
	}
}
