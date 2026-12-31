// Node registry HTTP API: PUT/GET/DELETE /v1/c/{comm}/nodes[/{nid}], GET /v1/c/{comm}.
// Mirrors meshdb.py's join_node IP/MAC allocation exactly (same hash-based formulas, so a real
// oneq node pointed at this prototype would get IPs allocated the same deterministic way),
// ownership/quota rules, and oneqrelay.py's h_put_node/h_list_nodes response shapes, including
// proof-of-possession (pop.go) and the offer/relay-delegation/exit-node/routes fields routes.go and
// relay.go add elsewhere. Still skips: NAT info beyond a bare type string (no endpoints/rendezvous
// — the node doesn't do NAT traversal yet either, see server-go/node/README.md), per-community-
// relay federation attachment tracking (relay_at) — see main.go's file header for the rest.
package main

import (
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"strings"
	"time"
)

// nonNilStrings turns a nil slice into [] for JSON, same as the inline closure handleListNodes
// already used for Endpoints below, factored out since handleAdminComm (admin.go) now needs it too.
func nonNilStrings(s []string) []string {
	if s == nil {
		return []string{}
	}
	return s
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
		return "", regErrorf(http.StatusBadRequest, "bad subnet")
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
	return "", regErrorf(http.StatusInsufficientStorage, "community address space is full")
}

// joinNode mirrors Registry.join_node: allocate-or-update a node record, enforcing ownership
// (an existing node id belongs to whoever registered it first, unless the caller is a community
// admin), a public-key mismatch (409: the id is a hash of the key, so this means tampering or a
// collision), the PoP lock (`pop: true` once verified, from then on every update needs a proof),
// community capacity and the owning account's node quota.
func joinNode(store *Store, comm, user, role string, nid []byte, pubB64, name string, verified bool) (*NodeRecord, error) {
	nidHex := hex.EncodeToString(nid)
	c, err := store.GetCommunity(comm)
	if err != nil {
		return nil, err
	}
	if c == nil {
		return nil, regErrorf(http.StatusNotFound, "unknown community")
	}
	cur, err := store.GetNode(comm, nidHex)
	if err != nil {
		return nil, err
	}
	if cur != nil {
		if cur.Owner != user && role != "admin" {
			return nil, regErrorf(http.StatusForbidden, "node id belongs to another user")
		}
		if cur.Pub != pubB64 {
			return nil, regErrorf(http.StatusConflict, "public key mismatch")
		}
		if cur.PoP && !verified {
			return nil, regErrorf(http.StatusForbidden, "this node id is protected by a proof of possession of its key")
		}
		if verified {
			cur.PoP = true
		}
		if name != "" {
			cur.Name = name
		}
		if err := store.UpsertNode(comm, nidHex, cur); err != nil {
			return nil, err
		}
		// a node that announced itself before logging in: still pending, but it may have been added on /admin
		if cur.Pending {
			res, err := claimReservation(store, comm, user, name)
			if err != nil {
				return nil, err
			}
			if res != nil && res.IP != "" {
				cur.IP, cur.MAC, cur.Owner, cur.Pending = res.IP, deriveMAC(nid, 0), user, false
				if err := store.AdminUpdateNode(comm, nidHex, cur.Name, cur.IP, cur.MAC, cur.Owner); err != nil {
					return nil, err
				}
				if err := store.DeleteReservation(comm, name); err != nil {
					return nil, err
				}
			}
		}
		return cur, nil
	}
	n, err := store.CountNodes(comm)
	if err != nil {
		return nil, err
	}
	if n >= c.MaxNodes {
		return nil, regErrorf(http.StatusInsufficientStorage, "community is full")
	}
	u, err := store.GetUser(comm, user)
	if err != nil {
		return nil, err
	}
	maxNodes := 5
	if u != nil {
		maxNodes = u.MaxNodes
	}
	owned, err := store.CountNodesByOwner(comm, user)
	if err != nil {
		return nil, err
	}
	if owned >= maxNodes {
		return nil, regErrorf(http.StatusForbidden, "node quota exceeded for this user")
	}
	ips, macs, err := store.UsedIPsAndMACs(comm)
	if err != nil {
		return nil, err
	}
	res, err := claimReservation(store, comm, user, name)
	if err != nil {
		return nil, err
	}
	var ip string
	if res != nil && res.IP != "" {
		ip = res.IP
	} else if ip, err = allocIP(c.Subnet, nid, ips); err != nil {
		return nil, err
	}
	var mac string
	for salt := byte(0); ; salt++ {
		mac = deriveMAC(nid, salt)
		if !macs[mac] {
			break
		}
	}
	rec := &NodeRecord{Pub: pubB64, Name: name, IP: ip, MAC: mac, Owner: user, PoP: verified}
	if err := store.UpsertNode(comm, nidHex, rec); err != nil {
		return nil, err
	}
	if res != nil {
		if err := store.DeleteReservation(comm, name); err != nil {
			return nil, err
		}
	}
	return rec, nil
}

func handlePutNode(store *Store, popSecret []byte, requirePoP bool, stun *stunInfo) http.HandlerFunc {
	return func(w http.ResponseWriter, req *http.Request) {
		comm, nid := req.PathValue("comm"), req.PathValue("nid")
		c := claimsFrom(req)
		raw, err := hex.DecodeString(nid)
		if err != nil || len(raw) != 16 {
			http.Error(w, "bad node id", http.StatusBadRequest)
			return
		}
		var body struct {
			Pub       string       `json:"pub"`
			Name      string       `json:"name"`
			Offer     *bool        `json:"offer"`
			Nat       *struct {
				Type string `json:"type"`
			} `json:"nat"`
			PoP       *popProofMsg `json:"pop"`
			Endpoints []string     `json:"endpoints"`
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
		verified := body.PoP != nil
		if verified && !VerifyPoP(popSecret, nid, body.PoP, time.Now()) {
			http.Error(w, "bad or expired proof of possession", http.StatusForbidden)
			return
		}
		if !verified && requirePoP {
			http.Error(w, "proof of possession required", http.StatusForbidden)
			return
		}

		rec, err := joinNode(store, comm, c.User, c.Role, raw, body.Pub, body.Name, verified)
		if err != nil {
			writeRegErr(w, err)
			return
		}
		if body.Offer != nil {
			rec.Offer = *body.Offer
			if err := store.UpsertNode(comm, nid, rec); err != nil {
				http.Error(w, "storage error", http.StatusInternalServerError)
				return
			}
		}
		if body.Nat != nil {
			rec.NatType = body.Nat.Type
			if err := store.UpsertNode(comm, nid, rec); err != nil {
				http.Error(w, "storage error", http.StatusInternalServerError)
				return
			}
		}
		if body.Endpoints != nil {
			rec.Endpoints = body.Endpoints
			if err := store.UpsertNode(comm, nid, rec); err != nil {
				http.Error(w, "storage error", http.StatusInternalServerError)
				return
			}
		}

		subnet, mtu, _ := store.Community(comm)
		ones, _ := prefixOf(subnet)
		out := map[string]any{
			"ip": rec.IP, "mac": rec.MAC, "prefix": ones, "mtu": mtu,
			"subnet": subnet, "now_ms": time.Now().UnixMilli(),
			"pop": popMode(requirePoP),
		}
		if rec.Offer {
			if g, err := store.RelayGrant(comm, nid, time.Now().UnixMilli()); err == nil && g != nil {
				out["relay_role"] = map[string]any{"max_kbps": g.MaxKbps, "exp": g.ExpMs}
			}
		}
		if stun != nil {
			out["stun"] = map[string]any{"port": stun.Port, "alt_port": stun.AltPort, "change_port": stun.ChangePort}
		}
		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(out)
	}
}

// stunInfo mirrors the subset of oneqrelay.py's comm_info()'s "stun" field a node needs to run its
// own NAT classification (node/nat.go's ClassifyNAT) against this relay's STUN service.
type stunInfo struct{ Port, AltPort, ChangePort int }

func popMode(required bool) string {
	if required {
		return "required"
	}
	return "optional"
}

func prefixOf(cidr string) (int, int) {
	_, n, err := net.ParseCIDR(cidr)
	if err != nil {
		return 0, 0
	}
	ones, bits := n.Mask.Size()
	return ones, bits
}

// handleChallenge issues a PoP challenge (pop.go) for a public key the caller claims; only the
// holder of the matching private key can answer it, so this is safe to expose to any authenticated
// community member (mirrors oneqrelay.py's h_challenge).
func handleChallenge(popSecret []byte) http.HandlerFunc {
	return func(w http.ResponseWriter, req *http.Request) {
		nid := req.PathValue("nid")
		var body struct{ Pub string `json:"pub"` }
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
		ch, err := MakeChallenge(popSecret, pub, time.Now())
		if err != nil {
			http.Error(w, "bad public key", http.StatusBadRequest)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(ch)
	}
}

const (
	maxDeviceNameLen  = 128
	maxAnnounceNets   = 8
	maxPendingPerComm = 200
)

// handleAnnounce is the only way into the registry for a node that has never logged in: proof of
// possession of its own key (pop.go) is the only authentication (see handleAnnounceChallenge's
// wiring in main.go — the challenge for it is the same handleChallenge, just reached without
// requireAuth), never a community account. A brand new node id becomes a Pending row (no owner,
// no address — see UpsertAnnounce); an id that already exists, pending or a full member, only ever
// has these 4 self-reported columns refreshed, so a node can re-announce on every start without
// disturbing anything the operator set in /admin.
func handleAnnounce(store *Store, popSecret []byte) http.HandlerFunc {
	return func(w http.ResponseWriter, req *http.Request) {
		comm := req.PathValue("comm")
		c, err := store.GetCommunity(comm)
		if err != nil {
			http.Error(w, "storage error", http.StatusInternalServerError)
			return
		}
		if c == nil {
			http.Error(w, "unknown community", http.StatusNotFound)
			return
		}
		var body struct {
			Pub          string       `json:"pub"`
			PoP          *popProofMsg `json:"pop"`
			DeviceName   string       `json:"device_name"`
			Serial       string       `json:"serial"`
			ExitCapable  bool         `json:"exit_capable"`
			RoutableNets []string     `json:"routable_nets"`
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
		nid := hex.EncodeToString(sum[:16])
		if body.PoP == nil || !VerifyPoP(popSecret, nid, body.PoP, time.Now()) {
			http.Error(w, "proof of possession required", http.StatusForbidden)
			return
		}
		if len(body.DeviceName) > maxDeviceNameLen || len(body.Serial) > maxDeviceNameLen {
			http.Error(w, "device_name/serial too long", http.StatusBadRequest)
			return
		}
		if len(body.RoutableNets) > maxAnnounceNets {
			http.Error(w, fmt.Sprintf("at most %d routable networks", maxAnnounceNets), http.StatusBadRequest)
			return
		}
		_, commNet, err := net.ParseCIDR(c.Subnet)
		if err != nil {
			http.Error(w, "storage error", http.StatusInternalServerError)
			return
		}
		nets := make([]string, 0, len(body.RoutableNets))
		for _, cidr := range body.RoutableNets {
			ip, ipnet, err := net.ParseCIDR(cidr)
			if err != nil || ipnet.IP.To4() == nil || !ip.Equal(ipnet.IP) {
				http.Error(w, "bad routable network "+cidr+" (use a.b.c.d/prefix with the network address)", http.StatusBadRequest)
				return
			}
			if isUnroutableIPv4(ipnet.IP) || isUnroutableIPv4(broadcastOf(ipnet)) {
				http.Error(w, "loopback, multicast, link-local and reserved networks cannot be announced as routable", http.StatusBadRequest)
				return
			}
			if networksOverlap(ipnet, commNet) {
				http.Error(w, "a routable network cannot overlap the community's own subnet", http.StatusBadRequest)
				return
			}
			nets = append(nets, ipnet.String())
		}
		cur, err := store.GetNode(comm, nid)
		if err != nil {
			http.Error(w, "storage error", http.StatusInternalServerError)
			return
		}
		if cur == nil {
			pending, err := store.CountPending(comm)
			if err != nil {
				http.Error(w, "storage error", http.StatusInternalServerError)
				return
			}
			if pending >= maxPendingPerComm {
				http.Error(w, "too many pending enrollments, try again later", http.StatusTooManyRequests)
				return
			}
		}
		if err := store.UpsertAnnounce(comm, nid, body.Pub, body.DeviceName, body.Serial, body.ExitCapable, nets); err != nil {
			http.Error(w, "storage error", http.StatusInternalServerError)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(map[string]any{"id": nid, "pending": cur == nil || cur.Pending})
	}
}

// handleListNodes mirrors h_list_nodes: {"nodes": [...members()...], "routes": [...], "origin": ...}
// — a richer shape than a bare node array, matched here so relayclient.go's real wire format
// matches oneqrelay.py's.
func handleListNodes(store *Store, reg *registry, origin string) http.HandlerFunc {
	return func(w http.ResponseWriter, req *http.Request) {
		comm := req.PathValue("comm")
		nodes, err := store.ListNodes(comm)
		if err != nil {
			http.Error(w, "storage error", http.StatusInternalServerError)
			return
		}
		out := []map[string]any{}
		for id, r := range nodes {
			online := reg.get(comm+"/"+id) != nil
			item := map[string]any{
				"id": id, "pub": r.Pub, "ip": r.IP, "mac": r.MAC, "name": r.Name, "owner": r.Owner,
				"online": online, "offer": r.Offer, "exit_node": r.ExitNode, "endpoints": nonNilStrings(r.Endpoints),
			}
			if r.NatType != "" {
				item["nat"] = map[string]any{"type": r.NatType}
			} else {
				item["nat"] = nil
			}
			if r.Offer {
				if g, err := store.RelayGrant(comm, id, time.Now().UnixMilli()); err == nil && g != nil {
					item["relay_role"] = map[string]any{"max_kbps": g.MaxKbps, "exp": g.ExpMs}
				} else {
					item["relay_role"] = nil
				}
			} else {
				item["relay_role"] = nil
			}
			out = append(out, item)
		}
		routes, err := store.ListRoutes(comm)
		if err != nil {
			http.Error(w, "storage error", http.StatusInternalServerError)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(map[string]any{"nodes": out, "routes": routesJSON(routes), "origin": origin})
	}
}

func routesJSON(routes []RouteRecord) []map[string]any {
	out := make([]map[string]any, 0, len(routes))
	for _, r := range routes {
		out = append(out, map[string]any{"cidr": r.CIDR, "via": r.Via, "by": r.By, "prio": r.Prio})
	}
	return out
}

// handleDeleteNode mirrors delete_node: only the owner or a community admin may remove a node id.
func handleDeleteNode(store *Store) http.HandlerFunc {
	return func(w http.ResponseWriter, req *http.Request) {
		comm, nid := req.PathValue("comm"), req.PathValue("nid")
		c := claimsFrom(req)
		cur, err := store.GetNode(comm, nid)
		if err != nil {
			http.Error(w, "storage error", http.StatusInternalServerError)
			return
		}
		if cur == nil {
			http.Error(w, "unknown node", http.StatusNotFound)
			return
		}
		if cur.Owner != c.User && c.Role != "admin" {
			http.Error(w, "not your node", http.StatusForbidden)
			return
		}
		if err := store.DeleteNode(comm, nid); err != nil {
			http.Error(w, "storage error", http.StatusInternalServerError)
			return
		}
		w.WriteHeader(http.StatusNoContent)
	}
}

func handleComm(store *Store) http.HandlerFunc {
	return func(w http.ResponseWriter, req *http.Request) {
		comm := req.PathValue("comm")
		subnet, mtu, ok := store.Community(comm)
		if !ok {
			http.Error(w, "unknown community", http.StatusNotFound)
			return
		}
		ones, _ := prefixOf(subnet)
		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(map[string]any{"subnet": subnet, "prefix": ones, "mtu": mtu})
	}
}
