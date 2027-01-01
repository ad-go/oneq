// Routes through a gateway node and delegated relay nodes: GET/PUT/DELETE /v1/c/{comm}/routes[/{net}],
// GET /v1/c/{comm}/relays, PUT/DELETE /v1/c/{comm}/relays/{nid}, PUT/DELETE /v1/c/{comm}/exit-node/{nid}.
// Community-token authenticated (requireAuth); the mutating ones additionally need the community
// account's role to be "admin" (requireCommAdmin) — a DIFFERENT admin than the admin page's
// operator password, see auth.go. Mirrors oneqrelay.py's h_list_routes/h_put_route/h_del_route/
// h_list_relays/h_put_relay/h_del_relay/h_put_exit_node/h_del_exit_node and meshdb.py's
// set_route/del_route/grant_relay/revoke_relay/set_exit_node validation rules.
package main

import (
	"encoding/json"
	"net"
	"net/http"
	"strings"
	"time"
)

const (
	routeMinPrefix    = 8
	maxRoutesPerComm  = 64
	routeMaxGateways  = 4
	routeDefaultPrio  = 100
	routeMaxPrio      = 1000
	relayMinKbps      = 100
	relayMaxKbps      = 1_000_000
	relayDefaultKbps  = 20_000
)

var relayNatOK = map[string]bool{"open": true, "cone": true}

// parseRouteKey mirrors Registry.parse_route_key: "a.b.c.d_len" (as used in the URL and route
// IDs) -> its canonical "a.b.c.d/len" form, requiring the network address (no host bits set).
func parseRouteKey(key string) (string, *regErr) {
	cidr := strings.Replace(key, "_", "/", 1)
	ip, ipnet, err := net.ParseCIDR(cidr)
	if err != nil || ipnet.IP.To4() == nil {
		return "", regErrorf(http.StatusBadRequest, "bad network (use a.b.c.d/prefix with the network address, e.g. 192.168.16.0/24)")
	}
	if !ip.Equal(ipnet.IP) {
		return "", regErrorf(http.StatusBadRequest, "bad network (use a.b.c.d/prefix with the network address, e.g. 192.168.16.0/24)")
	}
	return ipnet.String(), nil
}

func broadcastOf(ipnet *net.IPNet) net.IP {
	ip := ipnet.IP.To4()
	mask := ipnet.Mask
	out := make(net.IP, 4)
	for i := range out {
		out[i] = ip[i] | ^mask[i]
	}
	return out
}

// isUnroutableIPv4 mirrors the loopback/multicast/link-local/unspecified/reserved checks set_route
// runs on a network's first and last address (an approximation of Python ipaddress's is_reserved,
// which also covers the IANA Class E block and a few other special-purpose ranges).
func isUnroutableIPv4(ip net.IP) bool {
	return ip.IsLoopback() || ip.IsMulticast() || ip.IsLinkLocalUnicast() || ip.IsUnspecified() ||
		ip.Equal(net.IPv4bcast) || ip[0] >= 240 // 240.0.0.0/4: Class E, reserved
}

func handleListRoutes(store *Store) http.HandlerFunc {
	return func(w http.ResponseWriter, req *http.Request) {
		routes, err := store.ListRoutes(req.PathValue("comm"))
		if err != nil {
			http.Error(w, "storage error", http.StatusInternalServerError)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(map[string]any{"routes": routesJSON(routes)})
	}
}

func handlePutRoute(store *Store) http.HandlerFunc {
	return func(w http.ResponseWriter, req *http.Request) {
		comm := req.PathValue("comm")
		cidr, rerr := parseRouteKey(req.PathValue("net"))
		if rerr != nil {
			writeRegErr(w, rerr)
			return
		}
		var body struct {
			Via  string `json:"via"`
			Prio *int   `json:"prio"`
		}
		if err := json.NewDecoder(req.Body).Decode(&body); err != nil {
			http.Error(w, "bad body", http.StatusBadRequest)
			return
		}
		if len(body.Via) != 32 {
			http.Error(w, "via must be the node id (32 hex digits) of the gateway", http.StatusBadRequest)
			return
		}
		prio := routeDefaultPrio
		if body.Prio != nil {
			prio = *body.Prio
		}
		if prio < 0 || prio > routeMaxPrio {
			http.Error(w, "bad priority (0-1000, lower is preferred)", http.StatusBadRequest)
			return
		}
		c, err := store.GetCommunity(comm)
		if err != nil {
			http.Error(w, "storage error", http.StatusInternalServerError)
			return
		}
		if c == nil {
			http.Error(w, "unknown community", http.StatusNotFound)
			return
		}
		_, ipnet, _ := net.ParseCIDR(cidr)
		ones, _ := ipnet.Mask.Size()
		if ones < routeMinPrefix {
			http.Error(w, "the prefix must be /8 or longer (a route for most of the Internet is refused)", http.StatusBadRequest)
			return
		}
		if isUnroutableIPv4(ipnet.IP) || isUnroutableIPv4(broadcastOf(ipnet)) {
			http.Error(w, "loopback, multicast, link-local and reserved networks cannot be routed", http.StatusBadRequest)
			return
		}
		_, commNet, _ := net.ParseCIDR(c.Subnet)
		if networksOverlap(ipnet, commNet) {
			http.Error(w, "the network overlaps the community's own subnet", http.StatusBadRequest)
			return
		}
		gw, err := store.GetNode(comm, body.Via)
		if err != nil {
			http.Error(w, "storage error", http.StatusInternalServerError)
			return
		}
		if gw == nil {
			http.Error(w, "unknown gateway node", http.StatusNotFound)
			return
		}
		gateways, err := store.RouteGateways(comm, cidr)
		if err != nil {
			http.Error(w, "storage error", http.StatusInternalServerError)
			return
		}
		already := false
		for _, g := range gateways {
			if g == body.Via {
				already = true
			}
		}
		if !already && len(gateways) >= routeMaxGateways {
			http.Error(w, "at most 4 gateways per network", http.StatusConflict)
			return
		}
		if !already {
			total, err := store.CountAllRoutes(comm)
			if err != nil {
				http.Error(w, "storage error", http.StatusInternalServerError)
				return
			}
			if total >= maxRoutesPerComm {
				http.Error(w, "at most 64 routes per community", http.StatusConflict)
				return
			}
		}
		by := claimsFrom(req).User
		if err := store.SetRoute(comm, cidr, body.Via, by, prio); err != nil {
			http.Error(w, "storage error", http.StatusInternalServerError)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(map[string]any{"cidr": cidr, "via": body.Via, "by": by, "prio": prio})
	}
}

func networksOverlap(a, b *net.IPNet) bool {
	return a.Contains(b.IP) || b.Contains(a.IP)
}

func handleDelRoute(store *Store) http.HandlerFunc {
	return func(w http.ResponseWriter, req *http.Request) {
		comm := req.PathValue("comm")
		cidr, rerr := parseRouteKey(req.PathValue("net"))
		if rerr != nil {
			writeRegErr(w, rerr)
			return
		}
		via := req.URL.Query().Get("via")
		n, err := store.DelRoute(comm, cidr, via)
		if err != nil {
			http.Error(w, "storage error", http.StatusInternalServerError)
			return
		}
		if n == 0 {
			http.Error(w, "no such route", http.StatusNotFound)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(map[string]any{"removed": req.PathValue("net")})
	}
}

// --- delegated relay nodes ---

func handleListRelays(store *Store, reg *registry) http.HandlerFunc {
	return func(w http.ResponseWriter, req *http.Request) {
		comm := req.PathValue("comm")
		nodes, err := store.ListNodes(comm)
		if err != nil {
			http.Error(w, "storage error", http.StatusInternalServerError)
			return
		}
		now := time.Now().UnixMilli()
		out := []map[string]any{}
		for id, r := range nodes {
			if !r.Offer {
				continue
			}
			g, err := store.RelayGrant(comm, id, now)
			if err != nil || g == nil {
				continue
			}
			out = append(out, map[string]any{
				"id": id, "name": r.Name, "ip": r.IP, "online": reg.get(comm+"/"+id) != nil,
				"max_kbps": g.MaxKbps, "exp": g.ExpMs,
			})
		}
		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(map[string]any{"relays": out})
	}
}

func handlePutRelay(store *Store) http.HandlerFunc {
	return func(w http.ResponseWriter, req *http.Request) {
		comm, nid := req.PathValue("comm"), req.PathValue("nid")
		var body struct {
			MaxKbps *int  `json:"max_kbps"`
			Days    *int  `json:"days"`
			Force   bool  `json:"force"`
		}
		if err := json.NewDecoder(req.Body).Decode(&body); err != nil {
			http.Error(w, "bad body", http.StatusBadRequest)
			return
		}
		maxKbps := relayDefaultKbps
		if body.MaxKbps != nil {
			maxKbps = *body.MaxKbps
		}
		if maxKbps < relayMinKbps || maxKbps > relayMaxKbps {
			http.Error(w, "bad max_kbps (100-1000000)", http.StatusBadRequest)
			return
		}
		days := 0
		if body.Days != nil {
			days = *body.Days
		}
		if days < 0 || days > 3650 {
			http.Error(w, "bad days (0 = no expiry, up to 3650)", http.StatusBadRequest)
			return
		}
		n, err := store.GetNode(comm, nid)
		if err != nil {
			http.Error(w, "storage error", http.StatusInternalServerError)
			return
		}
		if n == nil {
			http.Error(w, "unknown node", http.StatusNotFound)
			return
		}
		if !n.Offer {
			http.Error(w, "the node has not offered to relay (relay_offer = yes in its configuration)", http.StatusConflict)
			return
		}
		if !body.Force && !relayNatOK[n.NatType] {
			natDesc := n.NatType
			if natDesc == "" {
				natDesc = "not measured"
			}
			http.Error(w, "the node is not known to be reachable from outside (NAT: "+natDesc+"; needs open or cone, or force)", http.StatusConflict)
			return
		}
		var expMs int64
		if days > 0 {
			expMs = time.Now().UnixMilli() + int64(days)*86_400_000
		}
		by := claimsFrom(req).User
		if err := store.GrantRelay(comm, nid, by, maxKbps, expMs); err != nil {
			http.Error(w, "storage error", http.StatusInternalServerError)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(map[string]any{"by": by, "max_kbps": maxKbps, "exp": expMs})
	}
}

func handleDelRelay(store *Store) http.HandlerFunc {
	return func(w http.ResponseWriter, req *http.Request) {
		comm, nid := req.PathValue("comm"), req.PathValue("nid")
		ok, err := store.RevokeRelay(comm, nid)
		if err != nil {
			http.Error(w, "storage error", http.StatusInternalServerError)
			return
		}
		if !ok {
			http.Error(w, "this node is not a delegated relay", http.StatusNotFound)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(map[string]any{"revoked": nid})
	}
}

// --- exit nodes ---

func handlePutExitNode(store *Store) http.HandlerFunc {
	return func(w http.ResponseWriter, req *http.Request) {
		setExitNode(w, req, store, true)
	}
}

func handleDelExitNode(store *Store) http.HandlerFunc {
	return func(w http.ResponseWriter, req *http.Request) {
		setExitNode(w, req, store, false)
	}
}

func setExitNode(w http.ResponseWriter, req *http.Request, store *Store, enabled bool) {
	comm, nid := req.PathValue("comm"), req.PathValue("nid")
	n, err := store.GetNode(comm, nid)
	if err != nil {
		http.Error(w, "storage error", http.StatusInternalServerError)
		return
	}
	if n == nil {
		http.Error(w, "unknown node", http.StatusNotFound)
		return
	}
	by := claimsFrom(req).User
	if err := store.SetExitNode(comm, nid, enabled, by); err != nil {
		http.Error(w, "storage error", http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	if enabled {
		json.NewEncoder(w).Encode(map[string]any{"exit_node": nid})
	} else {
		json.NewEncoder(w).Encode(map[string]any{"exit_node_removed": nid})
	}
}
