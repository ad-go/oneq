// egress.go: an exit node with more than one way out (several default routes) lets each member pick
// which one its internet traffic leaves by.
//
// The API is plain HTTP on the node's own mesh address only. A member is identified by its source
// mesh IP, which acceptFrame (mesh.go) ties to its authenticated session, so one member cannot
// change another's choice. "auto" means no rule at all (the main table decides, and an upstream
// router may rotate between several public addresses); every other id is an extra default route
// that already exists in a non-main routing table, selected with per-member `ip rule`s.
package main

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"net/netip"
	"os"
	"os/exec"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
)

const (
	egressAuto     = "auto"
	egressProbeMk  = 0x6f31 // fwmark of the public-address probes
	prefProbe      = 7383   // + uplink index, below 16
	prefLocal      = 7380   // per member: main table without its default route
	prefUplink     = 7381   // per member: the chosen uplink's table
	probesPerRound = 6
	maxEgressIPs   = 8
)

type uplink struct{ id, dev, table string }

type egressOption struct {
	ID  string   `json:"id"`
	IPs []string `json:"ips"`
}

type egressReply struct {
	Egress   []egressOption `json:"egress"`
	Selected string         `json:"selected"`
}

type egressServer struct {
	mesh      netip.Prefix
	stateFile string
	probeURL  string
	run       func(args ...string) ([]byte, error)       // `ip <args>`
	probe     func(url string, mark int) (string, error) // public address seen with that fwmark

	mu       sync.Mutex
	uplinks  []uplink
	ips      map[string][]string
	selected map[string]string // member mesh IP -> uplink id
}

func runIP(args ...string) ([]byte, error) {
	out, err := exec.Command("ip", args...).CombinedOutput()
	if err != nil {
		return out, fmt.Errorf("ip %s: %v: %s", strings.Join(args, " "), err, strings.TrimSpace(string(out)))
	}
	return out, nil
}

// parseUplinks reads `ip -j -4 route show table all default`: one uplink per non-main table whose
// default route differs from the main one.
func parseUplinks(js []byte, ownIf string) ([]uplink, error) {
	var routes []struct {
		Dev     string `json:"dev"`
		Gateway string `json:"gateway"`
		Table   string `json:"table"`
	}
	if err := json.Unmarshal(js, &routes); err != nil {
		return nil, err
	}
	main := map[string]bool{}
	for _, r := range routes {
		if r.Table == "" || r.Table == "main" {
			main[r.Dev+" "+r.Gateway] = true
		}
	}
	var out []uplink
	seen := map[string]bool{}
	for _, r := range routes {
		if r.Table == "" || r.Table == "main" || r.Table == "local" || r.Dev == "" || r.Dev == ownIf || main[r.Dev+" "+r.Gateway] {
			continue
		}
		id := r.Dev
		if id == egressAuto || seen[id] {
			id = r.Dev + "-" + r.Table
		}
		if seen[id] {
			continue
		}
		seen[id] = true
		out = append(out, uplink{id: id, dev: r.Dev, table: r.Table})
	}
	sort.Slice(out, func(i, j int) bool { return out[i].id < out[j].id })
	return out, nil
}

func (s *egressServer) delRules(pref int) {
	// `ip rule del` removes one rule per call and fails once none is left
	for i := 0; i < 1024; i++ {
		if _, err := s.run("-4", "rule", "del", "priority", strconv.Itoa(pref)); err != nil {
			return
		}
	}
}

// apply rebuilds every member rule from s.selected; the caller holds s.mu.
func (s *egressServer) apply() error {
	s.delRules(prefLocal)
	s.delRules(prefUplink)
	table := map[string]string{}
	for _, u := range s.uplinks {
		table[u.id] = u.table
	}
	for client, id := range s.selected {
		t, ok := table[id]
		if !ok {
			continue // that uplink is gone: the member falls back to auto until it returns
		}
		from := client + "/32"
		if _, err := s.run("-4", "rule", "add", "from", from, "lookup", "main", "suppress_prefixlength", "0", "priority", strconv.Itoa(prefLocal)); err != nil {
			return err
		}
		if _, err := s.run("-4", "rule", "add", "from", from, "lookup", t, "priority", strconv.Itoa(prefUplink)); err != nil {
			return err
		}
	}
	return nil
}

// refresh re-reads the uplinks and asks the probe URL for the public address behind each one.
func (s *egressServer) refresh() {
	js, err := s.run("-j", "-4", "route", "show", "table", "all", "default")
	if err != nil {
		log.Printf("egress: %v", err)
		return
	}
	ups, err := parseUplinks(js, "")
	if err != nil {
		log.Printf("egress: reading routes: %v", err)
		return
	}
	s.mu.Lock()
	changed := fmt.Sprint(ups) != fmt.Sprint(s.uplinks)
	s.uplinks = ups
	if changed {
		if err := s.apply(); err != nil {
			log.Printf("egress: %v", err)
		}
	}
	s.mu.Unlock()
	if s.probeURL == "" {
		return
	}
	// probe rules match only the probes' fwmark: existing traffic is not affected
	for i := 0; i < 16; i++ {
		s.delRules(prefProbe + i)
	}
	found := map[string][]string{egressAuto: s.probeAll(0)}
	for i, u := range ups {
		if i >= 16 {
			break
		}
		mark, pref := egressProbeMk+i, prefProbe+i
		if _, err := s.run("-4", "rule", "add", "fwmark", strconv.Itoa(mark), "lookup", u.table, "priority", strconv.Itoa(pref)); err != nil {
			log.Printf("egress: %v", err)
			continue
		}
		found[u.id] = s.probeAll(mark)
		s.delRules(pref)
	}
	s.mu.Lock()
	for id, ips := range found {
		if len(ips) > 0 {
			s.ips[id] = ips
		}
	}
	s.mu.Unlock()
}

func (s *egressServer) probeAll(mark int) []string {
	set := map[string]bool{}
	fails := 0
	for i := 0; i < probesPerRound && fails < 2 && len(set) < maxEgressIPs; i++ {
		ip, err := s.probe(s.probeURL, mark)
		if err != nil {
			fails++
			continue
		}
		set[ip] = true
	}
	out := make([]string, 0, len(set))
	for ip := range set {
		out = append(out, ip)
	}
	sort.Strings(out)
	return out
}

func (s *egressServer) reply(client string) egressReply {
	s.mu.Lock()
	defer s.mu.Unlock()
	ips := func(id string) []string { return append([]string{}, s.ips[id]...) }
	r := egressReply{Egress: []egressOption{{ID: egressAuto, IPs: ips(egressAuto)}}, Selected: egressAuto}
	for _, u := range s.uplinks {
		r.Egress = append(r.Egress, egressOption{ID: u.id, IPs: ips(u.id)})
		if s.selected[client] == u.id {
			r.Selected = u.id
		}
	}
	return r
}

func (s *egressServer) choose(client, id string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	known := id == egressAuto
	for _, u := range s.uplinks {
		known = known || u.id == id
	}
	if !known {
		return errUnknownEgress
	}
	old, had := s.selected[client]
	if id == egressAuto {
		delete(s.selected, client)
	} else {
		s.selected[client] = id
	}
	if err := s.apply(); err != nil {
		if had {
			s.selected[client] = old
		} else {
			delete(s.selected, client)
		}
		s.apply()
		return err
	}
	if s.stateFile != "" {
		b, _ := json.Marshal(s.selected)
		if err := os.WriteFile(s.stateFile, b, 0600); err != nil {
			log.Printf("egress: saving the selection: %v", err)
		}
	}
	return nil
}

var errUnknownEgress = fmt.Errorf("unknown egress id")

// handler serves GET and POST /v1/egress. host is the exact "ip:port" it listens on: any other Host
// header is refused (DNS rebinding), and a POST needs a custom header, which a web page cannot send
// cross-origin without a preflight that is never answered.
func (s *egressServer) handler(host string) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		ap, err := netip.ParseAddrPort(r.RemoteAddr)
		if err != nil || !s.mesh.Contains(ap.Addr().Unmap()) || r.Host != host {
			http.Error(w, "forbidden", http.StatusForbidden)
			return
		}
		client := ap.Addr().Unmap().String()
		if r.URL.Path != "/v1/egress" {
			http.NotFound(w, r)
			return
		}
		switch r.Method {
		case http.MethodGet:
		case http.MethodPost:
			if r.Header.Get("X-Oneq") != "1" {
				http.Error(w, "forbidden", http.StatusForbidden)
				return
			}
			var body struct {
				ID string `json:"id"`
			}
			if err := json.NewDecoder(io.LimitReader(r.Body, 256)).Decode(&body); err != nil || body.ID == "" {
				http.Error(w, "bad request", http.StatusBadRequest)
				return
			}
			if err := s.choose(client, body.ID); err != nil {
				code := http.StatusInternalServerError
				if err == errUnknownEgress {
					code = http.StatusBadRequest
				} else {
					log.Printf("egress: %v", err)
				}
				http.Error(w, err.Error(), code)
				return
			}
			log.Printf("egress: %s now leaves via %s", client, body.ID)
		default:
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(s.reply(client))
	})
}

func newEgressServer(mesh netip.Prefix, stateFile, probeURL string) *egressServer {
	s := &egressServer{mesh: mesh, stateFile: stateFile, probeURL: probeURL, run: runIP, probe: probePublicIP,
		ips: map[string][]string{}, selected: map[string]string{}}
	if b, err := os.ReadFile(stateFile); err == nil {
		if err := json.Unmarshal(b, &s.selected); err != nil || s.selected == nil {
			s.selected = map[string]string{}
		}
		for c := range s.selected {
			if a, err := netip.ParseAddr(c); err != nil || !mesh.Contains(a) {
				delete(s.selected, c)
			}
		}
	}
	return s
}

// startEgress serves the API on the node's mesh address. tunCIDR is that address with the mesh prefix.
func startEgress(ctx context.Context, tunCIDR string, port int, stateFile, probeURL string) error {
	p, err := netip.ParsePrefix(tunCIDR)
	if err != nil {
		return err
	}
	host := net.JoinHostPort(p.Addr().String(), strconv.Itoa(port))
	var l net.Listener
	for i := 0; ; i++ { // the interface address may take a moment to appear
		if l, err = net.Listen("tcp4", host); err == nil {
			break
		}
		if i >= 20 {
			return err
		}
		time.Sleep(500 * time.Millisecond)
	}
	s := newEgressServer(p.Masked(), stateFile, probeURL)
	s.delRules(prefLocal)
	s.delRules(prefUplink)
	go func() {
		for {
			s.refresh()
			select {
			case <-ctx.Done():
				return
			case <-time.After(10 * time.Minute):
			}
		}
	}()
	srv := &http.Server{Handler: s.handler(host), ReadTimeout: 10 * time.Second, WriteTimeout: 10 * time.Second, IdleTimeout: 30 * time.Second}
	go func() {
		if err := srv.Serve(l); err != nil && err != http.ErrServerClosed {
			log.Printf("egress: %v", err)
		}
	}()
	log.Printf("egress selection on http://%s/v1/egress", host)
	return nil
}
