// approval.go: /admin login confirmed from the operator's own oneq clients, with no password and no code.
//
// The browser asks for a login and gets a request id plus a secret only it knows. Every connected client of an
// account listed in -admin-approvers polls this relay, shows the request (address, browser, age) and answers with a
// proof of possession of its node key over a challenge issued for that request. The first answer wins; only the
// browser that holds the secret can collect the session token, once.
//
// Requests live in memory only, on the relay that serves the admin page, so clients poll every relay they know.
package main

import (
	cryptorand "crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"log"
	"net"
	"net/http"
	"sort"
	"strings"
	"sync"
	"time"
)

const (
	approvalTTL        = 90 * time.Second
	approvalMaxPending = 8
	approvalMaxPerIP   = 2
	approvalAgentMax   = 120
)

const (
	approvalPending  = "pending"
	approvalApproved = "approved"
	approvalDenied   = "denied"
)

type approvalReq struct {
	id      string
	secret  [32]byte // SHA-256 of the browser's secret
	ip      string
	agent   string
	created time.Time
	state   string
	nonces  map[string]string // comm/nid -> nonce of the last challenge issued to that node
}

type approvals struct {
	mu        sync.Mutex
	approvers map[string]bool // "community/user"
	reqs      map[string]*approvalReq
	popSecret []byte
	proxies   []*net.IPNet
	now       func() time.Time
}

// newApprovals returns nil when no approver is configured (the feature is off).
func newApprovals(list string, popSecret []byte) *approvals {
	a := &approvals{approvers: map[string]bool{}, reqs: map[string]*approvalReq{}, popSecret: popSecret, now: time.Now}
	for _, e := range strings.Split(list, ",") {
		e = strings.TrimSpace(e)
		comm, user, ok := strings.Cut(e, "/")
		if ok && nameRe.MatchString(comm) && nameRe.MatchString(user) {
			a.approvers[e] = true
		} else if e != "" {
			log.Printf("-admin-approvers: %q ignored, expected community/user", e)
		}
	}
	if len(a.approvers) == 0 {
		return nil
	}
	return a
}

func randomHex(n int) (string, error) {
	b := make([]byte, n)
	if _, err := cryptorand.Read(b); err != nil {
		return "", err
	}
	return hex.EncodeToString(b), nil
}

// expire drops old requests; the caller holds the lock.
func (a *approvals) expire() {
	for id, r := range a.reqs {
		if a.now().Sub(r.created) > approvalTTL {
			delete(a.reqs, id)
		}
	}
}

// parseProxies reads -trusted-proxy: comma separated addresses or CIDR networks.
func parseProxies(list string) []*net.IPNet {
	var out []*net.IPNet
	for _, e := range strings.Split(list, ",") {
		e = strings.TrimSpace(e)
		if e == "" {
			continue
		}
		if ip := net.ParseIP(e); ip != nil {
			if ip.To4() != nil {
				e += "/32"
			} else {
				e += "/128"
			}
		}
		if _, n, err := net.ParseCIDR(e); err == nil {
			out = append(out, n)
		} else {
			log.Printf("-trusted-proxy: %q ignored", e)
		}
	}
	return out
}

// requesterIP is what the approver is shown and what the limits count. A proxy on this host (loopback) or one named
// by -trusted-proxy is believed about who it forwards for: X-Forwarded-For is read from the right, past other trusted
// proxies, so entries the client wrote itself (further left) are never used.
func (a *approvals) requesterIP(req *http.Request) string {
	trusted := func(ip net.IP) bool {
		if ip.IsLoopback() {
			return true
		}
		for _, n := range a.proxies {
			if n.Contains(ip) {
				return true
			}
		}
		return false
	}
	ip := clientIP(req)
	if p := net.ParseIP(ip); p == nil || !trusted(p) {
		return ip
	}
	list := strings.Split(strings.Join(req.Header.Values("X-Forwarded-For"), ","), ",")
	for i := len(list) - 1; i >= 0; i-- {
		hop := net.ParseIP(strings.TrimSpace(list[i]))
		if hop == nil {
			break
		}
		ip = hop.String()
		if !trusted(hop) {
			break
		}
	}
	return ip
}

func writeJSON(w http.ResponseWriter, v any) {
	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(v)
}

// handleRequest: POST /admin/api/approval (the browser).
func (a *approvals) handleRequest(guard *loginGuard) http.HandlerFunc {
	return func(w http.ResponseWriter, req *http.Request) {
		ip := a.requesterIP(req)
		if guard.blocked("approval-ip:"+ip) > 0 {
			http.Error(w, "too many refused requests, retry later", http.StatusTooManyRequests)
			return
		}
		id, err1 := randomHex(8)
		secret, err2 := randomHex(32)
		if err1 != nil || err2 != nil {
			http.Error(w, "no randomness", http.StatusInternalServerError)
			return
		}
		agent := strings.Map(func(r rune) rune {
			if r < 32 || r > 126 {
				return -1
			}
			return r
		}, req.UserAgent())
		if len(agent) > approvalAgentMax {
			agent = agent[:approvalAgentMax]
		}
		a.mu.Lock()
		defer a.mu.Unlock()
		a.expire()
		total, mine := 0, 0
		for _, r := range a.reqs {
			if r.state == approvalPending {
				total++
				if r.ip == ip {
					mine++
				}
			}
		}
		if total >= approvalMaxPending || mine >= approvalMaxPerIP {
			http.Error(w, "too many pending requests, retry later", http.StatusTooManyRequests)
			return
		}
		a.reqs[id] = &approvalReq{id: id, secret: sha256.Sum256([]byte(secret)), ip: ip, agent: agent,
			created: a.now(), state: approvalPending, nonces: map[string]string{}}
		log.Printf("admin approval %s requested from %s", id, ip)
		writeJSON(w, map[string]any{"id": id, "secret": secret, "expires_in": int(approvalTTL.Seconds())})
	}
}

// handleStatus: POST /admin/api/approval/status (the browser). The token is handed out once.
func (a *approvals) handleStatus(tokenSecret []byte) http.HandlerFunc {
	return func(w http.ResponseWriter, req *http.Request) {
		var body struct{ ID, Secret string }
		if err := json.NewDecoder(http.MaxBytesReader(w, req.Body, 1024)).Decode(&body); err != nil {
			http.Error(w, "bad json", http.StatusBadRequest)
			return
		}
		sum := sha256.Sum256([]byte(body.Secret))
		a.mu.Lock()
		defer a.mu.Unlock()
		a.expire()
		r := a.reqs[body.ID]
		if r == nil || subtle.ConstantTimeCompare(sum[:], r.secret[:]) != 1 {
			writeJSON(w, map[string]any{"state": "expired"})
			return
		}
		out := map[string]any{"state": r.state}
		switch r.state {
		case approvalApproved:
			out["token"] = makeAdminToken(tokenSecret, a.now())
			out["expires_in"] = int(adminTokenTTL.Seconds())
			delete(a.reqs, r.id)
		case approvalDenied:
			delete(a.reqs, r.id)
		}
		writeJSON(w, out)
	}
}

// approverNode returns the node's public key when the logged-in account may approve and owns the node.
func (a *approvals) approverNode(w http.ResponseWriter, req *http.Request, store *Store) ([]byte, string, bool) {
	c := claimsFrom(req)
	comm, nid := req.PathValue("comm"), req.PathValue("nid")
	if c == nil || !a.approvers[comm+"/"+c.User] {
		http.Error(w, "this account does not approve admin logins", http.StatusForbidden)
		return nil, "", false
	}
	n, err := store.GetNode(comm, nid)
	if err != nil {
		http.Error(w, "storage error", http.StatusInternalServerError)
		return nil, "", false
	}
	if n == nil || n.Owner != c.User {
		http.Error(w, "not your node", http.StatusForbidden)
		return nil, "", false
	}
	pub, err := base64.StdEncoding.DecodeString(n.Pub)
	if err != nil || len(pub) != popPubLen {
		http.Error(w, "bad node key", http.StatusForbidden)
		return nil, "", false
	}
	// the id must be the hash of the key, or the proof would say nothing about this node
	sum := sha256.Sum256(pub)
	if hex.EncodeToString(sum[:16]) != nid {
		http.Error(w, "bad node key", http.StatusForbidden)
		return nil, "", false
	}
	return pub, comm + "/" + nid, true
}

// handleList: GET /v1/c/{comm}/nodes/{nid}/approvals (the client). Every request comes with a fresh challenge.
func (a *approvals) handleList(store *Store) http.HandlerFunc {
	return func(w http.ResponseWriter, req *http.Request) {
		pub, node, ok := a.approverNode(w, req, store)
		if !ok {
			return
		}
		a.mu.Lock()
		defer a.mu.Unlock()
		a.expire()
		pending := []*approvalReq{}
		for _, r := range a.reqs {
			if r.state == approvalPending {
				pending = append(pending, r)
			}
		}
		sort.Slice(pending, func(i, j int) bool { return pending[i].created.Before(pending[j].created) })
		out := []map[string]any{}
		for _, r := range pending {
			ch, err := MakeChallenge(a.popSecret, pub, a.now())
			if err != nil {
				http.Error(w, "cannot make a challenge", http.StatusInternalServerError)
				return
			}
			r.nonces[node] = ch.Nonce
			age := a.now().Sub(r.created)
			out = append(out, map[string]any{"id": r.id, "ip": r.ip, "agent": r.agent, "challenge": ch,
				"age": int(age.Seconds()), "expires_in": int((approvalTTL - age).Seconds())})
		}
		writeJSON(w, map[string]any{"requests": out})
	}
}

// handleDecide: POST /v1/c/{comm}/nodes/{nid}/approvals/{id} (the client).
func (a *approvals) handleDecide(store *Store, guard *loginGuard) http.HandlerFunc {
	return func(w http.ResponseWriter, req *http.Request) {
		_, node, ok := a.approverNode(w, req, store)
		if !ok {
			return
		}
		var body struct {
			Approve *bool        `json:"approve"`
			PoP     *popProofMsg `json:"pop"`
		}
		if err := json.NewDecoder(http.MaxBytesReader(w, req.Body, 4096)).Decode(&body); err != nil || body.Approve == nil || body.PoP == nil {
			http.Error(w, "bad json", http.StatusBadRequest)
			return
		}
		a.mu.Lock()
		defer a.mu.Unlock()
		a.expire()
		r := a.reqs[req.PathValue("id")]
		if r == nil || r.state != approvalPending {
			http.Error(w, "no such pending request", http.StatusNotFound)
			return
		}
		if body.PoP.Nonce == "" || r.nonces[node] != body.PoP.Nonce || !VerifyPoP(a.popSecret, req.PathValue("nid"), body.PoP, a.now()) {
			http.Error(w, "proof of possession refused", http.StatusForbidden)
			return
		}
		r.state = approvalDenied
		if *body.Approve {
			r.state = approvalApproved
		} else {
			guard.failure("approval-ip:" + r.ip)
		}
		log.Printf("admin approval %s from %s %s by %s (%s)", r.id, r.ip, r.state, claimsFrom(req).User, node)
		writeJSON(w, map[string]string{"state": r.state})
	}
}
