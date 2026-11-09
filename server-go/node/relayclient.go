// relayclient: the HTTP side of talking to a server-go relay (or, in principle, the real
// oneqrelay.py — the wire format matches) before the WebSocket data-plane connection in
// transport.go takes over: login for a bearer token, register this node's key for an address, and
// look up a peer's public key by node id.
//
// Fails over between several configured relay URLs, mirroring oneqnode.py's Control class: try
// each in order for login; once logged in, every call (do) retries on a network error or a
// 429/5xx by rotating to the next URL and trying again, up to len(urls)*2+2 attempts total, same
// bound Python uses. A bare 401 (expired/invalid token) re-logs-in against the *same* relay first,
// matching Python's "self.token = None; continue" before any rotation. This covers login/
// registration failover end to end; a WebSocket drop after that point is left to the process
// restarting (systemd's Restart=on-failure, already how the project's real services are deployed)
// rather than an in-place mux hot-swap, to keep this bounded.
package main

import (
	"bytes"
	"crypto/tls"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"log"
	"net/http"
	"strings"
	"time"
)

type relayClient struct {
	urls []string // every configured relay, tried in order
	idx  int      // which one is currently active

	community, user, password string
	tlsCfg                     *tls.Config

	token string
	http  *http.Client
}

// dialRelayClient tries each url in turn, returning once login succeeds against one of them.
func dialRelayClient(urls []string, community, user, password string, tlsCfg *tls.Config) (*relayClient, error) {
	if len(urls) == 0 {
		return nil, fmt.Errorf("at least one relay URL is required")
	}
	clean := make([]string, len(urls))
	for i, u := range urls {
		clean[i] = strings.TrimSuffix(u, "/")
	}
	c := &relayClient{urls: clean, community: community, user: user, password: password, tlsCfg: tlsCfg,
		http: &http.Client{Timeout: 10 * time.Second}}
	var lastErr error
	for i := range clean {
		c.idx = i
		if err := c.login(); err == nil {
			return c, nil
		} else {
			lastErr = err
			log.Printf("relay %s: %v, trying another", c.base(), err)
		}
	}
	return nil, fmt.Errorf("no relay reachable: %w", lastErr)
}

func (c *relayClient) base() string { return c.urls[c.idx] }

func (c *relayClient) rotate() {
	c.idx = (c.idx + 1) % len(c.urls)
	c.token = ""
	log.Printf("switching to relay %s", c.base())
}

func (c *relayClient) client() *http.Client {
	if strings.HasPrefix(c.base(), "https://") {
		return &http.Client{Timeout: 10 * time.Second, Transport: &http.Transport{TLSClientConfig: c.tlsCfg}}
	}
	return c.http
}

func (c *relayClient) login() error {
	body, _ := json.Marshal(map[string]string{"community": c.community, "user": c.user, "password": c.password})
	resp, err := c.client().Post(c.base()+"/v1/login", "application/json", bytes.NewReader(body))
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		b, _ := io.ReadAll(resp.Body)
		return fmt.Errorf("login: %s: %s", resp.Status, b)
	}
	var d struct{ Token string `json:"token"` }
	if err := json.NewDecoder(resp.Body).Decode(&d); err != nil {
		return err
	}
	c.token = d.Token
	return nil
}

func (c *relayClient) doOnce(method, path string, body any) (*http.Response, error) {
	var r io.Reader
	if body != nil {
		b, err := json.Marshal(body)
		if err != nil {
			return nil, err
		}
		r = bytes.NewReader(b)
	}
	req, err := http.NewRequest(method, c.base()+path, r)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Authorization", "Bearer "+c.token)
	req.Header.Set("Content-Type", "application/json")
	return c.client().Do(req)
}

// do mirrors oneqnode.py's Control._call: automatic re-login and failover to the next relay.
func (c *relayClient) do(method, path string, body any) (*http.Response, error) {
	maxAttempts := len(c.urls)*2 + 2
	var lastErr error
	for attempt := 0; attempt < maxAttempts; attempt++ {
		if c.token == "" {
			if err := c.login(); err != nil {
				lastErr = err
				c.rotate()
				time.Sleep(200 * time.Millisecond)
				continue
			}
		}
		resp, err := c.doOnce(method, path, body)
		if err != nil {
			lastErr = err
			c.rotate()
			time.Sleep(200 * time.Millisecond)
			continue
		}
		if resp.StatusCode == http.StatusUnauthorized {
			resp.Body.Close()
			c.token = "" // retry against the same relay first; a real login failure will rotate next time around
			continue
		}
		if resp.StatusCode == http.StatusTooManyRequests || resp.StatusCode >= 500 {
			b, _ := io.ReadAll(resp.Body)
			resp.Body.Close()
			lastErr = fmt.Errorf("HTTP %s: %s", resp.Status, b)
			c.rotate()
			time.Sleep(200 * time.Millisecond)
			continue
		}
		return resp, nil // any other status (2xx or a real 4xx) is for the caller to interpret
	}
	return nil, fmt.Errorf("no relay reachable: %w", lastErr)
}

// relayStunInfo is the "stun" field a PUT .../nodes response carries when the relay has a STUN
// service enabled (oneqrelay.py's comm_info()) — this node's cue to run ClassifyNAT against it.
type relayStunInfo struct {
	Port       int `json:"port"`
	AltPort    int `json:"alt_port"`
	ChangePort int `json:"change_port"`
}

type registerResult struct {
	IP   string
	MAC  string
	MTU  int
	Stun *relayStunInfo
}

// GetChallenge mirrors the client side of POST /v1/c/{comm}/nodes/{nid}/challenge (nodes.go's
// handleChallenge): a proof-of-possession challenge only the holder of the private key behind pub
// can answer (pop.go's answerChallenge).
func (c *relayClient) GetChallenge(community, nodeIDHex string, pub []byte) (*popChallenge, error) {
	resp, err := c.do(http.MethodPost, "/v1/c/"+community+"/nodes/"+nodeIDHex+"/challenge", map[string]string{
		"pub": base64.StdEncoding.EncodeToString(pub),
	})
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		b, _ := io.ReadAll(resp.Body)
		return nil, fmt.Errorf("challenge: %s: %s", resp.Status, b)
	}
	var ch popChallenge
	if err := json.NewDecoder(resp.Body).Decode(&ch); err != nil {
		return nil, err
	}
	return &ch, nil
}

// RegisterNode mirrors the client side of PUT /v1/c/{comm}/nodes/{nid} (see nodes.go's
// handlePutNode): the IP this relay allocated (or already had) for this node id, and the relay's
// STUN service ports if it has one (so this node can measure its own NAT — see UpdateEndpoints).
// pop is nil when no proof is being offered (a relay running without -require-pop accepts that).
func (c *relayClient) RegisterNode(community, nodeIDHex string, pub []byte, name string, pop *popProofMsg) (*registerResult, error) {
	body := map[string]any{"pub": base64.StdEncoding.EncodeToString(pub), "name": name}
	if pop != nil {
		body["pop"] = pop
	}
	resp, err := c.do(http.MethodPut, "/v1/c/"+community+"/nodes/"+nodeIDHex, body)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		b, _ := io.ReadAll(resp.Body)
		return nil, fmt.Errorf("register: %s: %s", resp.Status, b)
	}
	var d struct {
		IP   string         `json:"ip"`
		MAC  string         `json:"mac"`
		MTU  int            `json:"mtu"`
		Stun *relayStunInfo `json:"stun"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&d); err != nil {
		return nil, err
	}
	return &registerResult{IP: d.IP, MAC: d.MAC, MTU: d.MTU, Stun: d.Stun}, nil
}

// UpdateEndpoints mirrors the same PUT .../nodes/{nid} call, this time reporting the NAT type and
// candidate addresses ClassifyNAT measured — other members read these back via ListNodes to try a
// direct path to this node (mesh.go's directAddr/sendData). Once a node's first registration carried
// a proof, nodes.go's joinNode PoP-locks the record: every later update needs a fresh one too (pop
// may be nil on a relay that never required one in the first place).
func (c *relayClient) UpdateEndpoints(community, nodeIDHex string, pub []byte, natType string, endpoints []string, pop *popProofMsg) error {
	body := map[string]any{
		"pub":       base64.StdEncoding.EncodeToString(pub),
		"nat":       map[string]string{"type": natType},
		"endpoints": endpoints,
	}
	if pop != nil {
		body["pop"] = pop
	}
	resp, err := c.do(http.MethodPut, "/v1/c/"+community+"/nodes/"+nodeIDHex, body)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		b, _ := io.ReadAll(resp.Body)
		return fmt.Errorf("update endpoints: %s: %s", resp.Status, b)
	}
	return nil
}

// LookupPeer mirrors the client side of GET /v1/c/{comm}/nodes (handleListNodes): finds the public
// key of a specific member by node id, so the handshake in main.go can be built without the peer's
// key having to be exchanged out of band (the file-based -peer-pub-file flow direct mode still uses).
func (c *relayClient) LookupPeer(community, nodeIDHex string) (pub []byte, err error) {
	list, err := c.ListNodes(community)
	if err != nil {
		return nil, err
	}
	for _, n := range list {
		if strings.EqualFold(n.ID, nodeIDHex) {
			return base64.StdEncoding.DecodeString(n.Pub)
		}
	}
	return nil, fmt.Errorf("node %s not found in community %s", nodeIDHex, community)
}

type relayNode struct {
	ID        string   `json:"id"`
	Pub       string   `json:"pub"`
	IP        string   `json:"ip"`
	Mac       string   `json:"mac"`
	Endpoints []string `json:"endpoints"`
}

// ListNodes mirrors the client side of GET /v1/c/{comm}/nodes: every member the relay knows about
// in this community, self included (callers filter that out — see main.go's filterPeers). The
// response is {"nodes": [...], "routes": [...], "origin": ...} (oneqrelay.py's h_list_nodes shape,
// matched here since 2026-11-09's admin/routes/relay-delegation work — routes/origin aren't needed
// yet by anything in this node, so they're decoded and discarded).
func (c *relayClient) ListNodes(community string) ([]relayNode, error) {
	resp, err := c.do(http.MethodGet, "/v1/c/"+community+"/nodes", nil)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		b, _ := io.ReadAll(resp.Body)
		return nil, fmt.Errorf("list nodes: %s: %s", resp.Status, b)
	}
	var d struct {
		Nodes []relayNode `json:"nodes"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&d); err != nil {
		return nil, err
	}
	return d.Nodes, nil
}

// wsURL turns the currently active relay's http(s):// base URL into the ws(s):// URL for /v1/relay.
func (c *relayClient) wsURL(community, nodeIDHex string) string {
	u := c.base()
	u = strings.Replace(u, "https://", "wss://", 1)
	u = strings.Replace(u, "http://", "ws://", 1)
	return u + "/v1/relay?comm=" + community + "&node=" + nodeIDHex
}
