// relayclient: the HTTP side of talking to a server-go relay (or, in principle, the real
// oneqrelay.py — the wire format matches) before the WebSocket data-plane connection in
// transport.go takes over: login for a bearer token, register this node's key for an address, and
// look up a peer's public key by node id.
package main

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"
)

type relayClient struct {
	baseURL string
	token   string
}

func dialRelayClient(baseURL, community, user, password string) (*relayClient, error) {
	body, _ := json.Marshal(map[string]string{"community": community, "user": user, "password": password})
	resp, err := http.Post(strings.TrimSuffix(baseURL, "/")+"/v1/login", "application/json", bytes.NewReader(body))
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		b, _ := io.ReadAll(resp.Body)
		return nil, fmt.Errorf("login: %s: %s", resp.Status, b)
	}
	var d struct{ Token string `json:"token"` }
	if err := json.NewDecoder(resp.Body).Decode(&d); err != nil {
		return nil, err
	}
	return &relayClient{baseURL: strings.TrimSuffix(baseURL, "/"), token: d.Token}, nil
}

func (c *relayClient) do(method, path string, body any) (*http.Response, error) {
	var r io.Reader
	if body != nil {
		b, err := json.Marshal(body)
		if err != nil {
			return nil, err
		}
		r = bytes.NewReader(b)
	}
	req, err := http.NewRequest(method, c.baseURL+path, r)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Authorization", "Bearer "+c.token)
	req.Header.Set("Content-Type", "application/json")
	client := &http.Client{Timeout: 10 * time.Second}
	return client.Do(req)
}

// RegisterNode mirrors the client side of PUT /v1/c/{comm}/nodes/{nid} (see nodes.go's
// handlePutNode): returns the IP this relay allocated (or already had) for this node id.
func (c *relayClient) RegisterNode(community, nodeIDHex string, pub []byte, name string) (ip string, err error) {
	resp, err := c.do(http.MethodPut, "/v1/c/"+community+"/nodes/"+nodeIDHex, map[string]string{
		"pub": base64.StdEncoding.EncodeToString(pub), "name": name,
	})
	if err != nil {
		return "", err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		b, _ := io.ReadAll(resp.Body)
		return "", fmt.Errorf("register: %s: %s", resp.Status, b)
	}
	var d struct {
		IP string `json:"ip"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&d); err != nil {
		return "", err
	}
	return d.IP, nil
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
	ID  string `json:"id"`
	Pub string `json:"pub"`
	IP  string `json:"ip"`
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

// wsURL turns the relay's http(s):// base URL into the ws(s):// URL for /v1/relay.
func (c *relayClient) wsURL(community, nodeIDHex string) string {
	u := c.baseURL
	u = strings.Replace(u, "https://", "wss://", 1)
	u = strings.Replace(u, "http://", "ws://", 1)
	return u + "/v1/relay?comm=" + community + "&node=" + nodeIDHex
}
