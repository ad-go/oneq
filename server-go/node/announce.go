// Pre-login enrollment: POST /v1/c/{comm}/announce[/{nid}/challenge] (server-go's nodes.go,
// handleAnnounce's header) — a node introduces itself to a relay proving only possession of its
// own key (pop.go's answerChallenge), before it has ever logged in with a community account. Used
// to create/refresh a Pending registry row carrying this node's device name/serial and its
// self-reported exit/routing capability, which the operator reviews and approves in /admin
// (server-go's admin.go) — see runRelayMode's call to announceToRelays, right before dialRelayClient.
//
// Best-effort by design: a relay that doesn't have this endpoint yet (an older server-go, or the
// real oneqrelay.py, which doesn't implement it at all) just 404s, logged and ignored — this must
// never block a node that only wants to log in and mesh normally.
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

func announceHTTPClient(baseURL string, tlsCfg *tls.Config) *http.Client {
	if strings.HasPrefix(baseURL, "https://") {
		return &http.Client{Timeout: 10 * time.Second, Transport: &http.Transport{TLSClientConfig: tlsCfg}}
	}
	return &http.Client{Timeout: 10 * time.Second}
}

func announceOnce(httpc *http.Client, baseURL, community string, me *Identity, deviceName, serial string, exitCapable bool, routableNets []string) error {
	nodeIDHex := hexID(me.NodeID())
	chBody, _ := json.Marshal(map[string]string{"pub": base64.StdEncoding.EncodeToString(me.Pub)})
	resp, err := httpc.Post(strings.TrimSuffix(baseURL, "/")+"/v1/c/"+community+"/announce/"+nodeIDHex+"/challenge",
		"application/json", bytes.NewReader(chBody))
	if err != nil {
		return fmt.Errorf("challenge: %w", err)
	}
	b, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("challenge: %s: %s", resp.Status, b)
	}
	var ch popChallenge
	if err := json.Unmarshal(b, &ch); err != nil {
		return fmt.Errorf("challenge: bad response: %w", err)
	}
	pop, err := answerChallenge(me, me.NodeID(), &ch)
	if err != nil {
		return fmt.Errorf("answering challenge: %w", err)
	}

	body, _ := json.Marshal(map[string]any{
		"pub": base64.StdEncoding.EncodeToString(me.Pub), "pop": pop,
		"device_name": deviceName, "serial": serial,
		"exit_capable": exitCapable, "routable_nets": routableNets,
	})
	resp2, err := httpc.Post(strings.TrimSuffix(baseURL, "/")+"/v1/c/"+community+"/announce",
		"application/json", bytes.NewReader(body))
	if err != nil {
		return fmt.Errorf("announce: %w", err)
	}
	defer resp2.Body.Close()
	if resp2.StatusCode != http.StatusOK {
		b2, _ := io.ReadAll(resp2.Body)
		return fmt.Errorf("announce: %s: %s", resp2.Status, b2)
	}
	return nil
}

// announceToRelays tries every configured relay (not just the first, unlike login's failover —
// there is no session here to keep, and the operator benefits from the pending/self-reported row
// existing on all of them, same as a real registration eventually replicates to all of them once
// approved). Logs and continues past any failure; never returns an error for runRelayMode to act on.
func announceToRelays(relayURLs []string, tlsCfg *tls.Config, community string, me *Identity, deviceName, serial string, exitCapable bool, routableNets []string) {
	for _, u := range relayURLs {
		httpc := announceHTTPClient(u, tlsCfg)
		if err := announceOnce(httpc, u, community, me, deviceName, serial, exitCapable, routableNets); err != nil {
			log.Printf("announce to %s: %v (continuing — this is informational only)", u, err)
		} else {
			log.Printf("announced device identity/capabilities to %s", u)
		}
	}
}
