// control.go: the node side of server-go's live admin-push channel (see ../control.go's header
// for the full design and the reasoning behind each choice below).
package main

import (
	"crypto/tls"
	"encoding/base64"
	"encoding/json"
	"log"
	"net/http"
	"net/url"
	"os"
	"strings"
	"time"

	"github.com/gorilla/websocket"
)

// controlMsg mirrors server-go's control.go byte for byte — see that file for field meaning.
type controlMsg struct {
	DeviceName *string  `json:"device_name,omitempty"`
	Serial     *string  `json:"serial,omitempty"`
	ExitNode   *bool    `json:"exit_node,omitempty"`
	Routes     []string `json:"routes,omitempty"`
	RelayURLs  []string `json:"relay_urls,omitempty"`
}

// runControlChannel dials the relay's control WebSocket and applies whatever it pushes, for as
// long as the process runs; it reconnects (with its own fresh PoP proof each time, proofs expire)
// on any drop. Never returns — call it with `go`.
func runControlChannel(rc *relayClient, me *Identity, community, myIDHex, user, password string, tlsCfg *tls.Config, manageNAT bool, overridePath, ifname, tunCIDR string) {
	for {
		pop := freshPoP(rc, me, community, myIDHex)
		if pop == nil {
			time.Sleep(15 * time.Second)
			continue
		}
		popJSON, err := json.Marshal(pop)
		if err != nil { // unreachable in practice (popProofMsg is plain strings/int64), kept for the type-checker
			time.Sleep(15 * time.Second)
			continue
		}
		popB64 := base64.StdEncoding.EncodeToString(popJSON)
		u := rc.base()
		u = strings.Replace(u, "https://", "wss://", 1)
		u = strings.Replace(u, "http://", "ws://", 1)
		u += "/v1/c/" + community + "/n/" + myIDHex + "/control?pop=" + url.QueryEscape(popB64)

		dialer := websocket.DefaultDialer
		if strings.HasPrefix(rc.base(), "https://") {
			d := *websocket.DefaultDialer
			d.TLSClientConfig = tlsCfg
			dialer = &d
		}
		// rc.token is read here without synchronization, same as the rest of relayclient.go's
		// callers (do/login/rotate already mutate it from several concurrent goroutines with no
		// mutex of their own — a pre-existing gap, not one this channel introduces; see
		// relayclient.go). Worst case here is a stale token on one reconnect attempt, retried
		// every 15s.
		header := http.Header{"Authorization": {"Bearer " + rc.token}}
		ws, _, err := dialer.Dial(u, header)
		if err != nil {
			log.Printf("control channel: %v", err)
			time.Sleep(15 * time.Second)
			continue
		}
		log.Printf("control channel connected to %s", rc.base())
		for {
			_, data, err := ws.ReadMessage()
			if err != nil {
				break
			}
			var msg controlMsg
			if err := json.Unmarshal(data, &msg); err != nil {
				log.Printf("control channel: bad message: %v", err)
				continue
			}
			applyControlMsg(&msg, community, user, password, tlsCfg, manageNAT, overridePath, ifname, tunCIDR)
		}
		ws.Close()
		time.Sleep(5 * time.Second)
	}
}

// applyControlMsg handles one pushed message. user/password are the same community credentials
// this process already logged in with, needed again only to test-login a new relay_urls list
// before committing to it.
func applyControlMsg(msg *controlMsg, community, user, password string, tlsCfg *tls.Config, manageNAT bool, overridePath, ifname, tunCIDR string) {
	if msg.DeviceName != nil {
		log.Printf("control channel: operator set device name override: %q", *msg.DeviceName)
	}
	if msg.Serial != nil {
		log.Printf("control channel: operator set serial override: %q", *msg.Serial)
	}
	if msg.ExitNode != nil || msg.Routes != nil {
		if !manageNAT {
			log.Printf("control channel: exit_node/routes pushed but -manage-nat is off, ignoring (operator must enable it on this host first)")
		} else {
			desired := msg.ExitNode != nil && *msg.ExitNode
			if len(msg.Routes) > 0 {
				desired = true
			}
			if err := applyNAT(desired, ifname, tunCIDR); err != nil {
				log.Printf("control channel: NAT enactment failed: %v", err)
			} else {
				log.Printf("control channel: NAT enactment set to %v", desired)
			}
		}
	}
	if len(msg.RelayURLs) > 0 {
		applyRelayURLs(msg.RelayURLs, community, user, password, tlsCfg, overridePath)
	}
}

// applyRelayURLs is the one risky push: a bad list strands the node (needs physical/console
// access to recover). So it never touches the live, already-connected relayClient in place —
// relayclient.go's own header already documents that this codebase deliberately leaves a
// WebSocket drop to a process restart rather than an in-place mux hot-swap, and the same reasoning
// applies even harder here, since rc is shared with several already-running goroutines
// (discoverNewPeers, keepPresence, the periodic re-register loop) with no locking between them.
// Instead: test-login the new list with a throwaway client first; only if that succeeds, persist
// it to overridePath and exit non-zero so the service manager (systemd/supervisord, both
// configured Restart=on-failure or autorestart=true on every real deployment) restarts the process,
// which then picks up the override at the top of main(). A failed test-login changes nothing and
// the node keeps running on its current relay(s).
func applyRelayURLs(urls []string, community, user, password string, tlsCfg *tls.Config, overridePath string) {
	log.Printf("control channel: testing pushed relay list before switching: %v", urls)
	test, err := dialRelayClient(urls, community, user, password, tlsCfg)
	if err != nil {
		log.Printf("control channel: pushed relay list is not reachable with this account, ignoring: %v", err)
		return
	}
	_ = test // only needed to prove login works; the real client is rebuilt fresh after restart
	if err := saveRelayOverride(overridePath, urls); err != nil {
		log.Printf("control channel: could not persist new relay list, not switching: %v", err)
		return
	}
	log.Printf("control channel: new relay list verified and saved to %s, restarting to apply it", overridePath)
	os.Exit(1)
}

type relayOverrideFile struct {
	RelayURLs []string `json:"relay_urls"`
}

// loadRelayOverride reads a past applyRelayURLs result, if any. A missing file is not an error
// (the normal case); nil, nil means "no override, use -relay-url".
func loadRelayOverride(path string) ([]string, error) {
	b, err := os.ReadFile(path)
	if os.IsNotExist(err) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	var f relayOverrideFile
	if err := json.Unmarshal(b, &f); err != nil {
		return nil, err
	}
	if len(f.RelayURLs) == 0 {
		return nil, nil
	}
	return f.RelayURLs, nil
}

func saveRelayOverride(path string, urls []string) error {
	b, err := json.Marshal(relayOverrideFile{RelayURLs: urls})
	if err != nil {
		return err
	}
	return os.WriteFile(path, b, 0600)
}
